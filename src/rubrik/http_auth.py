"""Authentication for the streamable HTTP transport: Okta Cross App Access (XAA).

In XAA the MCP server is both the resource server and its own authorization
server. Okta never issues the access token for this server. The flow is:

1. The user signs in to the AI client (the "requesting app") with Okta.
2. The client exchanges its Okta refresh token at the Okta org authorization
   server for an Identity Assertion JWT Authorization Grant (ID-JAG), an
   RFC 8693 token exchange. The ID-JAG's ``aud`` is this server's issuer URL.
3. The client posts the ID-JAG to this server's ``/token`` endpoint with the
   RFC 7523 ``jwt-bearer`` grant, authenticating with a client ID and secret
   that this server issued to it.
4. This server validates the ID-JAG against Okta's keys and returns a short-lived
   access token that it signs itself. No refresh token: when the access token
   expires the client presents an ID-JAG again.
5. The client calls ``/mcp`` with that access token, which this server verifies
   locally.

Configuration (environment):

    RUBRIK_MCP_ISSUER         This server's issuer URL, e.g. https://mcp.example.com.
                              Must exactly match the Issuer URL set on the
                              resource app in Okta (it becomes the ID-JAG ``aud``).
    RUBRIK_MCP_TRUSTED_ISSUERS
                              The identity providers whose ID-JAGs this server
                              accepts, space/comma separated, each exactly as it
                              appears in the ID-JAG "iss" claim. For Okta this is
                              the org URL, e.g. https://acme.okta.com (the org
                              authorization server, not a custom one). A
                              Claude-issued issuer looks like
                              https://identity.anthropic.com/issuers/<id>.
                              RUBRIK_MCP_OKTA_ORG is accepted as an older name.
    RUBRIK_MCP_RESOURCE_URL   MCP endpoint URL. Defaults to <issuer>/mcp.
    RUBRIK_MCP_SCOPES         Scopes this server grants, space/comma separated.
                              Default "rsc.read".
    RUBRIK_MCP_TOKEN_TTL      Access token lifetime in seconds. Default 900.
    RUBRIK_MCP_PUBLIC_CLIENTS Client IDs allowed with no secret (public clients),
                              space/comma separated. Defaults to Claude's client ID
                              metadata document URL.

State in the config dir (``$RUBRIK_MCP_CONFIG_DIR``):

    xaa-signing-key.pem       EC P-256 key that signs access tokens. Created on
                              first start, mode 0600. Replicas must share it.
    xaa-clients.json          Clients allowed to redeem ID-JAGs. Manage with
                              ``rubrik-mcp-xaa add-client <client_id>``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import anyio
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from mcp.server.auth.provider import AccessToken, TokenVerifier
from starlette.requests import Request
from starlette.responses import JSONResponse

from rubrik import policy

logger = logging.getLogger(__name__)

GRANT_JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"
PROFILE_ID_JAG = "urn:ietf:params:oauth:grant-profile:id-jag"
ID_JAG_TYP = "oauth-id-jag+jwt"
# Only asymmetric algorithms: blocks "none" and HS256-with-public-key confusion.
_OKTA_ALGORITHMS = ["RS256", "RS384", "RS512", "ES256", "ES384", "ES512"]
_ACCESS_TOKEN_ALG = "ES256"
_LEEWAY_SECONDS = 30  # access tokens we issue ourselves
_SIGNING_KEY_FILE = "xaa-signing-key.pem"
_CLIENTS_FILE = "xaa-clients.json"
# Claude presents its Client ID Metadata Document URL as client_id, as a public
# client (no secret). Enterprise Managed Auth does not allow DCR, so the client
# must be known in advance.
CLAUDE_CLIENT_ID = "https://claude.ai/oauth/mcp-oauth-client-metadata"
# Anthropic's EMA guidance allows at most 60 seconds of clock skew.
_MAX_SKEW = 60


class AuthConfigError(ValueError):
    """Raised when the HTTP auth configuration is missing or inconsistent."""


class OAuthError(Exception):
    def __init__(self, error: str, description: str, status: int = 400):
        super().__init__(description)
        self.error, self.description, self.status = error, description, status


# Scope vocabulary. rsc.read: read tools. rsc.write: write tools.
# rsc.workflows.admin: save/delete org-shared workflows.
SCOPE_READ, SCOPE_WRITE, SCOPE_WORKFLOWS_ADMIN = "rsc.read", "rsc.write", "rsc.workflows.admin"
DEFAULT_SCOPES = (SCOPE_READ, SCOPE_WRITE, SCOPE_WORKFLOWS_ADMIN)


def _split(value: str | None) -> list[str]:
    return [v for v in (value or "").replace(",", " ").split() if v]


def _is_okta_host(url: str) -> bool:
    from urllib.parse import urlparse
    host = (urlparse(url).hostname or "").lower()
    return host.endswith((".okta.com", ".oktapreview.com", ".okta-emea.com"))


def _is_loopback_url(url: str) -> bool:
    return url.startswith(("http://localhost", "http://127.0.0.1", "http://[::1]"))


def _check_url(name: str, value: str) -> None:
    if not value.startswith("https://") and not _is_loopback_url(value):
        raise AuthConfigError(f"{name} must be an https:// URL (got {value!r})")


@dataclass(frozen=True)
class XaaConfig:
    issuer: str
    trusted_issuers: list[str]
    resource_url: str
    scopes: list[str] = field(default_factory=lambda: list(DEFAULT_SCOPES))
    token_ttl: int = 900
    public_clients: list[str] = field(default_factory=lambda: [CLAUDE_CLIENT_ID])

    @property
    def token_endpoint(self) -> str:
        return f"{self.issuer}/token"

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "XaaConfig":
        env = os.environ if env is None else env
        # The issuer is compared byte-for-byte with the ID-JAG aud, so keep it
        # exactly as configured apart from surrounding whitespace.
        issuer = (env.get("RUBRIK_MCP_ISSUER") or "").strip()
        trusted = _split(env.get("RUBRIK_MCP_TRUSTED_ISSUERS"))
        legacy = (env.get("RUBRIK_MCP_OKTA_ORG") or "").strip().rstrip("/")
        if legacy and legacy not in trusted:
            trusted.append(legacy)
        missing = [n for n, v in (("RUBRIK_MCP_ISSUER", issuer),) if not v]
        if not trusted and not (env.get("RUBRIK_MCP_OIDC_ISSUER") or "").strip():
            # A server needs at least one way in: XAA (trusted ID-JAG issuers)
            # or OIDC sign-in with the OAuth authorization code flow.
            missing.append("RUBRIK_MCP_TRUSTED_ISSUERS or RUBRIK_MCP_OIDC_ISSUER")
        if missing:
            raise AuthConfigError(f"missing required setting(s): {', '.join(missing)}")
        _check_url("RUBRIK_MCP_ISSUER", issuer)
        for t in trusted:
            _check_url("RUBRIK_MCP_TRUSTED_ISSUERS", t)
            if _is_okta_host(t) and "/oauth2/" in t:
                raise AuthConfigError(
                    f"trusted issuer {t!r} is an Okta custom authorization server; Okta issues "
                    "ID-JAGs from the org authorization server, so use the bare org URL "
                    "(https://<org>.okta.com)"
                )
        resource_url = (env.get("RUBRIK_MCP_RESOURCE_URL") or "").strip() or f"{issuer.rstrip('/')}/mcp"
        _check_url("RUBRIK_MCP_RESOURCE_URL", resource_url)
        scopes = _split(env.get("RUBRIK_MCP_SCOPES")) or list(DEFAULT_SCOPES)
        try:
            ttl = int(env.get("RUBRIK_MCP_TOKEN_TTL") or 900)
        except ValueError:
            raise AuthConfigError("RUBRIK_MCP_TOKEN_TTL must be an integer number of seconds")
        if not 60 <= ttl <= 3600:
            raise AuthConfigError("RUBRIK_MCP_TOKEN_TTL must be between 60 and 3600 seconds")
        public = env.get("RUBRIK_MCP_PUBLIC_CLIENTS")
        public_clients = _split(public) if public is not None else [CLAUDE_CLIENT_ID]
        return cls(issuer=issuer, trusted_issuers=trusted, resource_url=resource_url, scopes=scopes,
                   token_ttl=ttl, public_clients=public_clients)


# ---------------------------------------------------------------------------
# Local state: signing key and client registry
# ---------------------------------------------------------------------------

def load_or_create_signing_key(config_dir: Path | None = None) -> ec.EllipticCurvePrivateKey:
    path = (config_dir or policy.rubrik_dir()) / _SIGNING_KEY_FILE
    if path.exists():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise AuthConfigError(f"{path} is not an EC private key")
        return key
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    print(f"[rubrik] created XAA signing key {path}", file=sys.stderr, flush=True)
    return key


def _hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


class ClientRegistry:
    """Clients (AI agents) allowed to redeem ID-JAGs, stored with hashed secrets.

    Re-read on every lookup so ``add-client`` takes effect without a restart.
    """

    def __init__(self, path: Path | None = None):
        self.path = path or policy.rubrik_dir() / _CLIENTS_FILE

    def _load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {}
        data = json.loads(self.path.read_text())
        if not isinstance(data, dict):
            raise AuthConfigError(f"{self.path} must contain a JSON object")
        return data

    def authenticate(self, client_id: str, secret: str) -> dict[str, Any] | None:
        entry = self._load().get(client_id)
        if not isinstance(entry, dict) or "secret_sha256" not in entry:
            # Still do a comparison so unknown IDs take about as long as known ones.
            hmac.compare_digest(_hash_secret(secret), "0" * 64)
            return None
        if not hmac.compare_digest(_hash_secret(secret), entry["secret_sha256"]):
            return None
        return entry

    def get(self, client_id: str) -> dict[str, Any] | None:
        entry = self._load().get(client_id)
        return entry if isinstance(entry, dict) else None

    def _save(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=2)
        os.replace(tmp, self.path)

    def add(self, client_id: str, scopes: list[str] | None = None,
            redirect_uris: list[str] | None = None, public: bool = False,
            dynamic: bool = False, client_name: str | None = None) -> str | None:
        """Register a client. Returns its secret, or None for a public client.

        A client with redirect_uris can use the OAuth authorization code flow;
        any client can redeem ID-JAGs (XAA).
        """
        data = self._load()
        if client_id in data:
            raise AuthConfigError(f"client {client_id!r} already exists")
        for uri in redirect_uris or []:
            check_redirect_uri(uri)
        secret = None if public else secrets.token_urlsafe(32)
        entry: dict[str, Any] = {"scopes": scopes or None, "created": int(time.time())}
        if secret:
            entry["secret_sha256"] = _hash_secret(secret)
        if redirect_uris:
            entry["redirect_uris"] = list(redirect_uris)
        if public:
            entry["public"] = True
        if dynamic:
            entry["dynamic"] = True
        if client_name:
            entry["client_name"] = client_name
        data[client_id] = entry
        self._save(data)
        return secret


def check_redirect_uri(uri: str) -> None:
    """OAuth redirect URIs must be https, or http on a loopback host (native apps)."""
    from urllib.parse import urlparse
    u = urlparse(uri)
    if u.fragment:
        raise AuthConfigError(f"redirect URI must not have a fragment: {uri!r}")
    if u.scheme == "https" and u.hostname:
        return
    if u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1", "::1"):
        return
    raise AuthConfigError(f"redirect URI must be https (or http on localhost): {uri!r}")


def mint_access_token(config: "XaaConfig", key: ec.EllipticCurvePrivateKey, *, sub: str,
                      client_id: str, scope: str, idp_iss: str, auth_method: str,
                      email: str | None = None, ttl: int | None = None,
                      extra: dict[str, Any] | None = None) -> tuple[str, int]:
    """Sign an access token for /mcp. Returns (token, lifetime in seconds)."""
    now = int(time.time())
    lifetime = min(ttl or config.token_ttl, config.token_ttl)
    claims = {
        "iss": config.issuer, "aud": config.resource_url, "sub": sub, "client_id": client_id,
        "scope": scope, "iat": now, "exp": now + lifetime, "jti": str(uuid.uuid4()),
        "idp_iss": idp_iss, "email": email, "auth_method": auth_method,
        **(extra or {}),
    }
    return jwt.encode(claims, key, algorithm=_ACCESS_TOKEN_ALG, headers={"typ": "at+jwt"}), lifetime


# ---------------------------------------------------------------------------
# ID-JAG redemption (the /token endpoint)
# ---------------------------------------------------------------------------

def _scope_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(s) for s in value]
    if isinstance(value, str):
        return value.split()
    return []


class IssuerKeys:
    """Signing keys for trusted ID-JAG issuers, found through OIDC discovery.

    For each issuer: fetch <iss>/.well-known/openid-configuration, require its
    "issuer" to equal iss exactly, then use only keys from its jwks_uri. Keys a
    token names in its own header are never used. Clients are cached per
    issuer; PyJWKClient refetches on an unknown kid, which covers rotation.
    """

    def __init__(self, timeout: float = 10):
        self._timeout = timeout
        self._clients: dict[str, jwt.PyJWKClient] = {}

    def _jwks_client(self, issuer: str) -> jwt.PyJWKClient:
        client = self._clients.get(issuer)
        if client is None:
            import httpx
            r = httpx.get(f"{issuer}/.well-known/openid-configuration", timeout=self._timeout)
            r.raise_for_status()
            doc = r.json()
            if doc.get("issuer") != issuer:
                raise ValueError("discovery document issuer does not match the token issuer")
            jwks_uri = doc.get("jwks_uri")
            if not isinstance(jwks_uri, str) or not jwks_uri.startswith("https://"):
                raise ValueError("discovery document has no https jwks_uri")
            client = jwt.PyJWKClient(jwks_uri, cache_keys=True, lifespan=3600, timeout=self._timeout)
            self._clients[issuer] = client
        return client

    def signing_key(self, issuer: str, token: str) -> Any:
        return self._jwks_client(issuer).get_signing_key_from_jwt(token).key


class ReplayCache:
    """Remembers ID-JAG jti values until they expire, so each is redeemed once.

    In memory, so it protects one process only. Multiple replicas behind a load
    balancer need a shared store (e.g. Redis) with the same interface.
    """

    def __init__(self):
        import threading
        self._seen: dict[tuple[str, str], int] = {}
        self._lock = threading.Lock()

    def check_and_remember(self, issuer: str, jti: str, exp: int) -> bool:
        now = int(time.time())
        with self._lock:
            if len(self._seen) > 1000:
                self._seen = {k: v for k, v in self._seen.items() if v > now}
            key = (issuer, jti)
            if self._seen.get(key, 0) > now:
                return False
            self._seen[key] = exp + _MAX_SKEW
            return True


class XaaAuthorizationServer:
    def __init__(self, config: XaaConfig, signing_key: ec.EllipticCurvePrivateKey,
                 clients: ClientRegistry, issuer_keys: Any | None = None,
                 audit: logging.Logger | None = None, replay: ReplayCache | None = None):
        self.config = config
        self._key = signing_key
        self._clients = clients
        self._issuer_keys = issuer_keys or IssuerKeys()
        self._audit = audit
        self._replay = replay or ReplayCache()
        # Set to an oauth_flow.InteractiveAuth when OIDC sign-in is configured;
        # it handles the authorization_code and refresh_token grants.
        self.interactive: Any = None

    # -- client authentication --

    @staticmethod
    def _client_credentials(headers: dict[str, str], form: dict[str, str]) -> tuple[str, str | None]:
        """Return (client_id, secret). Secret is None for a public client.

        Accepts client_secret_basic, client_secret_post, or a bare client_id
        (public client, method "none").
        """
        auth = headers.get("authorization", "")
        if auth.lower().startswith("basic "):
            try:
                raw = base64.b64decode(auth[6:].strip()).decode()
                cid, _, sec = raw.partition(":")
            except Exception:
                raise OAuthError("invalid_client", "malformed Basic credentials", 401)
            return cid, sec
        if form.get("client_id"):
            return form["client_id"], form.get("client_secret") or None
        raise OAuthError("invalid_client", "client authentication required", 401)

    def _authenticate_client(self, client_id: str, secret: str | None) -> dict[str, Any]:
        if secret is None:
            if client_id in self.config.public_clients:
                return {"public": True, "scopes": None}
            raise OAuthError("invalid_client", "client secret required for this client", 401)
        client = self._clients.authenticate(client_id, secret)
        if client is None:
            raise OAuthError("invalid_client", "unknown client or bad secret", 401)
        return client

    # -- ID-JAG validation, in the order Okta's and Anthropic's guides require --

    def _validate_id_jag(self, assertion: str, client_id: str) -> dict[str, Any]:
        try:
            header = jwt.get_unverified_header(assertion)
            unverified = jwt.decode(assertion, options={"verify_signature": False})
        except jwt.PyJWTError:
            raise OAuthError("invalid_grant", "assertion is not a JWT")
        # 1. Issuer: exact string match against the trusted list, before any
        #    key fetch, so another IdP's keys are never consulted.
        iss = unverified.get("iss")
        if not isinstance(iss, str) or iss not in self.config.trusted_issuers:
            raise OAuthError("invalid_grant", "untrusted issuer")
        # 4. typ header.
        if header.get("typ") != ID_JAG_TYP:
            raise OAuthError("invalid_grant", f"typ must be {ID_JAG_TYP}")
        # 2, 3, 5, 8. Keys via discovery; signature; aud; exp/iat/nbf.
        try:
            key = self._issuer_keys.signing_key(iss, assertion)
        except Exception as exc:
            logger.warning("key lookup for %s failed: %s", iss, exc)
            raise OAuthError("invalid_grant", "could not verify assertion signature")
        try:
            claims = jwt.decode(
                assertion, key, algorithms=_OKTA_ALGORITHMS,
                audience=self.config.issuer, issuer=iss, leeway=_MAX_SKEW,
                options={"require": ["exp", "iat", "iss", "aud", "sub", "client_id", "jti"]},
            )
        except jwt.PyJWTError as exc:
            raise OAuthError("invalid_grant", f"assertion rejected: {exc}")
        if int(claims["iat"]) > int(time.time()) + _MAX_SKEW:
            raise OAuthError("invalid_grant", "assertion issued in the future")
        # 6. Client.
        if claims.get("client_id") != client_id:
            raise OAuthError("invalid_grant", "assertion was not issued to this client")
        # 9. Replay: each jti from an issuer is accepted once.
        if not self._replay.check_and_remember(iss, str(claims["jti"]), int(claims["exp"])):
            raise OAuthError("invalid_grant", "assertion already used")
        return claims

    def _check_resource(self, form: dict[str, str], claims: dict[str, Any]) -> None:
        """Accept a request with or without resource; when present, it must be ours."""
        ours = {self.config.resource_url.rstrip("/"), self.config.issuer.rstrip("/")}
        values = [form["resource"]] if form.get("resource") else []
        claim = claims.get("resource")
        values += claim if isinstance(claim, list) else ([claim] if claim else [])
        for v in values:
            if str(v).rstrip("/") not in ours:
                raise OAuthError("invalid_target", f"resource {v!r} is not served here")

    def redeem(self, headers: dict[str, str], form: dict[str, str]) -> dict[str, Any]:
        grant = form.get("grant_type")
        if grant in ("authorization_code", "refresh_token") and self.interactive is not None:
            return self.interactive.redeem(headers, form)
        if grant != GRANT_JWT_BEARER:
            raise OAuthError("unsupported_grant_type", f"grant type {grant!r} is not supported")
        if not self.config.trusted_issuers:
            raise OAuthError("unsupported_grant_type", "this server accepts no identity assertions")
        client_id, secret = self._client_credentials(headers, form)
        client = self._authenticate_client(client_id, secret)
        assertion = form.get("assertion")
        if not assertion:
            raise OAuthError("invalid_request", "assertion is required")
        claims = self._validate_id_jag(assertion, client_id)
        self._check_resource(form, claims)

        # Grant the intersection of: what the ID-JAG carries, what the client
        # asked for (if it asked), what this client may have, what we offer.
        granted = set(_scope_list(claims.get("scope"))) & set(self.config.scopes)
        if client.get("scopes"):
            granted &= set(client["scopes"])
        requested = _scope_list(form.get("scope"))
        if requested:
            if not set(requested) <= granted:
                raise OAuthError("invalid_scope", "requested scope exceeds the grant")
            granted = set(requested)
        if not granted:
            raise OAuthError("invalid_scope", "no grantable scope")
        scope = " ".join(sorted(granted))

        access, lifetime = mint_access_token(
            self.config, self._key, sub=claims["sub"], client_id=client_id, scope=scope,
            idp_iss=claims["iss"], auth_method="xaa", email=claims.get("email"),
            extra={"id_jag_jti": claims.get("jti")},
        )
        if self._audit:
            self._audit.info(json.dumps({
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": "xaa_token_issued",
                "sub": claims["sub"], "email": claims.get("email"), "client_id": client_id,
                "idp_iss": claims["iss"], "scope": scope, "id_jag_jti": claims.get("jti"),
                "act": claims.get("act"),
            }))
        # No refresh_token for XAA, by design: the client presents a new ID-JAG.
        return {"access_token": access, "token_type": "Bearer", "expires_in": lifetime, "scope": scope}

    # -- HTTP handlers --

    async def token_endpoint(self, request: Request) -> JSONResponse:
        no_store = {"Cache-Control": "no-store", "Pragma": "no-cache"}
        ctype = request.headers.get("content-type", "")
        if not ctype.startswith("application/x-www-form-urlencoded"):
            return JSONResponse({"error": "invalid_request", "error_description": "form-encoded body required"},
                                status_code=400, headers=no_store)
        body = (await request.body()).decode()
        form = {k: v[0] for k, v in parse_qs(body, keep_blank_values=True).items()}
        try:
            # Issuer discovery and key fetch are blocking I/O on a cache miss.
            result = await anyio.to_thread.run_sync(self.redeem, dict(request.headers), form)
        except OAuthError as exc:
            if self._audit:
                self._audit.info(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                             "event": "token_denied", "grant_type": form.get("grant_type"),
                                             "error": exc.error,
                                             "detail": exc.description}))
            headers = dict(no_store)
            if exc.status == 401:
                headers["WWW-Authenticate"] = 'Basic realm="rubrik-mcp"'
            return JSONResponse({"error": exc.error, "error_description": exc.description},
                                status_code=exc.status, headers=headers)
        return JSONResponse(result, headers=no_store)

    def metadata(self) -> dict[str, Any]:
        # Trusted IdPs are deliberately not listed: that would publish customer relationships.
        return {
            "issuer": self.config.issuer,
            "token_endpoint": self.config.token_endpoint,
            "grant_types_supported": [GRANT_JWT_BEARER],
            "authorization_grant_profiles_supported": [PROFILE_ID_JAG],
            # "none" lets Claude present its client ID metadata document as a public client.
            "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
            "scopes_supported": self.config.scopes,
            **(self.interactive.metadata_fields() if self.interactive is not None else {}),
        } | ({"grant_types_supported": [GRANT_JWT_BEARER, *self.interactive.grant_types()]}
             if self.interactive is not None else {})

    async def metadata_endpoint(self, request: Request) -> JSONResponse:
        return JSONResponse(self.metadata())


# ---------------------------------------------------------------------------
# Access token check on /mcp
# ---------------------------------------------------------------------------

class LocalTokenVerifier(TokenVerifier):
    """Verify access tokens this server issued. Rejections go to the audit log."""

    def __init__(self, config: XaaConfig, public_key: Any, audit: logging.Logger | None = None):
        self._config = config
        self._pub = public_key
        self._audit = audit

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            claims = jwt.decode(
                token, self._pub, algorithms=[_ACCESS_TOKEN_ALG],
                audience=self._config.resource_url, issuer=self._config.issuer, leeway=_LEEWAY_SECONDS,
                options={"require": ["exp", "iat", "iss", "aud", "sub", "client_id"]},
            )
        except jwt.PyJWTError as exc:
            logger.info("rejected bearer token: %s", exc)
            if self._audit:
                # Unverified sub, for correlation only.
                try:
                    hint = jwt.decode(token, options={"verify_signature": False}).get("sub")
                except Exception:
                    hint = None
                self._audit.info(json.dumps({
                    "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "event": "bearer_token_rejected", "reason": str(exc)[:200], "unverified_sub": hint,
                }))
            return None
        return AccessToken(
            token=token, client_id=str(claims["client_id"]), scopes=_scope_list(claims.get("scope")),
            expires_at=int(claims["exp"]), resource=claims["aud"], subject=str(claims["sub"]),
            claims={k: claims[k] for k in ("iss", "idp_iss", "email", "jti") if k in claims},
        )


# ---------------------------------------------------------------------------
# Admin CLI: rubrik-mcp-xaa
# ---------------------------------------------------------------------------

def admin_main(argv: list[str] | None = None) -> None:
    import argparse
    parser = argparse.ArgumentParser(prog="rubrik-mcp-xaa", description="Manage the AI clients that may connect to rubrik-mcp over HTTP")
    sub = parser.add_subparsers(dest="cmd", required=True)
    add = sub.add_parser("add-client", help="register an AI client (XAA, OAuth sign-in, or both)")
    add.add_argument("client_id")
    add.add_argument("--scopes", default="", help="limit this client to these scopes (space/comma separated)")
    add.add_argument("--redirect-uri", action="append", default=[],
                     help="OAuth redirect URI of the AI client (repeat for more); needed for the sign-in flow")
    add.add_argument("--public", action="store_true", help="public client: no secret (PKCE only)")
    sub.add_parser("list-clients", help="list registered client IDs")
    args = parser.parse_args(argv)
    reg = ClientRegistry()
    if args.cmd == "add-client":
        scopes = [s for s in args.scopes.replace(",", " ").split() if s]
        secret = reg.add(args.client_id, scopes, redirect_uris=args.redirect_uri, public=args.public)
        print(f"client_id:     {args.client_id}")
        if secret:
            print(f"client_secret: {secret}\nStored hashed in {reg.path}. The secret is shown once.")
        else:
            print(f"Public client (no secret). Stored in {reg.path}.")
    else:
        for cid in reg._load():
            print(cid)
