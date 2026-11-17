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
    RUBRIK_MCP_OKTA_ORG       Okta org URL, e.g. https://integrator-123456.okta.com.
                              ID-JAGs come from the org authorization server.
    RUBRIK_MCP_RESOURCE_URL   MCP endpoint URL. Defaults to <issuer>/mcp.
    RUBRIK_MCP_SCOPES         Scopes this server grants, space/comma separated.
                              Default "rsc.read".
    RUBRIK_MCP_TOKEN_TTL      Access token lifetime in seconds. Default 900.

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
_LEEWAY_SECONDS = 30
_SIGNING_KEY_FILE = "xaa-signing-key.pem"
_CLIENTS_FILE = "xaa-clients.json"


class AuthConfigError(ValueError):
    """Raised when the HTTP auth configuration is missing or inconsistent."""


class OAuthError(Exception):
    def __init__(self, error: str, description: str, status: int = 400):
        super().__init__(description)
        self.error, self.description, self.status = error, description, status


def _is_loopback_url(url: str) -> bool:
    return url.startswith(("http://localhost", "http://127.0.0.1", "http://[::1]"))


def _check_url(name: str, value: str) -> None:
    if not value.startswith("https://") and not _is_loopback_url(value):
        raise AuthConfigError(f"{name} must be an https:// URL (got {value!r})")


@dataclass(frozen=True)
class XaaConfig:
    issuer: str
    okta_org: str
    resource_url: str
    scopes: list[str] = field(default_factory=lambda: ["rsc.read"])
    token_ttl: int = 900

    @property
    def okta_jwks_uri(self) -> str:
        # Org authorization server keys. Not /oauth2/default or any custom server.
        return f"{self.okta_org}/oauth2/v1/keys"

    @property
    def token_endpoint(self) -> str:
        return f"{self.issuer}/token"

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "XaaConfig":
        env = os.environ if env is None else env
        # The issuer is compared byte-for-byte with the ID-JAG aud, so keep it
        # exactly as configured apart from surrounding whitespace.
        issuer = (env.get("RUBRIK_MCP_ISSUER") or "").strip()
        okta_org = (env.get("RUBRIK_MCP_OKTA_ORG") or "").strip().rstrip("/")
        missing = [n for n, v in (("RUBRIK_MCP_ISSUER", issuer), ("RUBRIK_MCP_OKTA_ORG", okta_org)) if not v]
        if missing:
            raise AuthConfigError(f"missing required setting(s): {', '.join(missing)}")
        _check_url("RUBRIK_MCP_ISSUER", issuer)
        _check_url("RUBRIK_MCP_OKTA_ORG", okta_org)
        if "/oauth2/" in okta_org:
            raise AuthConfigError(
                "RUBRIK_MCP_OKTA_ORG must be the bare org URL (https://<org>.okta.com); "
                "ID-JAGs come from the org authorization server, not a custom one"
            )
        resource_url = (env.get("RUBRIK_MCP_RESOURCE_URL") or "").strip() or f"{issuer.rstrip('/')}/mcp"
        _check_url("RUBRIK_MCP_RESOURCE_URL", resource_url)
        scopes = [s for s in (env.get("RUBRIK_MCP_SCOPES") or "rsc.read").replace(",", " ").split() if s]
        try:
            ttl = int(env.get("RUBRIK_MCP_TOKEN_TTL") or 900)
        except ValueError:
            raise AuthConfigError("RUBRIK_MCP_TOKEN_TTL must be an integer number of seconds")
        if not 60 <= ttl <= 3600:
            raise AuthConfigError("RUBRIK_MCP_TOKEN_TTL must be between 60 and 3600 seconds")
        return cls(issuer=issuer, okta_org=okta_org, resource_url=resource_url, scopes=scopes, token_ttl=ttl)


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

    def add(self, client_id: str, scopes: list[str] | None = None) -> str:
        data = self._load()
        if client_id in data:
            raise AuthConfigError(f"client {client_id!r} already exists")
        secret = secrets.token_urlsafe(32)
        data[client_id] = {"secret_sha256": _hash_secret(secret), "scopes": scopes or None,
                           "created": int(time.time())}
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=2)
        os.replace(tmp, self.path)
        return secret


# ---------------------------------------------------------------------------
# ID-JAG redemption (the /token endpoint)
# ---------------------------------------------------------------------------

def _scope_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(s) for s in value]
    if isinstance(value, str):
        return value.split()
    return []


class XaaAuthorizationServer:
    def __init__(self, config: XaaConfig, signing_key: ec.EllipticCurvePrivateKey,
                 clients: ClientRegistry, okta_jwks: Any | None = None, audit: logging.Logger | None = None):
        self.config = config
        self._key = signing_key
        self._clients = clients
        self._okta_jwks = okta_jwks or jwt.PyJWKClient(
            config.okta_jwks_uri, cache_keys=True, lifespan=3600, timeout=10
        )
        self._audit = audit

    # -- client authentication (client_secret_basic or client_secret_post) --

    @staticmethod
    def _client_credentials(headers: dict[str, str], form: dict[str, str]) -> tuple[str, str]:
        auth = headers.get("authorization", "")
        if auth.lower().startswith("basic "):
            try:
                raw = base64.b64decode(auth[6:].strip()).decode()
                cid, _, sec = raw.partition(":")
            except Exception:
                raise OAuthError("invalid_client", "malformed Basic credentials", 401)
            return cid, sec
        if form.get("client_id") and form.get("client_secret"):
            return form["client_id"], form["client_secret"]
        raise OAuthError("invalid_client", "client authentication required", 401)

    # -- ID-JAG validation, in the order Okta's guide requires --

    def _validate_id_jag(self, assertion: str, client_id: str) -> dict[str, Any]:
        try:
            header = jwt.get_unverified_header(assertion)
            unverified = jwt.decode(assertion, options={"verify_signature": False})
        except jwt.PyJWTError:
            raise OAuthError("invalid_grant", "assertion is not a JWT")
        # 1. Bind the issuer before touching keys, so a token signed by some
        #    other IdP's keys can never be checked against our trusted JWKS.
        if unverified.get("iss") != self.config.okta_org:
            raise OAuthError("invalid_grant", "untrusted issuer")
        # 3. typ header.
        if header.get("typ") != ID_JAG_TYP:
            raise OAuthError("invalid_grant", f"typ must be {ID_JAG_TYP}")
        # 2, 4. Signature, aud, exp, iss.
        try:
            key = self._okta_jwks.get_signing_key_from_jwt(assertion)
            claims = jwt.decode(
                assertion, key.key, algorithms=_OKTA_ALGORITHMS,
                audience=self.config.issuer, issuer=self.config.okta_org,
                leeway=_LEEWAY_SECONDS, options={"require": ["exp", "iat", "iss", "aud", "sub", "client_id"]},
            )
        except jwt.PyJWTError as exc:
            raise OAuthError("invalid_grant", f"assertion rejected: {exc}")
        except Exception as exc:
            logger.warning("Okta key lookup failed: %s", exc)
            raise OAuthError("invalid_grant", "could not verify assertion signature")
        # 5. client_id must be the authenticated client.
        if claims.get("client_id") != client_id:
            raise OAuthError("invalid_grant", "assertion was not issued to this client")
        return claims

    def redeem(self, headers: dict[str, str], form: dict[str, str]) -> dict[str, Any]:
        if form.get("grant_type") != GRANT_JWT_BEARER:
            raise OAuthError("unsupported_grant_type", f"only {GRANT_JWT_BEARER} is supported")
        client_id, secret = self._client_credentials(headers, form)
        client = self._clients.authenticate(client_id, secret)
        if client is None:
            raise OAuthError("invalid_client", "unknown client or bad secret", 401)
        assertion = form.get("assertion")
        if not assertion:
            raise OAuthError("invalid_request", "assertion is required")
        claims = self._validate_id_jag(assertion, client_id)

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

        now = int(time.time())
        access = jwt.encode(
            {
                "iss": self.config.issuer, "aud": self.config.resource_url,
                "sub": claims["sub"], "client_id": client_id, "scope": scope,
                "iat": now, "exp": now + self.config.token_ttl, "jti": str(uuid.uuid4()),
                # Kept for audit: which IdP vouched for the user, and the ID-JAG used.
                "idp_iss": claims["iss"], "email": claims.get("email"), "id_jag_jti": claims.get("jti"),
            },
            self._key, algorithm=_ACCESS_TOKEN_ALG, headers={"typ": "at+jwt"},
        )
        if self._audit:
            self._audit.info(json.dumps({
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)), "event": "xaa_token_issued",
                "sub": claims["sub"], "email": claims.get("email"), "client_id": client_id,
                "scope": scope, "id_jag_jti": claims.get("jti"), "act": claims.get("act"),
            }))
        # No refresh_token, by design.
        return {"access_token": access, "token_type": "Bearer", "expires_in": self.config.token_ttl, "scope": scope}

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
            # Okta key fetch is blocking I/O on a cache miss.
            result = await anyio.to_thread.run_sync(self.redeem, dict(request.headers), form)
        except OAuthError as exc:
            if self._audit:
                self._audit.info(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                             "event": "xaa_token_denied", "error": exc.error,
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
            "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
            "scopes_supported": self.config.scopes,
        }

    async def metadata_endpoint(self, request: Request) -> JSONResponse:
        return JSONResponse(self.metadata())


# ---------------------------------------------------------------------------
# Access token check on /mcp
# ---------------------------------------------------------------------------

class LocalTokenVerifier(TokenVerifier):
    """Verify access tokens this server issued."""

    def __init__(self, config: XaaConfig, public_key: Any):
        self._config = config
        self._pub = public_key

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            claims = jwt.decode(
                token, self._pub, algorithms=[_ACCESS_TOKEN_ALG],
                audience=self._config.resource_url, issuer=self._config.issuer, leeway=_LEEWAY_SECONDS,
                options={"require": ["exp", "iat", "iss", "aud", "sub", "client_id"]},
            )
        except jwt.PyJWTError as exc:
            logger.info("rejected bearer token: %s", exc)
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
    parser = argparse.ArgumentParser(prog="rubrik-mcp-xaa", description="Manage XAA clients for rubrik-mcp")
    sub = parser.add_subparsers(dest="cmd", required=True)
    add = sub.add_parser("add-client", help="register an AI agent that may redeem ID-JAGs")
    add.add_argument("client_id")
    add.add_argument("--scopes", default="", help="limit this client to these scopes (space/comma separated)")
    sub.add_parser("list-clients", help="list registered client IDs")
    args = parser.parse_args(argv)
    reg = ClientRegistry()
    if args.cmd == "add-client":
        scopes = [s for s in args.scopes.replace(",", " ").split() if s]
        secret = reg.add(args.client_id, scopes)
        print(f"client_id:     {args.client_id}\nclient_secret: {secret}\n"
              f"Stored hashed in {reg.path}. The secret is shown once.")
    else:
        for cid in reg._load():
            print(cid)
