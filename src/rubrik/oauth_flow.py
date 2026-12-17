"""OIDC sign-in and the MCP OAuth authorization code flow for the HTTP transport.

Two things live here:

1. **SSO sign-in.** The server is an OIDC relying party of the customer's
   identity provider (Okta, Entra ID, or any OIDC provider). ``/login`` sends
   the user to the provider, ``/callback`` checks the ID token, and ``/`` shows
   a small landing page. An identity provider's app catalog (for example the
   Okta Integration Network) needs this sign-in to list the server as an SSO
   app.

2. **MCP OAuth.** AI clients that cannot use Cross App Access (for example with
   Entra ID, which does not issue ID-JAGs yet, or clients such as Copilot
   Studio) use the standard MCP authorization code flow with PKCE:
   ``/authorize`` signs the user in through (1), asks for consent, and returns
   a code; ``/token`` exchanges it for an access token and a rotating refresh
   token. The sign-in lasts ``RUBRIK_MCP_SESSION_HOURS`` (default 8).

Scopes on this path come from identity provider groups. Without
``RUBRIK_MCP_READ_GROUPS``, every user the provider lets sign in gets
``rsc.read``; with it, only members of the read, write or admin groups can sign
in. Members of the configured groups also get ``rsc.write`` or
``rsc.workflows.admin``. Limit who can sign in in the identity provider too
(app assignment).

Clients identify themselves in one of three ways: a Client ID Metadata
Document (CIMD, the client ID is an https URL, accepted only from hosts in
``RUBRIK_MCP_CIMD_ALLOWED_HOSTS``), a client an administrator
registered with ``rubrik-mcp-xaa add-client --redirect-uri ...``, or dynamic
client registration (DCR, off unless ``RUBRIK_MCP_DCR_ENABLED`` is true; it
then needs an RFC 7591 initial access token).

Configuration (environment):

    RUBRIK_MCP_OIDC_ISSUER         Identity provider issuer, e.g. https://acme.okta.com
                                   or https://login.microsoftonline.com/<tenant>/v2.0
    RUBRIK_MCP_OIDC_CLIENT_ID      Client ID of the app for this server in the provider
    RUBRIK_MCP_OIDC_CLIENT_SECRET_FILE
                                   File that holds its client secret (for example a
                                   mounted secret). The secret is not accepted from an
                                   environment variable.
    RUBRIK_MCP_OIDC_SCOPES         Scopes to request. Default "openid profile email".
                                   Okta needs "groups" added to send group names.
    RUBRIK_MCP_OIDC_GROUPS_CLAIM   ID token claim that holds groups. Default "groups".
    RUBRIK_MCP_READ_GROUPS         If set, only members of these groups (or of the
                                   write or admin groups) can sign in
    RUBRIK_MCP_WRITE_GROUPS        Groups whose members get rsc.write
    RUBRIK_MCP_WORKFLOW_ADMIN_GROUPS
                                   Groups whose members get rsc.workflows.admin
    RUBRIK_MCP_SESSION_HOURS       Sign-in lifetime for refresh tokens. Default 8.
    RUBRIK_MCP_CIMD_ALLOWED_HOSTS  Hosts whose Client ID Metadata Documents the server
                                   accepts, e.g. "claude.ai" (exact host names, space or
                                   comma separated). Unset: CIMD clients are refused.
    RUBRIK_MCP_DCR_ENABLED         "true" to allow dynamic client registration.
    RUBRIK_MCP_DCR_INITIAL_ACCESS_TOKEN_FILE
                                   File that holds the initial access token a client
                                   must send (Authorization: Bearer) to /register.
                                   Required when DCR is on.

State (sign-in sessions, codes, refresh tokens) is kept in memory, so one
server process holds it. More than one replica needs a shared store.
"""

from __future__ import annotations

import base64
import hashlib
import html
import ipaddress
import json
import logging
import os
import secrets
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urlencode, urlparse

import anyio
import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from rubrik.http_auth import (
    AuthConfigError, ClientRegistry, OAuthError, XaaConfig,
    _check_key_file_mode, _check_url, _scope_list, _split, audit_event, check_redirect_uri, mint_access_token,
    remember_client_ip, scopes_from_groups,
)

logger = logging.getLogger(__name__)

_SESSION_COOKIE = "rubrik_mcp_session"
_CODE_TTL = 60
_LOGIN_TTL = 600
_ID_TOKEN_ALGORITHMS = ["RS256", "RS384", "RS512", "ES256", "ES384", "ES512"]


def _now() -> int:
    return int(time.time())


def _truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in ("1", "true", "yes", "on")


def _read_secret_file(var: str, label: str, env) -> str:
    """A secret from the file named by env[var]. Empty string when var is unset.

    The file must not be readable by other users. Secrets come from files (for
    example a mounted Kubernetes secret), never from environment variables, so
    they stay out of the process environment and the container definition.
    """
    from pathlib import Path
    file_name = (env.get(var) or "").strip()
    if not file_name:
        return ""
    path = Path(file_name).expanduser()
    if not path.is_file():
        raise AuthConfigError(f"{label} file {path} does not exist")
    _check_key_file_mode(path)
    secret = path.read_text().strip()
    if not secret:
        raise AuthConfigError(f"{label} file {path} is empty")
    return secret


def _read_oidc_client_secret(env) -> str:
    """The OIDC client secret, from RUBRIK_MCP_OIDC_CLIENT_SECRET_FILE only."""
    if (env.get("RUBRIK_MCP_OIDC_CLIENT_SECRET") or "").strip():
        raise AuthConfigError(
            "RUBRIK_MCP_OIDC_CLIENT_SECRET is not accepted: put the secret in a file that only the "
            "server's user can read, and set RUBRIK_MCP_OIDC_CLIENT_SECRET_FILE to its path")
    return _read_secret_file("RUBRIK_MCP_OIDC_CLIENT_SECRET_FILE", "OIDC client secret", env)


@dataclass(frozen=True)
class OidcConfig:
    issuer: str
    client_id: str
    client_secret: str
    scopes: list[str] = field(default_factory=lambda: ["openid", "profile", "email"])
    groups_claim: str = "groups"
    write_groups: list[str] = field(default_factory=list)
    admin_groups: list[str] = field(default_factory=list)
    session_hours: int = 8
    dcr_enabled: bool = False
    read_groups: list[str] = field(default_factory=list)
    dcr_initial_access_token: str = ""
    cimd_allowed_hosts: list[str] = field(default_factory=list)

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "OidcConfig | None":
        """Return the config, or None when OIDC sign-in is not configured."""
        env = os.environ if env is None else env
        issuer = (env.get("RUBRIK_MCP_OIDC_ISSUER") or "").strip()
        if not issuer:
            return None
        client_id = (env.get("RUBRIK_MCP_OIDC_CLIENT_ID") or "").strip()
        client_secret = _read_oidc_client_secret(env)
        missing = [n for n, v in (("RUBRIK_MCP_OIDC_CLIENT_ID", client_id),
                                  ("RUBRIK_MCP_OIDC_CLIENT_SECRET_FILE", client_secret)) if not v]
        if missing:
            raise AuthConfigError(f"OIDC sign-in needs: {', '.join(missing)}")
        _check_url("RUBRIK_MCP_OIDC_ISSUER", issuer)
        scopes = _split(env.get("RUBRIK_MCP_OIDC_SCOPES")) or ["openid", "profile", "email"]
        if "openid" not in scopes:
            scopes.insert(0, "openid")
        try:
            hours = int(env.get("RUBRIK_MCP_SESSION_HOURS") or 8)
        except ValueError:
            raise AuthConfigError("RUBRIK_MCP_SESSION_HOURS must be a whole number of hours")
        if not 1 <= hours <= 24 * 30:
            raise AuthConfigError("RUBRIK_MCP_SESSION_HOURS must be between 1 and 720")
        dcr_enabled = _truthy(env.get("RUBRIK_MCP_DCR_ENABLED"))
        dcr_token = ""
        if dcr_enabled:
            dcr_token = _read_secret_file("RUBRIK_MCP_DCR_INITIAL_ACCESS_TOKEN_FILE", "DCR initial access token", env)
            if not dcr_token:
                raise AuthConfigError(
                    "RUBRIK_MCP_DCR_ENABLED needs RUBRIK_MCP_DCR_INITIAL_ACCESS_TOKEN_FILE: /register must not "
                    "accept registrations from anyone who can reach it")
            if len(dcr_token) < 32:
                raise AuthConfigError("the DCR initial access token must be at least 32 characters")
        return cls(
            issuer=issuer, client_id=client_id, client_secret=client_secret, scopes=scopes,
            groups_claim=(env.get("RUBRIK_MCP_OIDC_GROUPS_CLAIM") or "groups").strip(),
            write_groups=_split(env.get("RUBRIK_MCP_WRITE_GROUPS")),
            admin_groups=_split(env.get("RUBRIK_MCP_WORKFLOW_ADMIN_GROUPS")),
            session_hours=hours, dcr_enabled=dcr_enabled,
            read_groups=_split(env.get("RUBRIK_MCP_READ_GROUPS")), dcr_initial_access_token=dcr_token,
            cimd_allowed_hosts=[h.lower().rstrip(".") for h in _split(env.get("RUBRIK_MCP_CIMD_ALLOWED_HOSTS"))],
        )

    def scopes_for(self, groups: list[str]) -> set[str]:
        return scopes_from_groups(groups, self.write_groups, self.admin_groups, self.read_groups)


# ---------------------------------------------------------------------------
# Small in-memory stores
# ---------------------------------------------------------------------------

class TTLStore:
    """Thread-safe dict whose entries expire. One process only."""

    def __init__(self):
        self._data: dict[str, tuple[int, Any]] = {}
        self._lock = threading.Lock()

    def put(self, key: str, value: Any, ttl: int) -> None:
        with self._lock:
            self._prune()
            self._data[key] = (_now() + ttl, value)

    def get(self, key: str) -> Any:
        with self._lock:
            item = self._data.get(key)
            if not item or item[0] <= _now():
                self._data.pop(key, None)
                return None
            return item[1]

    def pop(self, key: str) -> Any:
        with self._lock:
            item = self._data.pop(key, None)
            return item[1] if item and item[0] > _now() else None

    def delete_where(self, predicate: Callable[[Any], bool]) -> int:
        with self._lock:
            doomed = [k for k, (_, v) in self._data.items() if predicate(v)]
            for k in doomed:
                del self._data[k]
            return len(doomed)

    def _prune(self) -> None:
        if len(self._data) > 2000:
            now = _now()
            self._data = {k: v for k, v in self._data.items() if v[0] > now}


# ---------------------------------------------------------------------------
# The customer's identity provider (OIDC relying party)
# ---------------------------------------------------------------------------

class OidcProvider:
    """Discovery, the authorization redirect, the code exchange, and ID token checks."""

    def __init__(self, config: OidcConfig, http_get: Callable | None = None,
                 http_post: Callable | None = None, jwks_client: Any = None):
        import httpx
        self.config = config
        self._get = http_get or (lambda url: httpx.get(url, timeout=10))
        self._post = http_post or (lambda url, **kw: httpx.post(url, timeout=10, **kw))
        self._jwks = jwks_client
        self._doc: dict[str, Any] | None = None

    def discovery(self) -> dict[str, Any]:
        if self._doc is None:
            r = self._get(f"{self.config.issuer}/.well-known/openid-configuration")
            r.raise_for_status()
            doc = r.json()
            if doc.get("issuer") != self.config.issuer:
                raise AuthConfigError("identity provider discovery issuer does not match RUBRIK_MCP_OIDC_ISSUER")
            for k in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
                if not str(doc.get(k, "")).startswith("https://"):
                    raise AuthConfigError(f"identity provider discovery has no https {k}")
            self._doc = doc
        return self._doc

    def authorization_url(self, redirect_uri: str, state: str, nonce: str, code_challenge: str) -> str:
        params = {
            "client_id": self.config.client_id, "response_type": "code", "redirect_uri": redirect_uri,
            "scope": " ".join(self.config.scopes), "state": state, "nonce": nonce,
            "code_challenge": code_challenge, "code_challenge_method": "S256",
        }
        return f"{self.discovery()['authorization_endpoint']}?{urlencode(params)}"

    def exchange_code(self, code: str, redirect_uri: str, code_verifier: str) -> str:
        """Exchange the provider's code for an ID token (returned unverified)."""
        doc = self.discovery()
        data = {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri,
                "code_verifier": code_verifier}
        methods = doc.get("token_endpoint_auth_methods_supported") or ["client_secret_basic"]
        kwargs: dict[str, Any] = {}
        if "client_secret_basic" in methods:
            kwargs["auth"] = (self.config.client_id, self.config.client_secret)
        else:
            data |= {"client_id": self.config.client_id, "client_secret": self.config.client_secret}
        r = self._post(doc["token_endpoint"], data=data, **kwargs)
        if r.status_code != 200:
            raise OAuthError("access_denied", f"identity provider refused the code ({r.status_code})")
        id_token = r.json().get("id_token")
        if not id_token:
            raise OAuthError("access_denied", "identity provider returned no ID token")
        return id_token

    def verify_id_token(self, id_token: str, nonce: str) -> dict[str, Any]:
        if self._jwks is None:
            self._jwks = jwt.PyJWKClient(self.discovery()["jwks_uri"], cache_keys=True, lifespan=3600, timeout=10)
        key = self._jwks.get_signing_key_from_jwt(id_token).key
        claims = jwt.decode(
            id_token, key, algorithms=_ID_TOKEN_ALGORITHMS, audience=self.config.client_id,
            issuer=self.config.issuer, leeway=60, options={"require": ["exp", "iat", "iss", "aud", "sub"]},
        )
        if claims.get("nonce") != nonce:
            raise OAuthError("access_denied", "ID token nonce does not match")
        return claims


# ---------------------------------------------------------------------------
# Client ID Metadata Documents
# ---------------------------------------------------------------------------

class CimdResolver:
    """Fetch and cache Client ID Metadata Documents (client ID = https URL).

    Fetches only https URLs whose host resolves to public addresses, does not
    follow redirects, and caps the response size.
    """

    def __init__(self, fetch: Callable[[str], dict[str, Any]] | None = None, ttl: int = 3600):
        self._fetch = fetch or self._http_fetch
        self._cache = TTLStore()
        self._ttl = ttl

    @staticmethod
    def is_cimd(client_id: str) -> bool:
        return client_id.startswith("https://")

    @staticmethod
    def check_url(url: str) -> None:
        """Syntax check only: a plain https URL with a host and no credentials."""
        u = urlparse(url)
        if u.scheme != "https" or not u.hostname or u.username or u.password:
            raise OAuthError("invalid_client", "client ID metadata URL must be a plain https URL")

    @staticmethod
    def _check_host(url: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
        """Resolve the host once and return an address to connect to.

        Every address must be public. The caller connects to the returned
        address, so a second DNS lookup (DNS rebinding) cannot send the
        request somewhere else.
        """
        CimdResolver.check_url(url)
        u = urlparse(url)
        try:
            infos = socket.getaddrinfo(u.hostname, u.port or 443, proto=socket.IPPROTO_TCP)
        except socket.gaierror:
            raise OAuthError("invalid_client", "client ID metadata host does not resolve")
        addresses = [ipaddress.ip_address(info[4][0]) for info in infos]
        if not addresses or not all(ip.is_global for ip in addresses):
            raise OAuthError("invalid_client", "client ID metadata host is not a public address")
        return addresses[0]

    @staticmethod
    def _pinned_request(url: str, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> tuple[str, dict[str, str], dict[str, Any]]:
        """URL, headers and httpx extensions that connect to `ip` but keep the
        original host name for the Host header, SNI and certificate checks."""
        u = urlparse(url)
        host = u.hostname or ""
        addr = f"[{ip}]" if ip.version == 6 else str(ip)
        netloc = f"{addr}:{u.port}" if u.port else addr
        pinned = u._replace(netloc=netloc).geturl()
        host_header = f"{host}:{u.port}" if u.port else host
        return pinned, {"Accept": "application/json", "Host": host_header}, {"sni_hostname": host}

    def _http_fetch(self, url: str) -> dict[str, Any]:
        import httpx
        ip = self._check_host(url)
        pinned, headers, extensions = self._pinned_request(url, ip)
        with httpx.Client(timeout=5, follow_redirects=False) as c:
            r = c.get(pinned, headers=headers, extensions=extensions)
        if r.status_code != 200 or len(r.content) > 64 * 1024:
            raise OAuthError("invalid_client", "could not read the client ID metadata document")
        return r.json()

    def resolve(self, client_id: str) -> dict[str, Any]:
        cached = self._cache.get(client_id)
        if cached is not None:
            return cached
        try:
            doc = self._fetch(client_id)
        except OAuthError:
            raise
        except Exception as exc:
            logger.info("CIMD fetch for %s failed: %s", client_id, exc)
            raise OAuthError("invalid_client", "could not read the client ID metadata document")
        if not isinstance(doc, dict) or doc.get("client_id") != client_id:
            raise OAuthError("invalid_client", "client ID metadata document does not match the client ID")
        uris = doc.get("redirect_uris")
        if not isinstance(uris, list) or not all(isinstance(u, str) for u in uris) or not uris:
            raise OAuthError("invalid_client", "client ID metadata document has no redirect_uris")
        client = {"client_id": client_id, "redirect_uris": uris, "public": True, "cimd": True,
                  "client_name": str(doc.get("client_name") or urlparse(client_id).hostname)}
        self._cache.put(client_id, client, self._ttl)
        return client


# ---------------------------------------------------------------------------
# The interactive flow
# ---------------------------------------------------------------------------

def _pkce_challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


def _page(title: str, body: str, status: int = 200) -> HTMLResponse:
    return HTMLResponse(
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        f"<title>{html.escape(title)}</title>"
        "<style>body{font-family:system-ui,sans-serif;max-width:40rem;margin:3rem auto;padding:0 1rem;"
        "line-height:1.5;color:#1f2328}code{background:#f3f4f6;padding:.1rem .3rem;border-radius:4px}"
        "button{font:inherit;padding:.5rem 1rem;margin-right:.5rem;border-radius:6px;border:1px solid #888;"
        "cursor:pointer}button.primary{background:#0b5cad;color:#fff;border-color:#0b5cad}</style>"
        f"</head><body><h1>{html.escape(title)}</h1>{body}</body></html>",
        status_code=status,
        headers={"Cache-Control": "no-store", "X-Frame-Options": "DENY",
                 "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'"},
    )


class InteractiveAuth:
    def __init__(self, xaa: XaaConfig, oidc: OidcConfig, signing_key: ec.EllipticCurvePrivateKey,
                 clients: ClientRegistry, provider: OidcProvider | None = None,
                 cimd: CimdResolver | None = None, audit: logging.Logger | None = None,
                 revoked: Any = None):
        self.xaa = xaa
        self._revoked = revoked   # http_auth.RevokedUsers, or None
        self.oidc = oidc
        self._key = signing_key
        self._clients = clients
        self.provider = provider or OidcProvider(oidc)
        self.cimd = cimd or CimdResolver()
        self._audit = audit
        self._pending = TTLStore()    # state -> pending sign-in at the identity provider
        self._sessions = TTLStore()   # cookie -> signed-in user
        self._requests = TTLStore()   # request id -> /authorize request awaiting consent
        self._codes = TTLStore()      # code -> authorization grant
        self._refresh = TTLStore()    # refresh token -> grant (rotating)

    # -- helpers ------------------------------------------------------------

    @property
    def _base(self) -> str:
        return self.xaa.issuer.rstrip("/")

    @property
    def callback_url(self) -> str:
        return f"{self._base}/callback"

    def _log(self, event: str, **fields: Any) -> None:
        audit_event(self._audit, event, **fields)

    def _user_revoked(self, user: dict[str, Any]) -> bool:
        return self._revoked is not None and self._revoked.is_revoked(user["sub"], user.get("signed_in"))

    def _session(self, request: Request) -> dict[str, Any] | None:
        sid = request.cookies.get(_SESSION_COOKIE)
        user = self._sessions.get(sid) if sid else None
        if user is not None and self._user_revoked(user):
            self._sessions.pop(sid)
            return None
        return user

    def _set_session_cookie(self, response: Response, sid: str) -> None:
        response.set_cookie(_SESSION_COOKIE, sid, max_age=self.oidc.session_hours * 3600, httponly=True,
                            secure=self.xaa.issuer.startswith("https://"), samesite="lax", path="/")

    def grant_types(self) -> list[str]:
        return ["authorization_code", "refresh_token"]

    def metadata_fields(self) -> dict[str, Any]:
        fields: dict[str, Any] = {
            "authorization_endpoint": f"{self._base}/authorize",
            "response_types_supported": ["code"],
            "code_challenge_methods_supported": ["S256"],
            "client_id_metadata_document_supported": bool(self.oidc.cimd_allowed_hosts),
            "authorization_response_iss_parameter_supported": True,
        }
        if self.oidc.dcr_enabled:
            fields["registration_endpoint"] = f"{self._base}/register"
        return fields

    def _check_cimd_allowed(self, client_id: str) -> None:
        """Accept a CIMD client only from a host the operator listed.

        Anyone can publish a metadata document that copies a known client's
        name but lists their own redirect URI. Without this list, the consent
        page would be the only defence against that.
        """
        host = (urlparse(client_id).hostname or "").lower().rstrip(".")
        if host and host in self.oidc.cimd_allowed_hosts:
            return
        self._log("cimd_client_refused", client_id=client_id[:300], host=host or None)
        if not self.oidc.cimd_allowed_hosts:
            raise OAuthError("invalid_client", "this server does not accept clients that identify with a metadata "
                             "URL; ask your administrator to set RUBRIK_MCP_CIMD_ALLOWED_HOSTS or register the client")
        raise OAuthError("invalid_client", f"clients from {host or 'this URL'} are not allowed on this server; ask "
                         "your administrator to add the host to RUBRIK_MCP_CIMD_ALLOWED_HOSTS")

    def _client(self, client_id: str) -> dict[str, Any]:
        if self.cimd.is_cimd(client_id):
            self._check_cimd_allowed(client_id)
            return self.cimd.resolve(client_id)
        entry = self._clients.get(client_id)
        if not entry or not entry.get("redirect_uris"):
            raise OAuthError("invalid_client", "unknown client, or a client with no redirect URIs")
        return {"client_id": client_id, **entry}

    # -- SSO sign-in ----------------------------------------------------------

    async def login(self, request: Request) -> Response:
        nxt = request.query_params.get("next", "/")
        if not nxt.startswith("/") or nxt.startswith("//"):
            nxt = "/"
        state, nonce, verifier = (secrets.token_urlsafe(24) for _ in range(3))
        self._pending.put(state, {"nonce": nonce, "verifier": verifier, "next": nxt}, _LOGIN_TTL)
        url = await anyio.to_thread.run_sync(
            self.provider.authorization_url, self.callback_url, state, nonce, _pkce_challenge(verifier))
        return RedirectResponse(url, status_code=302)

    async def callback(self, request: Request) -> Response:
        remember_client_ip(request)
        q = request.query_params
        pending = self._pending.pop(q.get("state", ""))
        if pending is None:
            return _page("Sign-in failed", "<p>The sign-in request expired or is not valid. "
                         "<a href='/login'>Sign in again</a>.</p>", 400)
        if q.get("error"):
            self._log("sso_sign_in_failed", error=q.get("error"), detail=q.get("error_description"))
            return _page("Sign-in failed", f"<p>The identity provider said: "
                         f"<code>{html.escape(q.get('error_description') or q.get('error'))}</code></p>", 403)
        try:
            id_token = await anyio.to_thread.run_sync(
                self.provider.exchange_code, q.get("code", ""), self.callback_url, pending["verifier"])
            claims = await anyio.to_thread.run_sync(self.provider.verify_id_token, id_token, pending["nonce"])
        except (OAuthError, jwt.PyJWTError) as exc:
            self._log("sso_sign_in_failed", error=str(exc)[:200])
            return _page("Sign-in failed", "<p>The sign-in could not be verified. "
                         "<a href='/login'>Sign in again</a>.</p>", 403)
        groups = claims.get(self.oidc.groups_claim) or []
        groups = [str(g) for g in groups] if isinstance(groups, list) else []
        scopes = self.oidc.scopes_for(groups)
        if not scopes:
            # RUBRIK_MCP_READ_GROUPS is set and the user is in none of the groups.
            self._log("sso_sign_in_denied", sub=str(claims["sub"]),
                      email=claims.get("email") or claims.get("preferred_username"), idp_iss=self.oidc.issuer,
                      reason="not in a read, write or admin group")
            return _page("No access", "<p>Your account is not in a group that may use this Rubrik MCP server. "
                         "Ask your administrator for access.</p>", 403)
        user = {"sub": str(claims["sub"]), "email": claims.get("email") or claims.get("preferred_username"),
                "name": claims.get("name"), "groups": groups, "iss": self.oidc.issuer,
                "signed_in": _now(), "expires": _now() + self.oidc.session_hours * 3600}
        sid = secrets.token_urlsafe(32)
        self._sessions.put(sid, user, self.oidc.session_hours * 3600)
        self._log("sso_sign_in", sub=user["sub"], email=user["email"], idp_iss=user["iss"],
                  scopes=sorted(scopes))
        response = RedirectResponse(pending["next"], status_code=302)
        self._set_session_cookie(response, sid)
        return response

    async def logout(self, request: Request) -> Response:
        sid = request.cookies.get(_SESSION_COOKIE)
        if sid:
            self._sessions.pop(sid)
        response = _page("Signed out", "<p>You are signed out of Rubrik MCP. <a href='/login'>Sign in</a>.</p>")
        response.delete_cookie(_SESSION_COOKIE, path="/")
        return response

    async def home(self, request: Request) -> Response:
        user = self._session(request)
        if not user:
            return _page("Rubrik MCP", "<p>Sign in with your organization's identity provider to see "
                         "how to connect an AI client.</p><p><a href='/login'>Sign in</a></p>")
        scopes = " ".join(sorted(self.oidc.scopes_for(user["groups"])))
        who = html.escape(user.get("email") or user.get("name") or user["sub"])
        return _page("Rubrik MCP", (
            f"<p>You are signed in as <strong>{who}</strong>.</p>"
            f"<p>To connect an AI client, add this MCP server URL:<br><code>{html.escape(self.xaa.resource_url)}"
            "</code></p>"
            f"<p>Your access: <code>{html.escape(scopes)}</code></p>"
            "<p><a href='/logout'>Sign out</a></p>"))

    # -- /authorize -------------------------------------------------------------

    def _authorize_error(self, redirect_uri: str, state: str | None, error: str, desc: str) -> Response:
        params = {"error": error, "error_description": desc, "iss": self.xaa.issuer}
        if state:
            params["state"] = state
        sep = "&" if "?" in redirect_uri else "?"
        return RedirectResponse(f"{redirect_uri}{sep}{urlencode(params)}", status_code=302)

    async def authorize(self, request: Request) -> Response:
        remember_client_ip(request)
        if request.method == "POST":
            return await self._consent_decision(request)
        q = dict(request.query_params)
        client_id, redirect_uri = q.get("client_id", ""), q.get("redirect_uri", "")
        # A CIMD client means an outbound fetch of a caller-chosen URL. Do not
        # let anonymous callers trigger it: check the syntax only, sign the
        # user in first, and fetch when they come back to this URL.
        if self.cimd.is_cimd(client_id) and not self._session(request):
            try:
                self.cimd.check_url(client_id)
                self._check_cimd_allowed(client_id)
            except OAuthError as exc:
                return _page("Cannot connect", f"<p>{html.escape(exc.description)}</p>", 400)
            return RedirectResponse(f"/login?{urlencode({'next': str(request.url.path) + '?' + request.url.query})}",
                                    status_code=302)
        # Until the client and redirect URI are known good, show errors here
        # rather than redirecting anywhere.
        try:
            client = await anyio.to_thread.run_sync(self._client, client_id)
        except OAuthError as exc:
            return _page("Cannot connect", f"<p>{html.escape(exc.description)}</p>", 400)
        if redirect_uri not in client["redirect_uris"]:
            return _page("Cannot connect", "<p>The redirect URI is not registered for this client.</p>", 400)
        state = q.get("state")
        if q.get("response_type") != "code":
            return self._authorize_error(redirect_uri, state, "unsupported_response_type", "only code is supported")
        if q.get("code_challenge_method") != "S256" or not q.get("code_challenge"):
            return self._authorize_error(redirect_uri, state, "invalid_request", "PKCE with S256 is required")
        resource = q.get("resource")
        if resource and resource.rstrip("/") not in {self.xaa.resource_url.rstrip("/"), self._base}:
            return self._authorize_error(redirect_uri, state, "invalid_target", "resource is not served here")

        user = self._session(request)
        if not user:
            return RedirectResponse(f"/login?{urlencode({'next': str(request.url.path) + '?' + request.url.query})}",
                                    status_code=302)

        granted = self.oidc.scopes_for(user["groups"]) & set(self.xaa.scopes)
        if client.get("scopes"):
            granted &= set(client["scopes"])
        requested = set(_scope_list(q.get("scope"))) & set(self.xaa.scopes)
        if requested:
            granted &= requested
        if not granted:
            return self._authorize_error(redirect_uri, state, "invalid_scope", "no scope can be granted")

        req = {"client": client, "redirect_uri": redirect_uri, "state": state, "user": user,
               "scope": " ".join(sorted(granted)), "code_challenge": q["code_challenge"],
               "csrf": secrets.token_urlsafe(16), "sid": request.cookies.get(_SESSION_COOKIE)}
        # Administrator-registered clients are trusted; CIMD and DCR clients need consent.
        if not (client.get("cimd") or client.get("dynamic")):
            return self._issue_code(req)
        rid = secrets.token_urlsafe(16)
        self._requests.put(rid, req, _LOGIN_TTL)
        name = html.escape(client.get("client_name") or client_id)
        host = html.escape(urlparse(redirect_uri).hostname or redirect_uri)
        who = html.escape(user.get("email") or user["sub"])
        if client.get("cimd"):
            origin = (f"<p>Published by <strong>{html.escape(urlparse(client_id).hostname or client_id)}</strong> "
                      "(a host your administrator allows).</p>")
        else:
            origin = "<p><strong>Registered itself</strong> with this server. Its name is not verified.</p>"
        return _page("Allow access?", (
            f"<p><strong>{name}</strong> wants to use Rubrik MCP as <strong>{who}</strong>.</p>{origin}"
            f"<p>Access: <code>{html.escape(req['scope'])}</code><br>It will return to <code>{host}</code>.</p>"
            "<form method='post' action='/authorize'>"
            f"<input type='hidden' name='request_id' value='{rid}'>"
            f"<input type='hidden' name='csrf' value='{req['csrf']}'>"
            "<button class='primary' name='decision' value='allow'>Allow</button>"
            "<button name='decision' value='deny'>Deny</button></form>"))

    async def _consent_decision(self, request: Request) -> Response:
        form = await request.form()
        req = self._requests.pop(str(form.get("request_id", "")))
        if not req or req["sid"] != request.cookies.get(_SESSION_COOKIE) \
                or not secrets.compare_digest(str(form.get("csrf", "")), req["csrf"]):
            return _page("Cannot connect", "<p>The request expired or is not valid.</p>", 400)
        if form.get("decision") != "allow":
            self._log("oauth_consent_denied", sub=req["user"]["sub"], client_id=req["client"]["client_id"])
            return self._authorize_error(req["redirect_uri"], req["state"], "access_denied", "the user denied access")
        self._log("oauth_consent_approved", sub=req["user"]["sub"], email=req["user"].get("email"),
                  client_id=req["client"]["client_id"], scope=req["scope"],
                  redirect_host=urlparse(req["redirect_uri"]).hostname)
        return self._issue_code(req)

    def _issue_code(self, req: dict[str, Any]) -> Response:
        code = secrets.token_urlsafe(32)
        self._codes.put(code, {k: req[k] for k in ("client", "redirect_uri", "user", "scope", "code_challenge")},
                        _CODE_TTL)
        self._log("oauth_code_issued", sub=req["user"]["sub"], client_id=req["client"]["client_id"],
                  scope=req["scope"], redirect_host=urlparse(req["redirect_uri"]).hostname)
        params = {"code": code, "iss": self.xaa.issuer}
        if req["state"]:
            params["state"] = req["state"]
        sep = "&" if "?" in req["redirect_uri"] else "?"
        return RedirectResponse(f"{req['redirect_uri']}{sep}{urlencode(params)}", status_code=302)

    # -- /token: authorization_code and refresh_token ----------------------------

    def _authenticate(self, headers: dict[str, str], form: dict[str, str], client: dict[str, Any]) -> None:
        """Public clients send only client_id; confidential clients must prove the secret."""
        from rubrik.http_auth import XaaAuthorizationServer
        cid, secret = XaaAuthorizationServer._client_credentials(headers, form)
        if cid != client["client_id"]:
            raise OAuthError("invalid_client", "client_id does not match the grant", 401)
        if client.get("public") or client.get("cimd"):
            return
        if not secret or self._clients.authenticate(cid, secret) is None:
            raise OAuthError("invalid_client", "client authentication failed", 401)

    def _tokens(self, grant: dict[str, Any], family: str, session_expires: int,
                grant_type: str = "authorization_code") -> dict[str, Any]:
        user, client = grant["user"], grant["client"]
        if self._user_revoked(user):
            dropped = self._refresh.delete_where(lambda e: e["family"] == family)
            self._log("oauth_token_denied_revoked_user", sub=user["sub"], client_id=client["client_id"],
                      grant_type=grant_type, revoked=dropped)
            raise OAuthError("invalid_grant", "this user's access was revoked; sign in again")
        remaining = session_expires - _now()
        if remaining <= 0:
            raise OAuthError("invalid_grant", "the sign-in has expired; sign in again")
        access, lifetime = mint_access_token(
            self.xaa, self._key, sub=user["sub"], client_id=client["client_id"], scope=grant["scope"],
            idp_iss=user["iss"], auth_method="oauth", email=user.get("email"), ttl=remaining)
        refresh = secrets.token_urlsafe(32)
        self._refresh.put(refresh, {"grant": grant, "family": family, "session_expires": session_expires,
                                    "used": False}, remaining)
        self._log("oauth_token_issued", grant_type=grant_type, sub=user["sub"], email=user.get("email"),
                  client_id=client["client_id"], idp_iss=user["iss"], scope=grant["scope"])
        return {"access_token": access, "token_type": "Bearer", "expires_in": lifetime,
                "refresh_token": refresh, "scope": grant["scope"]}

    def redeem(self, headers: dict[str, str], form: dict[str, str]) -> dict[str, Any]:
        if form.get("grant_type") == "authorization_code":
            grant = self._codes.pop(form.get("code", ""))
            if grant is None:
                raise OAuthError("invalid_grant", "the code is not valid, expired, or was already used")
            self._authenticate(headers, form, grant["client"])
            if form.get("redirect_uri") != grant["redirect_uri"]:
                raise OAuthError("invalid_grant", "redirect_uri does not match")
            verifier = form.get("code_verifier", "")
            if not verifier or not secrets.compare_digest(_pkce_challenge(verifier), grant["code_challenge"]):
                raise OAuthError("invalid_grant", "PKCE verification failed")
            return self._tokens(grant, family=secrets.token_urlsafe(16), session_expires=grant["user"]["expires"])

        # refresh_token: rotate on each use; reuse of an old token revokes the family.
        token = form.get("refresh_token", "")
        entry = self._refresh.get(token)
        if entry is None:
            raise OAuthError("invalid_grant", "the refresh token is not valid or has expired")
        self._authenticate(headers, form, entry["grant"]["client"])
        if entry["used"]:
            revoked = self._refresh.delete_where(lambda e: e["family"] == entry["family"])
            self._log("oauth_refresh_reuse", sub=entry["grant"]["user"]["sub"],
                      client_id=entry["grant"]["client"]["client_id"], revoked=revoked)
            raise OAuthError("invalid_grant", "the refresh token was already used; sign in again")
        entry["used"] = True
        return self._tokens(entry["grant"], family=entry["family"], session_expires=entry["session_expires"],
                            grant_type="refresh_token")

    # -- dynamic client registration ---------------------------------------------

    async def register(self, request: Request) -> Response:
        no_store = {"Cache-Control": "no-store"}
        remember_client_ip(request)
        if not self.oidc.dcr_enabled:
            return JSONResponse({"error": "invalid_request", "error_description": "dynamic registration is off"},
                                status_code=404, headers=no_store)
        # RFC 7591 section 3: registration needs the initial access token.
        auth = request.headers.get("authorization", "")
        presented = auth[7:].strip() if auth[:7].lower() == "bearer " else ""
        if not presented or not secrets.compare_digest(presented, self.oidc.dcr_initial_access_token):
            self._log("dcr_registration_denied", reason="missing or wrong initial access token")
            return JSONResponse({"error": "invalid_token", "error_description": "an initial access token is required"},
                                status_code=401, headers={**no_store, "WWW-Authenticate": 'Bearer realm="rubrik-mcp"'})
        try:
            body = await request.json()
            uris = body.get("redirect_uris")
            if not isinstance(uris, list) or not uris or not all(isinstance(u, str) for u in uris):
                raise AuthConfigError("redirect_uris is required")
            method = body.get("token_endpoint_auth_method", "none")
            if method not in ("none", "client_secret_basic", "client_secret_post"):
                raise AuthConfigError("unsupported token_endpoint_auth_method")
            name = str(body.get("client_name") or "")[:100] or None
            client_id = f"dcr-{secrets.token_urlsafe(12)}"
            secret = self._clients.add(client_id, redirect_uris=uris, public=(method == "none"),
                                       dynamic=True, client_name=name)
        except (AuthConfigError, ValueError, AttributeError) as exc:
            return JSONResponse({"error": "invalid_client_metadata", "error_description": str(exc)},
                                status_code=400, headers=no_store)
        self._log("dcr_client_registered", client_id=client_id, client_name=name, redirect_uris=uris)
        out = {"client_id": client_id, "client_id_issued_at": _now(), "redirect_uris": uris,
               "token_endpoint_auth_method": method, "grant_types": ["authorization_code", "refresh_token"],
               "response_types": ["code"]}
        if name:
            out["client_name"] = name
        if secret:
            out |= {"client_secret": secret, "client_secret_expires_at": 0}
        return JSONResponse(out, status_code=201, headers=no_store)
