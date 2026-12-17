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
    RUBRIK_MCP_SCOPES         Upper limit on the scopes this server grants,
                              space/comma separated. Default: rsc.read rsc.write
                              rsc.workflows.admin. Groups decide who gets which.
    RUBRIK_MCP_SIGNING_KEY_FILE
                              EC P-256 key that signs this server's access tokens,
                              for example a mounted secret. Never created; must not
                              be readable by other users. If unset, the server uses
                              (or creates) xaa-signing-key.pem in the config dir,
                              but only on a loopback bind address; any other
                              address needs this setting.
    RUBRIK_MCP_TOKEN_TTL      Access token lifetime in seconds. Default 900.
    RUBRIK_MCP_EXTERNAL_ISSUERS
                              Authorization servers whose access tokens /mcp
                              accepts directly (an enterprise IdP, an API gateway's
                              token service, or later RSC). Their tokens must name
                              this server as the audience.
    RUBRIK_MCP_EXTERNAL_AUDIENCE
                              Audience those tokens must carry. Default: the
                              resource URL. (Entra ID: the app ID URI.)
    RUBRIK_MCP_EXTERNAL_JWKS_URI
                              Key set URL, for a single external issuer that
                              publishes no discovery document.
    RUBRIK_MCP_EXTERNAL_GROUPS_CLAIM
                              Token claim that holds groups. Default "groups".
    RUBRIK_MCP_READ_GROUPS    Only members of these groups (or of the write or
                              admin groups) get any scope. Required with OIDC
                              sign-in or external issuers; set it to "*" to give
                              rsc.read to every user the identity provider lets
                              sign in. (XAA: the Okta app assignment decides.)
    RUBRIK_MCP_WRITE_GROUPS / RUBRIK_MCP_WORKFLOW_ADMIN_GROUPS
                              Groups that add rsc.write / rsc.workflows.admin.
    RUBRIK_MCP_PUBLIC_CLIENTS Client IDs allowed with no secret (public clients),
                              space/comma separated. Defaults to Claude's client ID
                              metadata document URL.

State in the config dir (``$RUBRIK_MCP_CONFIG_DIR``):

    xaa-signing-key.pem       EC P-256 key that signs access tokens. Created on
                              first start, mode 0600. Replicas must share it.
    xaa-replay.jsonl          IDs and expiry times of accepted ID-JAGs, so each
                              is redeemed once, also after a restart. Mode 0600.
    xaa-clients.json          Clients allowed to redeem ID-JAGs. Manage with
                              ``rubrik-mcp-xaa add-client <client_id>``.
    xaa-revoked-users.json    Users whose sessions and tokens were revoked, with
                              the revocation time. Manage with
                              ``rubrik-mcp-xaa revoke-user <subject>``.

The server watches the client registry and the revocation file, and writes
every change it sees to its own audit stream (to the SIEM when
RUBRIK_MCP_AUDIT_LOG=stdout), also for a hand edit of the file.
"""

from __future__ import annotations

import base64
import contextvars
import getpass
import hashlib
import hmac
import json
import logging
import os
import secrets
import sys
import threading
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

# Address of the client of the current HTTP request, for audit entries. Set by
# the auth endpoints. Behind a proxy, uvicorn takes it from X-Forwarded-For
# only when the proxy is in FORWARDED_ALLOW_IPS.
_client_ip: "contextvars.ContextVar[str | None]" = contextvars.ContextVar("rubrik_client_ip", default=None)


def remember_client_ip(request: Request) -> None:
    _client_ip.set(request.client.host if request.client else None)


def audit_event(audit: logging.Logger | None, event: str, **fields: Any) -> None:
    """Write one auth audit entry (JSON line) with a timestamp and the client address."""
    if audit is None:
        return
    entry: dict[str, Any] = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": event}
    ip = _client_ip.get()
    if ip:
        entry["client_ip"] = ip
    entry.update({k: v for k, v in fields.items() if v is not None})
    audit.info(json.dumps(entry, default=str))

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
_REPLAY_FILE = "xaa-replay.jsonl"
_REVOKED_FILE = "xaa-revoked-users.json"
# RUBRIK_MCP_READ_GROUPS value that gives rsc.read to everyone who can sign in.
READ_GROUPS_EVERYONE = "*"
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
# Broader scopes include narrower ones (the MCP spec requires servers to honor
# scope hierarchies): write and workflow admin both include read.
IMPLIED_SCOPES = {SCOPE_WRITE: {SCOPE_READ}, SCOPE_WORKFLOWS_ADMIN: {SCOPE_READ}}


def expand_scopes(scopes: list[str] | set[str]) -> set[str]:
    out = set(scopes)
    for s_ in list(out):
        out |= IMPLIED_SCOPES.get(s_, set())
    return out


def scopes_from_groups(groups: list[str], write_groups: list[str], admin_groups: list[str],
                       read_groups: list[str] | None = None) -> set[str]:
    """Scopes a user gets from identity provider groups.

    With read groups configured, a user must be in a read, write or admin
    group, or gets no scope at all (and so no token). With no read groups, or
    with the "*" read group, every user the identity provider lets sign in
    gets rsc.read.
    """
    if read_groups and READ_GROUPS_EVERYONE in read_groups:
        read_groups = None
    if read_groups and not set(groups) & (set(read_groups) | set(write_groups) | set(admin_groups)):
        return set()
    granted = {SCOPE_READ}
    if set(groups) & set(write_groups):
        granted.add(SCOPE_WRITE)
    if set(groups) & set(admin_groups):
        granted.add(SCOPE_WORKFLOWS_ADMIN)
    return granted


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
    external_issuers: list[str] = field(default_factory=list)
    external_audience: str = ""
    external_jwks_uri: str = ""
    external_groups_claim: str = "groups"
    write_groups: list[str] = field(default_factory=list)
    admin_groups: list[str] = field(default_factory=list)
    read_groups: list[str] = field(default_factory=list)

    @property
    def has_local_auth_server(self) -> bool:
        """True when this server issues its own tokens (XAA or OIDC sign-in)."""
        return bool(self.trusted_issuers) or self.oidc_enabled

    oidc_enabled: bool = False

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
        oidc_enabled = bool((env.get("RUBRIK_MCP_OIDC_ISSUER") or "").strip())
        external = _split(env.get("RUBRIK_MCP_EXTERNAL_ISSUERS"))
        if not trusted and not oidc_enabled and not external:
            # A server needs at least one way in: XAA (trusted ID-JAG issuers),
            # OIDC sign-in with the OAuth code flow, or an external authorization server.
            missing.append("RUBRIK_MCP_TRUSTED_ISSUERS, RUBRIK_MCP_OIDC_ISSUER, or RUBRIK_MCP_EXTERNAL_ISSUERS")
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
        unknown = [s for s in scopes if s not in DEFAULT_SCOPES]
        if unknown:
            raise AuthConfigError(
                f"RUBRIK_MCP_SCOPES has unknown scope(s) {', '.join(unknown)}; "
                f"valid scopes are {', '.join(DEFAULT_SCOPES)}")
        write_groups = _split(env.get("RUBRIK_MCP_WRITE_GROUPS"))
        admin_groups = _split(env.get("RUBRIK_MCP_WORKFLOW_ADMIN_GROUPS"))
        # A group setting that can never take effect is a silent misconfiguration.
        for groups_var, groups, scope in (("RUBRIK_MCP_WRITE_GROUPS", write_groups, SCOPE_WRITE),
                                          ("RUBRIK_MCP_WORKFLOW_ADMIN_GROUPS", admin_groups, SCOPE_WORKFLOWS_ADMIN)):
            if groups and scope not in scopes:
                raise AuthConfigError(
                    f"{groups_var} is set, but RUBRIK_MCP_SCOPES does not include {scope}, so no group "
                    f"member can get it; add {scope} to RUBRIK_MCP_SCOPES or remove {groups_var}")
        try:
            ttl = int(env.get("RUBRIK_MCP_TOKEN_TTL") or 900)
        except ValueError:
            raise AuthConfigError("RUBRIK_MCP_TOKEN_TTL must be an integer number of seconds")
        if not 60 <= ttl <= 3600:
            raise AuthConfigError("RUBRIK_MCP_TOKEN_TTL must be between 60 and 3600 seconds")
        public = env.get("RUBRIK_MCP_PUBLIC_CLIENTS")
        public_clients = _split(public) if public is not None else [CLAUDE_CLIENT_ID]
        for e in external:
            _check_url("RUBRIK_MCP_EXTERNAL_ISSUERS", e)
            if e == issuer:
                raise AuthConfigError("RUBRIK_MCP_EXTERNAL_ISSUERS must not include this server's own issuer")
        read_groups = _split(env.get("RUBRIK_MCP_READ_GROUPS"))
        if (oidc_enabled or external) and not read_groups:
            # Fail closed: OIDC sign-in and external tokens let in anyone the
            # identity provider issues a token to, often every employee. The
            # read-only service account sees the whole organization, so the
            # operator must name who may read (or say "*" on purpose).
            raise AuthConfigError(
                "RUBRIK_MCP_READ_GROUPS is required with OIDC sign-in or external issuers: name the "
                "groups whose members may read (write and admin groups are included), or set it to "
                "\"*\" to let every user your identity provider signs in read through the read-only "
                "service account")
        jwks_uri = (env.get("RUBRIK_MCP_EXTERNAL_JWKS_URI") or "").strip()
        if jwks_uri:
            _check_url("RUBRIK_MCP_EXTERNAL_JWKS_URI", jwks_uri)
            if len(external) != 1:
                raise AuthConfigError("RUBRIK_MCP_EXTERNAL_JWKS_URI needs exactly one RUBRIK_MCP_EXTERNAL_ISSUERS entry")
        return cls(issuer=issuer, trusted_issuers=trusted, resource_url=resource_url, scopes=scopes,
                   token_ttl=ttl, public_clients=public_clients, external_issuers=external,
                   external_audience=(env.get("RUBRIK_MCP_EXTERNAL_AUDIENCE") or "").strip() or resource_url,
                   external_jwks_uri=jwks_uri,
                   external_groups_claim=(env.get("RUBRIK_MCP_EXTERNAL_GROUPS_CLAIM") or "groups").strip(),
                   write_groups=write_groups, admin_groups=admin_groups,
                   read_groups=read_groups,
                   oidc_enabled=oidc_enabled)


# ---------------------------------------------------------------------------
# Local state: signing key and client registry
# ---------------------------------------------------------------------------

def _check_key_file_mode(path: Path) -> None:
    """Refuse a key file that other users can read, or that its group can write.

    Group read is allowed, because Kubernetes secret mounts commonly use 0440
    with fsGroup so a non-root container user can read the key.
    """
    if os.name == "nt":
        return
    mode = path.stat().st_mode & 0o777
    if mode & 0o027:
        raise AuthConfigError(
            f"{path} has mode {mode:04o}; other users must not read it and its group must not write it. "
            f"Run: chmod 600 {path} (for a Kubernetes secret mount, set defaultMode to 0400 or 0440)")


def load_signing_key(path: Path) -> ec.EllipticCurvePrivateKey:
    """Load an existing signing key. Refuses loose file modes and non-P-256 keys."""
    if not path.is_file():
        raise AuthConfigError(f"signing key file {path} does not exist")
    _check_key_file_mode(path)
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    except (ValueError, TypeError) as exc:
        raise AuthConfigError(f"{path} is not an unencrypted PEM private key ({exc})") from None
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise AuthConfigError(f"{path} is not an EC P-256 (prime256v1) private key, which ES256 needs")
    return key


def check_tls_key_strength(path: Path) -> str:
    """Refuse a TLS private key weaker than RSA 2048 or EC P-256. Returns a description.

    Accepts RSA of 2048 bits or more, EC on P-256, P-384 or P-521, and Ed25519
    or Ed448. The key must be an unencrypted PEM file, as the listener loads it
    without a passphrase.
    """
    from cryptography.hazmat.primitives.asymmetric import ed448, ed25519, rsa
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    except (ValueError, TypeError) as exc:
        raise AuthConfigError(f"TLS key {path} is not an unencrypted PEM private key: {exc}") from None
    if isinstance(key, rsa.RSAPrivateKey):
        if key.key_size < 2048:
            raise AuthConfigError(f"TLS key {path} is RSA {key.key_size}; use RSA 2048 or larger, or EC P-256")
        return f"RSA {key.key_size}"
    if isinstance(key, ec.EllipticCurvePrivateKey):
        if key.curve.name not in ("secp256r1", "secp384r1", "secp521r1"):
            raise AuthConfigError(f"TLS key {path} uses curve {key.curve.name}; use P-256, P-384 or P-521")
        return f"EC {key.curve.name}"
    if isinstance(key, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)):
        return type(key).__name__.replace("PrivateKey", "")
    raise AuthConfigError(f"TLS key {path} has an unsupported key type {type(key).__name__}")


def signing_key_for(cfg: "XaaConfig", env: dict[str, str] | None = None,
                    config_dir: Path | None = None, allow_create: bool = True) -> ec.EllipticCurvePrivateKey:
    """The key that signs this server's access tokens.

    - Server issues no tokens (external tokens only): an in-memory key that is
      never written to disk and never signs anything.
    - RUBRIK_MCP_SIGNING_KEY_FILE set: load that file (a mounted secret); never create it.
    - Otherwise: the config-dir key, created on first start. Only when
      allow_create is true (a loopback bind address); a server that other
      hosts reach must load its key from a secret store.
    """
    env = os.environ if env is None else env
    if not cfg.has_local_auth_server:
        return ec.generate_private_key(ec.SECP256R1())
    explicit = (env.get("RUBRIK_MCP_SIGNING_KEY_FILE") or "").strip()
    if explicit:
        return load_signing_key(Path(explicit).expanduser())
    if not allow_create:
        raise AuthConfigError(
            "RUBRIK_MCP_SIGNING_KEY_FILE is required when the server listens on an address other than "
            "loopback: create the key once, keep it in your secret store, and mount it as a file "
            "(see docs/http-signing-key.md)")
    return load_or_create_signing_key(config_dir)


def load_or_create_signing_key(config_dir: Path | None = None) -> ec.EllipticCurvePrivateKey:
    path = (config_dir or policy.rubrik_dir()) / _SIGNING_KEY_FILE
    if path.exists():
        return load_signing_key(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    print(f"[rubrik] created token signing key {path}. To run more than one replica, store this key "
          "as a secret and set RUBRIK_MCP_SIGNING_KEY_FILE on every replica.", file=sys.stderr, flush=True)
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
            dynamic: bool = False, client_name: str | None = None,
            changed_by: str | None = None) -> str | None:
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
        if changed_by:
            entry["changed_by"] = changed_by
        data[client_id] = entry
        self._save(data)
        return secret

    def remove(self, client_id: str) -> None:
        data = self._load()
        if client_id not in data:
            raise AuthConfigError(f"client {client_id!r} is not registered")
        del data[client_id]
        self._save(data)


class RevokedUsers:
    """Users whose sessions and tokens were revoked: subject -> revocation time.

    A token, ID-JAG, authorization code or refresh token for that subject that
    was issued at or before the revocation time is refused. A new sign-in
    after it works, so to keep a user out, also remove them in the identity
    provider. Re-read when the file changes, so ``revoke-user`` takes effect
    at once, on every replica that shares the config directory.
    """

    def __init__(self, path: Path | None = None):
        self.path = path or policy.rubrik_dir() / _REVOKED_FILE
        self._lock = threading.Lock()
        self._stamp: tuple[int, int] | None = None
        self._data: dict[str, Any] = {}

    def load(self) -> dict[str, Any]:
        try:
            st = self.path.stat()
        except FileNotFoundError:
            with self._lock:
                self._stamp, self._data = None, {}
            return {}
        stamp = (st.st_mtime_ns, st.st_size)
        with self._lock:
            if stamp == self._stamp:
                return self._data
        data = json.loads(self.path.read_text())
        if not isinstance(data, dict):
            raise AuthConfigError(f"{self.path} must contain a JSON object")
        with self._lock:
            self._stamp, self._data = stamp, data
        return data

    def revoked_at(self, sub: str) -> int | None:
        entry = self.load().get(sub)
        if isinstance(entry, dict) and isinstance(entry.get("revoked_at"), (int, float)):
            return int(entry["revoked_at"])
        return None

    def is_revoked(self, sub: str, issued_at: int | float | None) -> bool:
        """True when the user was revoked at or after issued_at (or issued_at is unknown)."""
        at = self.revoked_at(sub)
        if at is None:
            return False
        return issued_at is None or int(issued_at) <= at

    def revoke(self, sub: str, changed_by: str | None = None) -> int:
        data = dict(self.load())
        now = int(time.time())
        data[sub] = {"revoked_at": now, **({"changed_by": changed_by} if changed_by else {})}
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=2)
        os.replace(tmp, self.path)
        return now


def _registry_view(data: dict[str, Any]) -> dict[str, Any]:
    """Client registry entries without secret hashes, for change audit."""
    return {cid: {k: v for k, v in e.items() if k != "secret_sha256"} if isinstance(e, dict) else e
            for cid, e in data.items()}


class AdminChangeWatcher:
    """Write every change to the client registry or revocation file to the audit log.

    The CLI runs as the operator and could write its own audit entries only
    where the operator can edit them. This server writes them instead, to its
    audit stream (the SIEM with RUBRIK_MCP_AUDIT_LOG=stdout). It also sees a
    hand edit of either file. At start it records the full state, so a change
    made while the server was down shows up as a difference between two
    entries.
    """

    def __init__(self, clients: "ClientRegistry", revoked: RevokedUsers,
                 audit: logging.Logger | None, interval: float = 2.0):
        self._clients, self._revoked, self._audit = clients, revoked, audit
        self._interval = interval
        self._lock = threading.Lock()
        self._last_clients: dict[str, Any] | None = None
        self._last_revoked: dict[str, Any] | None = None
        self._stop = threading.Event()

    def _read(self) -> tuple[dict[str, Any], dict[str, Any]]:
        return _registry_view(self._clients._load()), dict(self._revoked.load())

    def check(self) -> None:
        """Compare the files with the last state seen, and audit each difference."""
        try:
            clients, revoked = self._read()
        except (OSError, ValueError, AuthConfigError) as exc:
            audit_event(self._audit, "admin_state_unreadable", error=str(exc)[:200])
            return
        with self._lock:
            if self._last_clients is None:
                self._last_clients, self._last_revoked = clients, revoked
                audit_event(self._audit, "admin_state_loaded", clients=sorted(clients),
                            revoked_users=sorted(revoked))
                return
            old_c, old_r = self._last_clients, self._last_revoked or {}
            self._last_clients, self._last_revoked = clients, revoked
        for cid in sorted(set(clients) - set(old_c)):
            e = clients[cid] if isinstance(clients[cid], dict) else {}
            audit_event(self._audit, "client_registry_added", client_id=cid, changed_by=e.get("changed_by"),
                        scopes=e.get("scopes"), redirect_uris=e.get("redirect_uris"),
                        public=e.get("public"), dynamic=e.get("dynamic"))
        for cid in sorted(set(old_c) - set(clients)):
            audit_event(self._audit, "client_registry_removed", client_id=cid)
        for cid in sorted(set(old_c) & set(clients)):
            if old_c[cid] != clients[cid]:
                e = clients[cid] if isinstance(clients[cid], dict) else {}
                audit_event(self._audit, "client_registry_changed", client_id=cid, changed_by=e.get("changed_by"))
        for sub in sorted(revoked):
            if revoked[sub] != old_r.get(sub):
                e = revoked[sub] if isinstance(revoked[sub], dict) else {}
                audit_event(self._audit, "user_revoked", sub=sub, revoked_at=e.get("revoked_at"),
                            changed_by=e.get("changed_by"))
        for sub in sorted(set(old_r) - set(revoked)):
            audit_event(self._audit, "user_revocation_removed", sub=sub)

    def start(self) -> None:
        self.check()

        def _loop() -> None:
            while not self._stop.wait(self._interval):
                self.check()

        threading.Thread(target=_loop, name="rubrik-mcp-admin-watch", daemon=True).start()

    def stop(self) -> None:
        self._stop.set()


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
    """Signing keys for trusted issuers, found through discovery.

    For each issuer: read its discovery document (OpenID Connect
    ``<iss>/.well-known/openid-configuration``, then RFC 8414
    ``/.well-known/oauth-authorization-server``), require its "issuer" to equal
    iss exactly, and use only keys from its jwks_uri. ``jwks_overrides`` maps an
    issuer to a key set URL for issuers with no discovery document. Keys a token
    names in its own header are never used. PyJWKClient refetches on an unknown
    kid, which covers key rotation.
    """

    def __init__(self, timeout: float = 10, jwks_overrides: dict[str, str] | None = None,
                 http_get: Any = None):
        self._timeout = timeout
        self._clients: dict[str, jwt.PyJWKClient] = {}
        self._overrides = dict(jwks_overrides or {})
        self._get = http_get

    @staticmethod
    def discovery_urls(issuer: str) -> list[str]:
        from urllib.parse import urlparse
        u = urlparse(issuer)
        path = u.path.rstrip("/")
        return [f"{issuer.rstrip('/')}/.well-known/openid-configuration",
                f"{u.scheme}://{u.netloc}/.well-known/oauth-authorization-server{path}"]

    def _discover_jwks_uri(self, issuer: str) -> str:
        import httpx
        get = self._get or (lambda url: httpx.get(url, timeout=self._timeout))
        last: Exception | None = None
        for url in self.discovery_urls(issuer):
            try:
                r = get(url)
                if r.status_code != 200:
                    continue
                doc = r.json()
            except Exception as exc:
                last = exc
                continue
            if doc.get("issuer") != issuer:
                raise ValueError("discovery document issuer does not match the token issuer")
            jwks_uri = doc.get("jwks_uri")
            if not isinstance(jwks_uri, str) or not jwks_uri.startswith("https://"):
                raise ValueError("discovery document has no https jwks_uri")
            return jwks_uri
        raise ValueError(f"no discovery document found for {issuer}" + (f": {last}" if last else ""))

    def _jwks_client(self, issuer: str) -> jwt.PyJWKClient:
        client = self._clients.get(issuer)
        if client is None:
            jwks_uri = self._overrides.get(issuer) or self._discover_jwks_uri(issuer)
            client = jwt.PyJWKClient(jwks_uri, cache_keys=True, lifespan=3600, timeout=self._timeout)
            self._clients[issuer] = client
        return client

    def signing_key(self, issuer: str, token: str) -> Any:
        return self._jwks_client(issuer).get_signing_key_from_jwt(token).key


class ReplayCache:
    """Remembers ID-JAG jti values until they expire, so each is redeemed once.

    With a path, every accepted (issuer, jti, expiry) is also appended to a
    file (JSON lines, mode 0600) before the token is issued, and the file is
    loaded at startup, so a restart does not reopen the replay window. The file
    holds IDs and expiry times only, no secrets; expired entries are dropped
    when the file is compacted. It protects one server process. Several
    replicas behind a load balancer need a shared store with the same
    interface; until then, XAA needs exactly one replica (sticky routing does
    not help: it routes by what the caller sends).
    """

    def __init__(self, path: Path | None = None):
        import threading
        self._seen: dict[tuple[str, str], int] = {}
        self._lock = threading.Lock()
        self._path = path
        if path is not None:
            self._load()

    def _load(self) -> None:
        assert self._path is not None
        now = int(time.time())
        if self._path.exists():
            _check_key_file_mode(self._path)
            for line in self._path.read_text().splitlines():
                try:
                    e = json.loads(line)
                    until = int(e["until"])
                    if until > now:
                        self._seen[(str(e["iss"]), str(e["jti"]))] = until
                except (ValueError, KeyError, TypeError):
                    continue  # a torn last line after a crash; skip it
        self._compact()

    def _compact(self) -> None:
        """Rewrite the file with only the entries that have not expired."""
        assert self._path is not None
        self._path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = self._path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            for (iss, jti), until in self._seen.items():
                f.write(json.dumps({"iss": iss, "jti": jti, "until": until}) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self._path)

    def _append(self, issuer: str, jti: str, until: int) -> None:
        assert self._path is not None
        fd = os.open(self._path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a") as f:
            f.write(json.dumps({"iss": issuer, "jti": jti, "until": until}) + "\n")
            f.flush()
            os.fsync(f.fileno())

    def check_and_remember(self, issuer: str, jti: str, exp: int) -> bool:
        now = int(time.time())
        with self._lock:
            if len(self._seen) > 1000:
                self._seen = {k: v for k, v in self._seen.items() if v > now}
                if self._path is not None:
                    self._compact()
            key = (issuer, jti)
            if self._seen.get(key, 0) > now:
                return False
            until = exp + _MAX_SKEW
            if self._path is not None:
                # Record before accepting: if the write fails, refuse the
                # assertion rather than issue a token that a restart forgets.
                try:
                    self._append(issuer, jti, until)
                except OSError as exc:
                    logger.error("could not record ID-JAG in the replay file: %s", exc)
                    raise OAuthError("temporarily_unavailable",
                                     "the server could not record the assertion; try again", 503) from None
            self._seen[key] = until
            return True


class XaaAuthorizationServer:
    def __init__(self, config: XaaConfig, signing_key: ec.EllipticCurvePrivateKey,
                 clients: ClientRegistry, issuer_keys: Any | None = None,
                 audit: logging.Logger | None = None, replay: ReplayCache | None = None,
                 revoked: RevokedUsers | None = None):
        self.config = config
        self._key = signing_key
        self._clients = clients
        self._revoked = revoked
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
        # Revoked user: an ID-JAG from before the revocation is refused.
        if self._revoked is not None and self._revoked.is_revoked(str(claims["sub"]), claims.get("iat")):
            raise OAuthError("invalid_grant", "this user's access was revoked; the identity provider must issue a new assertion")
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
        audit_event(self._audit, "xaa_token_issued", sub=claims["sub"], email=claims.get("email"),
                    client_id=client_id, idp_iss=claims["iss"], scope=scope, id_jag_jti=claims.get("jti"),
                    act=claims.get("act"))
        # No refresh_token for XAA, by design: the client presents a new ID-JAG.
        return {"access_token": access, "token_type": "Bearer", "expires_in": lifetime, "scope": scope}

    # -- HTTP handlers --

    async def token_endpoint(self, request: Request) -> JSONResponse:
        no_store = {"Cache-Control": "no-store", "Pragma": "no-cache"}
        remember_client_ip(request)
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
            audit_event(self._audit, "token_denied", grant_type=form.get("grant_type"),
                        error=exc.error, detail=exc.description)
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

class _RevokedToken(Exception):
    """A valid token for a user revoked after it was issued."""


_EXTERNAL_ALGORITHMS = ["RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512"]


class LocalTokenVerifier(TokenVerifier):
    """Verify bearer tokens on /mcp. Rejections go to the audit log.

    Accepts tokens this server issued, and, when configured, access tokens from
    external authorization servers (RUBRIK_MCP_EXTERNAL_ISSUERS). Either way the
    token must name this server as its audience: the MCP spec forbids accepting
    tokens issued for anything else.
    """

    def __init__(self, config: XaaConfig, public_key: Any, audit: logging.Logger | None = None,
                 external_keys: Any = None, revoked: RevokedUsers | None = None):
        self._config = config
        self._revoked = revoked
        self._pub = public_key
        self._audit = audit
        self._external_keys = external_keys or (
            IssuerKeys(jwks_overrides={config.external_issuers[0]: config.external_jwks_uri})
            if config.external_jwks_uri else IssuerKeys()
        )

    def _reject(self, token: str, reason: str) -> None:
        logger.info("rejected bearer token: %s", reason)
        if self._audit:
            try:
                unverified = jwt.decode(token, options={"verify_signature": False})
            except Exception:
                unverified = {}
            self._audit.info(json.dumps({
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "event": "bearer_token_rejected", "reason": reason[:200],
                # Unverified, for correlation only.
                "unverified_sub": unverified.get("sub"), "unverified_iss": unverified.get("iss"),
            }))

    def _verify_local(self, token: str) -> AccessToken:
        claims = jwt.decode(
            token, self._pub, algorithms=[_ACCESS_TOKEN_ALG],
            audience=self._config.resource_url, issuer=self._config.issuer, leeway=_LEEWAY_SECONDS,
            options={"require": ["exp", "iat", "iss", "aud", "sub", "client_id"]},
        )
        return AccessToken(
            token=token, client_id=str(claims["client_id"]),
            scopes=sorted(expand_scopes(_scope_list(claims.get("scope")))),
            expires_at=int(claims["exp"]), resource=claims["aud"], subject=str(claims["sub"]),
            claims={k: claims[k] for k in ("iss", "idp_iss", "email", "jti", "auth_method") if k in claims},
        )

    def _verify_external(self, token: str, iss: str) -> AccessToken:
        cfg = self._config
        key = self._external_keys.signing_key(iss, token)
        claims = jwt.decode(
            token, key, algorithms=_EXTERNAL_ALGORITHMS, audience=cfg.external_audience, issuer=iss,
            leeway=_MAX_SKEW, options={"require": ["exp", "iss", "aud", "sub"]},
        )
        groups = claims.get(cfg.external_groups_claim) or []
        groups = [str(g) for g in groups] if isinstance(groups, list) else []
        # Okta uses "scp" as a list, Entra ID "scp" as a string, RFC 9068 "scope".
        token_scopes = _scope_list(claims.get("scp")) or _scope_list(claims.get("scope"))
        granted = scopes_from_groups(groups, cfg.write_groups, cfg.admin_groups, cfg.read_groups) | set(token_scopes)
        granted = expand_scopes(granted) & set(cfg.scopes)
        email = claims.get("email") or claims.get("preferred_username") or claims.get("upn")
        aud = claims["aud"]
        return AccessToken(
            token=token,
            # The OAuth client that got the token, under its common claim names.
            client_id=str(claims.get("client_id") or claims.get("azp") or claims.get("cid")
                          or claims.get("appid") or ""),
            scopes=sorted(granted), expires_at=int(claims["exp"]),
            resource=aud if isinstance(aud, str) else None, subject=str(claims["sub"]),
            claims={"iss": iss, "idp_iss": iss, "email": email, "auth_method": "external",
                    **({"jti": claims["jti"]} if "jti" in claims else {})},
        )

    def _check_revoked(self, token: str, access: AccessToken) -> AccessToken:
        if self._revoked is None:
            return access
        try:
            iat = jwt.decode(token, options={"verify_signature": False}).get("iat")
        except jwt.PyJWTError:
            iat = None
        if self._revoked.is_revoked(str(access.subject), iat):
            self._reject(token, "user access revoked")
            raise _RevokedToken()
        return access

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            iss = jwt.decode(token, options={"verify_signature": False}).get("iss")
        except jwt.PyJWTError as exc:
            self._reject(token, f"not a JWT: {exc}")
            return None
        try:
            if iss == self._config.issuer:
                return self._check_revoked(token, self._verify_local(token))
            if iss in self._config.external_issuers:
                # Key discovery is blocking I/O on a cache miss.
                return self._check_revoked(token, await anyio.to_thread.run_sync(self._verify_external, token, iss))
        except _RevokedToken:
            return None
        except jwt.PyJWTError as exc:
            self._reject(token, str(exc))
            return None
        except Exception as exc:
            logger.warning("bearer token check failed: %s", exc)
            self._reject(token, f"could not verify: {exc}")
            return None
        self._reject(token, "untrusted issuer")
        return None


# ---------------------------------------------------------------------------
# Admin CLI: rubrik-mcp-xaa
# ---------------------------------------------------------------------------

def _os_user() -> str | None:
    try:
        return getpass.getuser()
    except Exception:
        return str(os.getuid()) if hasattr(os, "getuid") else None


def _cli_audit(event: str, **fields: Any) -> None:
    """Record an administrator change in the local audit file, with the OS user who made it.

    This copy is for the operator. The record that counts is the one the
    running server writes to its audit stream when it sees the change
    (AdminChangeWatcher), because the operator cannot change that one.
    """
    from rubrik import audit as audit_mod
    audit_event(audit_mod.file_logger("rubrik.mcp.audit.cli"), event, os_user=_os_user(), via="rubrik-mcp-xaa", **fields)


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
    rm = sub.add_parser("remove-client", help="remove a registered client; its secret stops working at once")
    rm.add_argument("client_id")
    sub.add_parser("list-clients", help="list registered client IDs")
    rv = sub.add_parser("revoke-user", help="end every session and token of one user at once "
                        "(the subject from the audit log); also remove the user in your identity provider")
    rv.add_argument("subject")
    sub.add_parser("list-revoked-users", help="list revoked users and when they were revoked")
    args = parser.parse_args(argv)
    reg = ClientRegistry()
    if args.cmd == "revoke-user":
        at = RevokedUsers().revoke(args.subject, changed_by=_os_user())
        _cli_audit("user_revoked", sub=args.subject, revoked_at=at)
        print(f"Revoked {args.subject} at {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(at))}. Tokens, "
              "refresh tokens and sign-in sessions issued before now stop working at once. A new sign-in "
              "still works, so also remove the user in your identity provider.")
        return
    if args.cmd == "list-revoked-users":
        for sub_, e in sorted(RevokedUsers().load().items()):
            at = e.get("revoked_at") if isinstance(e, dict) else None
            when = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(at)) if at else "?"
            print(f"{sub_}\t{when}")
        return
    if args.cmd == "add-client":
        scopes = [s for s in args.scopes.replace(",", " ").split() if s]
        secret = reg.add(args.client_id, scopes, redirect_uris=args.redirect_uri, public=args.public,
                         changed_by=_os_user())
        _cli_audit("client_added", client_id=args.client_id, scopes=scopes or None,
                   redirect_uris=args.redirect_uri or None, public=args.public)
        print(f"client_id:     {args.client_id}")
        if secret:
            print(f"client_secret: {secret}\nStored hashed in {reg.path}. The secret is shown once.")
        else:
            print(f"Public client (no secret). Stored in {reg.path}.")
    elif args.cmd == "remove-client":
        try:
            reg.remove(args.client_id)
        except AuthConfigError as exc:
            sys.exit(f"rubrik-mcp-xaa: {exc}")
        _cli_audit("client_removed", client_id=args.client_id)
        print(f"Removed client {args.client_id}.")
    else:
        for cid in reg._load():
            print(cid)
