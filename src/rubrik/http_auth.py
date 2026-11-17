"""Bearer-token authentication for the streamable HTTP transport.

The MCP server acts as an OAuth 2.0 resource server. It never runs a login flow
itself. An Okta custom authorization server issues the access tokens, and this
module checks them.

Okta Cross App Access (XAA) sits in front of this. The MCP client (the
"requesting app") signs the user in with Okta, exchanges the user's ID token
for an Identity Assertion JWT Authorization Grant (ID-JAG) at the Okta org
authorization server (RFC 8693 token exchange), then presents the ID-JAG to the
custom authorization server for this resource with the RFC 7523 jwt-bearer grant.
The access token that comes back is what reaches this server. From the resource
server's side, an XAA-issued token is an ordinary Okta access token, so the
check below is the same for XAA and for any other Okta grant: signature against
the issuer's JWKS, issuer, audience, expiry, and required scopes.

Configuration is read from the environment so the same image runs anywhere:

    RUBRIK_MCP_OKTA_ISSUER     Okta custom authorization server issuer, e.g.
                               https://example.okta.com/oauth2/aus1234567890
    RUBRIK_MCP_OKTA_AUDIENCE   Expected ``aud`` claim. Defaults to the resource URL.
    RUBRIK_MCP_RESOURCE_URL    Public URL of this MCP endpoint, e.g.
                               https://mcp.example.com/mcp. Published in the
                               Protected Resource Metadata (RFC 9728).
    RUBRIK_MCP_REQUIRED_SCOPES Space- or comma-separated scopes every token must carry.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from typing import Any

import anyio
import jwt
from mcp.server.auth.provider import AccessToken, TokenVerifier

logger = logging.getLogger(__name__)

# Okta signs access tokens with RS256. Accepting only the algorithms we expect
# blocks algorithm-confusion attacks (e.g. "none" or HS256 keyed with the public key).
_ALLOWED_ALGORITHMS = ["RS256", "RS384", "RS512", "ES256", "ES384", "ES512"]
# Tolerate small clock drift between Okta and this host.
_LEEWAY_SECONDS = 30


class AuthConfigError(ValueError):
    """Raised when the HTTP auth environment is missing or inconsistent."""


@dataclass(frozen=True)
class OktaAuthConfig:
    issuer: str
    audience: str
    resource_url: str
    required_scopes: list[str] = field(default_factory=list)

    @property
    def jwks_uri(self) -> str:
        # Okta custom authorization servers publish keys at <issuer>/v1/keys.
        return f"{self.issuer}/v1/keys"

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "OktaAuthConfig":
        env = os.environ if env is None else env
        issuer = (env.get("RUBRIK_MCP_OKTA_ISSUER") or "").strip().rstrip("/")
        resource_url = (env.get("RUBRIK_MCP_RESOURCE_URL") or "").strip()
        missing = [
            name for name, value in (
                ("RUBRIK_MCP_OKTA_ISSUER", issuer),
                ("RUBRIK_MCP_RESOURCE_URL", resource_url),
            ) if not value
        ]
        if missing:
            raise AuthConfigError(f"missing required setting(s): {', '.join(missing)}")
        for name, value in (("RUBRIK_MCP_OKTA_ISSUER", issuer), ("RUBRIK_MCP_RESOURCE_URL", resource_url)):
            if not value.startswith("https://") and not _is_loopback_url(value):
                raise AuthConfigError(f"{name} must be an https:// URL (got {value!r})")
        if "/oauth2/" not in issuer:
            # The Okta org authorization server cannot mint tokens for a custom
            # resource, and XAA's jwt-bearer step targets a custom server.
            raise AuthConfigError(
                "RUBRIK_MCP_OKTA_ISSUER must be an Okta custom authorization server "
                "(https://<org>.okta.com/oauth2/<server-id>), not the org server"
            )
        audience = (env.get("RUBRIK_MCP_OKTA_AUDIENCE") or "").strip() or resource_url
        scopes_raw = env.get("RUBRIK_MCP_REQUIRED_SCOPES") or ""
        scopes = [s for s in scopes_raw.replace(",", " ").split() if s]
        return cls(issuer=issuer, audience=audience, resource_url=resource_url, required_scopes=scopes)


def _is_loopback_url(url: str) -> bool:
    return url.startswith(("http://localhost", "http://127.0.0.1", "http://[::1]"))


def _scopes_from_claims(claims: dict[str, Any]) -> list[str]:
    # Okta puts scopes in "scp" as a list. RFC 9068 uses a space-delimited "scope".
    scp = claims.get("scp")
    if isinstance(scp, list):
        return [str(s) for s in scp]
    if isinstance(scp, str):
        return scp.split()
    scope = claims.get("scope")
    if isinstance(scope, str):
        return scope.split()
    return []


class OktaTokenVerifier(TokenVerifier):
    """Validate Okta-issued JWT access tokens locally against the issuer's JWKS.

    Local validation (no per-request introspection call) keeps latency flat. The
    JWKS client caches keys and refetches when it sees an unknown ``kid``, which
    covers Okta key rotation.
    """

    def __init__(self, config: OktaAuthConfig, jwks_client: Any | None = None):
        self._config = config
        self._jwks = jwks_client or jwt.PyJWKClient(
            config.jwks_uri, cache_keys=True, lifespan=3600, timeout=10
        )

    def _decode(self, token: str) -> dict[str, Any]:
        signing_key = self._jwks.get_signing_key_from_jwt(token)
        return jwt.decode(
            token,
            signing_key.key,
            algorithms=_ALLOWED_ALGORITHMS,
            audience=self._config.audience,
            issuer=self._config.issuer,
            leeway=_LEEWAY_SECONDS,
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
        )

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            # PyJWKClient does blocking network I/O on a cache miss.
            claims = await anyio.to_thread.run_sync(self._decode, token)
        except jwt.PyJWTError as exc:
            logger.info("rejected bearer token: %s", exc)
            return None
        except Exception as exc:  # JWKS fetch failure, malformed key, etc.
            logger.warning("bearer token check failed: %s", exc)
            return None

        scopes = _scopes_from_claims(claims)
        missing = [s for s in self._config.required_scopes if s not in scopes]
        if missing:
            logger.info("rejected bearer token for %s: missing scope(s) %s", claims.get("sub"), missing)
            return None

        aud = claims.get("aud")
        return AccessToken(
            token=token,
            # Okta: "cid" is the OAuth client that obtained the token. For XAA this
            # is the requesting app's client at the resource authorization server.
            client_id=str(claims.get("cid") or claims.get("client_id") or ""),
            scopes=scopes,
            expires_at=int(claims["exp"]),
            resource=aud if isinstance(aud, str) else None,
            subject=str(claims["sub"]),
            claims={k: claims[k] for k in ("iss", "uid", "cid", "jti") if k in claims},
        )
