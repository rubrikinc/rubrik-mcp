"""Unit tests for HTTP transport auth (Okta / Cross App Access access tokens)."""

import time

import anyio
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from rubrik import http_auth

ISSUER = "https://example.okta.com/oauth2/aus123"
RESOURCE = "https://mcp.example.com/mcp"


class _Key:
    def __init__(self, key):
        self.key = key


class _FakeJWKS:
    def __init__(self, public_key):
        self._pub = public_key

    def get_signing_key_from_jwt(self, token):
        return _Key(self._pub)


@pytest.fixture(scope="module")
def keypair():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return priv, priv.public_key()


def _cfg(**kw):
    env = {"RUBRIK_MCP_OKTA_ISSUER": ISSUER, "RUBRIK_MCP_RESOURCE_URL": RESOURCE, **kw}
    return http_auth.OktaAuthConfig.from_env(env)


def _token(priv, **overrides):
    now = int(time.time())
    claims = {
        "iss": ISSUER, "aud": RESOURCE, "sub": "user@example.com", "uid": "00u1",
        "cid": "0oaclient", "scp": ["rsc.read"], "iat": now, "exp": now + 300,
    }
    claims.update(overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, priv, algorithm="RS256", headers={"kid": "k1"})


def _verify(cfg, pub, token):
    v = http_auth.OktaTokenVerifier(cfg, jwks_client=_FakeJWKS(pub))
    return anyio.run(v.verify_token, token)


def test_valid_token(keypair):
    priv, pub = keypair
    at = _verify(_cfg(), pub, _token(priv))
    assert at is not None
    assert at.subject == "user@example.com"
    assert at.client_id == "0oaclient"
    assert at.scopes == ["rsc.read"]
    assert at.claims["uid"] == "00u1"


@pytest.mark.parametrize("override", [
    {"iss": "https://evil.okta.com/oauth2/aus123"},
    {"aud": "https://other.example.com/mcp"},
    {"exp": int(time.time()) - 3600},
    {"sub": None},
])
def test_rejects_bad_claims(keypair, override):
    priv, pub = keypair
    assert _verify(_cfg(), pub, _token(priv, **override)) is None


def test_rejects_wrong_signature(keypair):
    _, pub = keypair
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert _verify(_cfg(), pub, _token(other)) is None


def test_rejects_hs256(keypair):
    _, pub = keypair
    now = int(time.time())
    tok = jwt.encode({"iss": ISSUER, "aud": RESOURCE, "sub": "x", "iat": now, "exp": now + 60},
                     "secret", algorithm="HS256")
    assert _verify(_cfg(), pub, tok) is None


def test_required_scopes(keypair):
    priv, pub = keypair
    cfg = _cfg(RUBRIK_MCP_REQUIRED_SCOPES="rsc.read, rsc.admin")
    assert _verify(cfg, pub, _token(priv)) is None
    assert _verify(cfg, pub, _token(priv, scp=["rsc.read", "rsc.admin"])) is not None


def test_space_delimited_scope_claim(keypair):
    priv, pub = keypair
    at = _verify(_cfg(), pub, _token(priv, scp=None, scope="a b"))
    assert at.scopes == ["a", "b"]


def test_custom_audience(keypair):
    priv, pub = keypair
    cfg = _cfg(RUBRIK_MCP_OKTA_AUDIENCE="api://rubrik-mcp")
    assert _verify(cfg, pub, _token(priv)) is None
    assert _verify(cfg, pub, _token(priv, aud="api://rubrik-mcp")) is not None


def test_config_requires_issuer_and_resource():
    with pytest.raises(http_auth.AuthConfigError, match="RUBRIK_MCP_OKTA_ISSUER"):
        http_auth.OktaAuthConfig.from_env({"RUBRIK_MCP_RESOURCE_URL": RESOURCE})


def test_config_rejects_org_server():
    with pytest.raises(http_auth.AuthConfigError, match="custom authorization server"):
        http_auth.OktaAuthConfig.from_env(
            {"RUBRIK_MCP_OKTA_ISSUER": "https://example.okta.com", "RUBRIK_MCP_RESOURCE_URL": RESOURCE})


def test_config_requires_https():
    with pytest.raises(http_auth.AuthConfigError, match="https"):
        http_auth.OktaAuthConfig.from_env(
            {"RUBRIK_MCP_OKTA_ISSUER": "http://example.okta.com/oauth2/x", "RUBRIK_MCP_RESOURCE_URL": RESOURCE})


def test_jwks_uri():
    assert _cfg().jwks_uri == f"{ISSUER}/v1/keys"


# --- server wiring -----------------------------------------------------------

def test_auth_none_refuses_non_loopback():
    from rubrik import server
    args = server._parse_args(["--transport", "http", "--host", "0.0.0.0", "--auth", "none"])
    with pytest.raises(http_auth.AuthConfigError, match="loopback"):
        server._configure_http(args)


def test_okta_mode_requires_config(monkeypatch):
    from rubrik import server
    monkeypatch.delenv("RUBRIK_MCP_OKTA_ISSUER", raising=False)
    monkeypatch.delenv("RUBRIK_MCP_RESOURCE_URL", raising=False)
    args = server._parse_args(["--transport", "http"])
    with pytest.raises(http_auth.AuthConfigError):
        server._configure_http(args)


def test_http_app_enforces_bearer_and_serves_metadata(monkeypatch):
    from starlette.testclient import TestClient
    from mcp.server.fastmcp import FastMCP
    from rubrik import server

    monkeypatch.setenv("RUBRIK_MCP_OKTA_ISSUER", ISSUER)
    monkeypatch.setenv("RUBRIK_MCP_RESOURCE_URL", "http://localhost:8000/mcp")
    fresh = FastMCP("rubrik-test")
    monkeypatch.setattr(server, "mcp", fresh)
    server._configure_http(server._parse_args(["--transport", "http"]))

    with TestClient(fresh.streamable_http_app(), base_url="http://localhost:8000") as c:
        r = c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
        assert r.status_code == 401
        assert "resource_metadata=" in r.headers["www-authenticate"]
        prm = c.get("/.well-known/oauth-protected-resource/mcp")
        assert prm.status_code == 200
        assert prm.json()["authorization_servers"] == [f"{ISSUER}/"] or \
            prm.json()["authorization_servers"] == [ISSUER]
