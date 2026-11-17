"""Unit tests for HTTP transport auth: Okta Cross App Access (ID-JAG redemption)."""

import base64
import time
from urllib.parse import urlencode

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from rubrik import http_auth

OKTA = "https://integrator-1.okta.com"
ISSUER = "http://localhost:8000"
RESOURCE = "http://localhost:8000/mcp"
CLIENT = "agent-1"


class _Key:
    def __init__(self, key):
        self.key = key


class _FakeJWKS:
    def __init__(self, pub):
        self._pub = pub

    def get_signing_key_from_jwt(self, token):
        return _Key(self._pub)


@pytest.fixture(scope="module")
def okta_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(autouse=True)
def _isolated_audit_log(monkeypatch, tmp_path):
    # server.audit_logger is bound to the real config dir at import time; keep
    # these tests from writing token events into the developer's audit log.
    import logging
    from rubrik import server
    audit = logging.getLogger("rubrik.mcp.audit.test_http_auth")
    audit.handlers = [logging.FileHandler(tmp_path / "audit.log")]
    audit.propagate = False
    monkeypatch.setattr(server, "audit_logger", audit)


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("RUBRIK_MCP_CONFIG_DIR", str(tmp_path))
    return {"RUBRIK_MCP_ISSUER": ISSUER, "RUBRIK_MCP_OKTA_ORG": OKTA}


@pytest.fixture
def authz(env, okta_key, tmp_path):
    cfg = http_auth.XaaConfig.from_env(env)
    reg = http_auth.ClientRegistry(tmp_path / "clients.json")
    secret = reg.add(CLIENT)
    key = http_auth.load_or_create_signing_key(tmp_path)
    server = http_auth.XaaAuthorizationServer(cfg, key, reg, okta_jwks=_FakeJWKS(okta_key.public_key()))
    return server, secret, key


def _id_jag(priv, typ="oauth-id-jag+jwt", **overrides):
    now = int(time.time())
    claims = {"iss": OKTA, "aud": ISSUER, "sub": "00u1", "client_id": CLIENT, "email": "u@example.com",
              "scope": "rsc.read", "jti": "j1", "iat": now, "exp": now + 300}
    claims.update(overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, priv, algorithm="RS256", headers={"typ": typ, "kid": "k1"})


def _basic(cid, sec):
    return {"authorization": "Basic " + base64.b64encode(f"{cid}:{sec}".encode()).decode()}


def _form(assertion, **kw):
    return {"grant_type": http_auth.GRANT_JWT_BEARER, "assertion": assertion, **kw}


def test_redeem_issues_access_token_that_verifies(authz, okta_key, env):
    import anyio
    server, secret, key = authz
    out = server.redeem(_basic(CLIENT, secret), _form(_id_jag(okta_key)))
    assert out["token_type"] == "Bearer" and out["scope"] == "rsc.read"
    assert "refresh_token" not in out
    verifier = http_auth.LocalTokenVerifier(server.config, key.public_key())
    at = anyio.run(verifier.verify_token, out["access_token"])
    assert at.subject == "00u1" and at.client_id == CLIENT and at.scopes == ["rsc.read"]
    assert at.claims["email"] == "u@example.com"


def test_client_secret_post(authz, okta_key):
    server, secret, _ = authz
    out = server.redeem({}, _form(_id_jag(okta_key), client_id=CLIENT, client_secret=secret))
    assert out["access_token"]


@pytest.mark.parametrize("headers_fn,error", [
    (lambda s: _basic(CLIENT, "wrong"), "invalid_client"),
    (lambda s: _basic("nobody", s), "invalid_client"),
    (lambda s: {}, "invalid_client"),
])
def test_client_auth_failures(authz, okta_key, headers_fn, error):
    server, secret, _ = authz
    with pytest.raises(http_auth.OAuthError) as e:
        server.redeem(headers_fn(secret), _form(_id_jag(okta_key)))
    assert e.value.error == error and e.value.status == 401


@pytest.mark.parametrize("kwargs", [
    {"iss": "https://evil.okta.com"},
    {"aud": "http://localhost:8000/"},  # trailing slash must not match
    {"exp": int(time.time()) - 3600},
    {"client_id": "someone-else"},
    {"sub": None},
    {"typ": "JWT"},
])
def test_id_jag_rejections(authz, okta_key, kwargs):
    server, secret, _ = authz
    with pytest.raises(http_auth.OAuthError) as e:
        server.redeem(_basic(CLIENT, secret), _form(_id_jag(okta_key, **kwargs)))
    assert e.value.error == "invalid_grant"


def test_id_jag_wrong_signature(authz):
    server, secret, _ = authz
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(http_auth.OAuthError, match="rejected"):
        server.redeem(_basic(CLIENT, secret), _form(_id_jag(other)))


def test_wrong_grant_type(authz, okta_key):
    server, secret, _ = authz
    with pytest.raises(http_auth.OAuthError) as e:
        server.redeem(_basic(CLIENT, secret), {"grant_type": "client_credentials"})
    assert e.value.error == "unsupported_grant_type"


def test_scope_handling(authz, okta_key):
    server, secret, _ = authz
    with pytest.raises(http_auth.OAuthError) as e:
        server.redeem(_basic(CLIENT, secret), _form(_id_jag(okta_key), scope="rsc.admin"))
    assert e.value.error == "invalid_scope"
    with pytest.raises(http_auth.OAuthError):
        server.redeem(_basic(CLIENT, secret), _form(_id_jag(okta_key, scope="other")))


def test_access_token_rejected_by_wrong_key_or_audience(authz, okta_key):
    import anyio
    server, secret, _ = authz
    out = server.redeem(_basic(CLIENT, secret), _form(_id_jag(okta_key)))
    stranger = ec.generate_private_key(ec.SECP256R1()).public_key()
    assert anyio.run(http_auth.LocalTokenVerifier(server.config, stranger).verify_token, out["access_token"]) is None
    # An Okta-signed token must not pass as one of ours.
    assert anyio.run(http_auth.LocalTokenVerifier(server.config, okta_key.public_key()).verify_token,
                     _id_jag(okta_key, aud=RESOURCE, iss=ISSUER)) is None


def test_signing_key_persists_with_0600(tmp_path):
    k1 = http_auth.load_or_create_signing_key(tmp_path)
    k2 = http_auth.load_or_create_signing_key(tmp_path)
    assert k1.private_numbers() == k2.private_numbers()
    assert oct((tmp_path / "xaa-signing-key.pem").stat().st_mode & 0o777) == "0o600"


def test_client_registry_hashes_secret(tmp_path):
    reg = http_auth.ClientRegistry(tmp_path / "c.json")
    secret = reg.add("a")
    assert secret not in (tmp_path / "c.json").read_text()
    assert reg.authenticate("a", secret) is not None
    with pytest.raises(http_auth.AuthConfigError):
        reg.add("a")


def test_config_validation():
    with pytest.raises(http_auth.AuthConfigError, match="RUBRIK_MCP_ISSUER"):
        http_auth.XaaConfig.from_env({"RUBRIK_MCP_OKTA_ORG": OKTA})
    with pytest.raises(http_auth.AuthConfigError, match="org authorization server"):
        http_auth.XaaConfig.from_env({"RUBRIK_MCP_ISSUER": ISSUER, "RUBRIK_MCP_OKTA_ORG": OKTA + "/oauth2/default"})
    with pytest.raises(http_auth.AuthConfigError, match="https"):
        http_auth.XaaConfig.from_env({"RUBRIK_MCP_ISSUER": "http://mcp.example.com", "RUBRIK_MCP_OKTA_ORG": OKTA})
    cfg = http_auth.XaaConfig.from_env({"RUBRIK_MCP_ISSUER": ISSUER, "RUBRIK_MCP_OKTA_ORG": OKTA})
    assert cfg.resource_url == RESOURCE and cfg.okta_jwks_uri == f"{OKTA}/oauth2/v1/keys"


# --- server wiring -----------------------------------------------------------

def test_auth_none_refuses_non_loopback():
    from rubrik import server
    args = server._parse_args(["--transport", "http", "--host", "0.0.0.0", "--auth", "none"])
    with pytest.raises(http_auth.AuthConfigError, match="loopback"):
        server._configure_http(args)


def test_http_app_end_to_end(env, okta_key, tmp_path, monkeypatch):
    from starlette.testclient import TestClient
    from mcp.server.fastmcp import FastMCP
    from rubrik import server

    for k, v in env.items():
        monkeypatch.setenv(k, v)
    secret = http_auth.ClientRegistry().add(CLIENT)
    fresh = FastMCP("rubrik-test")
    monkeypatch.setattr(server, "mcp", fresh)
    server._configure_http(server._parse_args(["--transport", "http"]))
    # Swap in the fake Okta JWKS on the registered /token handler's server object.
    handler = next(r for r in fresh._custom_starlette_routes if r.path == "/token").endpoint
    handler.__self__._okta_jwks = _FakeJWKS(okta_key.public_key())

    with TestClient(fresh.streamable_http_app(), base_url="http://localhost:8000") as c:
        r = c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
        assert r.status_code == 401
        assert c.get("/.well-known/oauth-protected-resource/mcp").json()["authorization_servers"][0].rstrip("/") == ISSUER
        md = c.get("/.well-known/oauth-authorization-server").json()
        assert md["authorization_grant_profiles_supported"] == [http_auth.PROFILE_ID_JAG]

        r = c.post("/token", content=urlencode(_form(_id_jag(okta_key))),
                   headers={**_basic(CLIENT, secret), "content-type": "application/x-www-form-urlencoded"})
        assert r.status_code == 200, r.text
        assert r.headers["cache-control"] == "no-store"
        token = r.json()["access_token"]

        r = c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "t", "version": "1"}}},
            headers={"authorization": f"Bearer {token}", "accept": "application/json, text/event-stream"})
        assert r.status_code == 200, r.text


def test_proxy_host_header_allowed(env, monkeypatch):
    from starlette.testclient import TestClient
    from mcp.server.fastmcp import FastMCP
    from rubrik import server

    monkeypatch.setenv("RUBRIK_MCP_ISSUER", "https://mcp.example.com")
    monkeypatch.setenv("RUBRIK_MCP_OKTA_ORG", OKTA)
    fresh = FastMCP("rubrik-test")
    monkeypatch.setattr(server, "mcp", fresh)
    server._configure_http(server._parse_args(["--transport", "http"]))
    with TestClient(fresh.streamable_http_app(), base_url="https://mcp.example.com") as c:
        # Reaches auth (401), not the host check (421).
        assert c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"}).status_code == 401
        # The issuer host is allowed; an unrelated host is refused by the host check
        # once a token gets past auth, so only check it is in the allowlist here.
        assert "mcp.example.com" in fresh.settings.transport_security.allowed_hosts
        assert "evil.example.com" not in fresh.settings.transport_security.allowed_hosts
