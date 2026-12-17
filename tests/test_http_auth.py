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


class _FakeIssuerKeys:
    """Stands in for OIDC discovery: one key per trusted issuer."""
    def __init__(self, pub, issuers=None):
        self._pub = pub
        self.calls = []

    def signing_key(self, issuer, token):
        self.calls.append(issuer)
        return self._pub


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
    return {"RUBRIK_MCP_ISSUER": ISSUER, "RUBRIK_MCP_TRUSTED_ISSUERS": OKTA}


@pytest.fixture
def authz(env, okta_key, tmp_path):
    cfg = http_auth.XaaConfig.from_env(env)
    reg = http_auth.ClientRegistry(tmp_path / "clients.json")
    secret = reg.add(CLIENT)
    key = http_auth.load_or_create_signing_key(tmp_path)
    server = http_auth.XaaAuthorizationServer(cfg, key, reg, issuer_keys=_FakeIssuerKeys(okta_key.public_key()))
    return server, secret, key


def _id_jag(priv, typ="oauth-id-jag+jwt", **overrides):
    import uuid
    now = int(time.time())
    claims = {"iss": OKTA, "aud": ISSUER, "sub": "00u1", "client_id": CLIENT, "email": "u@example.com",
              "scope": "rsc.read", "jti": str(uuid.uuid4()), "iat": now, "exp": now + 300}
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


def _write_key(path, key=None, mode=0o600):
    from cryptography.hazmat.primitives import serialization
    key = key or ec.generate_private_key(ec.SECP256R1())
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    path.chmod(mode)
    return key


@pytest.mark.parametrize("mode", [0o644, 0o604, 0o620, 0o666])
def test_signing_key_with_loose_mode_is_refused(tmp_path, mode):
    _write_key(tmp_path / "xaa-signing-key.pem", mode=mode)
    with pytest.raises(http_auth.AuthConfigError, match="chmod 600"):
        http_auth.load_or_create_signing_key(tmp_path)


@pytest.mark.parametrize("mode", [0o600, 0o400, 0o440])
def test_signing_key_with_owner_or_group_read_is_accepted(tmp_path, mode):
    k = _write_key(tmp_path / "k.pem", mode=mode)
    assert http_auth.load_signing_key(tmp_path / "k.pem").private_numbers() == k.private_numbers()


def test_signing_key_must_be_p256(tmp_path):
    _write_key(tmp_path / "k.pem", key=ec.generate_private_key(ec.SECP384R1()))
    with pytest.raises(http_auth.AuthConfigError, match="P-256"):
        http_auth.load_signing_key(tmp_path / "k.pem")
    (tmp_path / "junk.pem").write_text("not a key")
    (tmp_path / "junk.pem").chmod(0o600)
    with pytest.raises(http_auth.AuthConfigError, match="PEM"):
        http_auth.load_signing_key(tmp_path / "junk.pem")


def test_explicit_signing_key_file_is_loaded_and_never_created(tmp_path):
    cfg = http_auth.XaaConfig.from_env({"RUBRIK_MCP_ISSUER": ISSUER, "RUBRIK_MCP_TRUSTED_ISSUERS": OKTA})
    secret = tmp_path / "secret" / "signing.pem"
    secret.parent.mkdir()
    env = {"RUBRIK_MCP_SIGNING_KEY_FILE": str(secret)}
    with pytest.raises(http_auth.AuthConfigError, match="does not exist"):
        http_auth.signing_key_for(cfg, env, config_dir=tmp_path)
    assert not secret.exists() and not (tmp_path / "xaa-signing-key.pem").exists()
    k = _write_key(secret)
    assert http_auth.signing_key_for(cfg, env, config_dir=tmp_path).private_numbers() == k.private_numbers()
    assert not (tmp_path / "xaa-signing-key.pem").exists()


def test_without_explicit_file_the_config_dir_key_is_used(tmp_path):
    cfg = http_auth.XaaConfig.from_env({"RUBRIK_MCP_ISSUER": ISSUER, "RUBRIK_MCP_TRUSTED_ISSUERS": OKTA})
    k1 = http_auth.signing_key_for(cfg, {}, config_dir=tmp_path)
    assert (tmp_path / "xaa-signing-key.pem").exists()
    assert http_auth.signing_key_for(cfg, {}, config_dir=tmp_path).private_numbers() == k1.private_numbers()


def test_external_tokens_only_server_writes_no_key(tmp_path):
    cfg = http_auth.XaaConfig.from_env({"RUBRIK_MCP_ISSUER": ISSUER,
                                        "RUBRIK_MCP_EXTERNAL_ISSUERS": "https://login.example.com",
                                        "RUBRIK_MCP_READ_GROUPS": "*"})
    assert not cfg.has_local_auth_server
    # Even a bad explicit setting is ignored: this server never signs a token.
    key = http_auth.signing_key_for(cfg, {"RUBRIK_MCP_SIGNING_KEY_FILE": str(tmp_path / "nope.pem")},
                                    config_dir=tmp_path)
    assert isinstance(key.curve, ec.SECP256R1)
    assert list(tmp_path.glob("*.pem")) == []


def test_default_scopes_are_all_three():
    cfg = http_auth.XaaConfig.from_env({"RUBRIK_MCP_ISSUER": ISSUER, "RUBRIK_MCP_TRUSTED_ISSUERS": OKTA})
    assert cfg.scopes == ["rsc.read", "rsc.write", "rsc.workflows.admin"]


def test_group_setting_that_cannot_take_effect_is_refused():
    base = {"RUBRIK_MCP_ISSUER": ISSUER, "RUBRIK_MCP_TRUSTED_ISSUERS": OKTA, "RUBRIK_MCP_SCOPES": "rsc.read"}
    with pytest.raises(http_auth.AuthConfigError, match="RUBRIK_MCP_WRITE_GROUPS is set.*rsc.write"):
        http_auth.XaaConfig.from_env({**base, "RUBRIK_MCP_WRITE_GROUPS": "writers"})
    with pytest.raises(http_auth.AuthConfigError, match="RUBRIK_MCP_WORKFLOW_ADMIN_GROUPS is set"):
        http_auth.XaaConfig.from_env({**base, "RUBRIK_MCP_WORKFLOW_ADMIN_GROUPS": "admins"})
    # Matching scope present: fine.
    cfg = http_auth.XaaConfig.from_env({**base, "RUBRIK_MCP_SCOPES": "rsc.read rsc.write",
                                        "RUBRIK_MCP_WRITE_GROUPS": "writers"})
    assert cfg.write_groups == ["writers"]
    # Read-only server with no group settings: fine.
    assert http_auth.XaaConfig.from_env(base).scopes == ["rsc.read"]


def test_unknown_scope_is_refused():
    with pytest.raises(http_auth.AuthConfigError, match="unknown scope.*rsc.writes"):
        http_auth.XaaConfig.from_env({"RUBRIK_MCP_ISSUER": ISSUER, "RUBRIK_MCP_TRUSTED_ISSUERS": OKTA,
                                      "RUBRIK_MCP_SCOPES": "rsc.read rsc.writes"})


def test_client_registry_hashes_secret(tmp_path):
    reg = http_auth.ClientRegistry(tmp_path / "c.json")
    secret = reg.add("a")
    assert secret not in (tmp_path / "c.json").read_text()
    assert reg.authenticate("a", secret) is not None
    with pytest.raises(http_auth.AuthConfigError):
        reg.add("a")


def test_config_validation():
    with pytest.raises(http_auth.AuthConfigError, match="RUBRIK_MCP_ISSUER"):
        http_auth.XaaConfig.from_env({"RUBRIK_MCP_TRUSTED_ISSUERS": OKTA})
    with pytest.raises(http_auth.AuthConfigError, match="org authorization server"):
        http_auth.XaaConfig.from_env({"RUBRIK_MCP_ISSUER": ISSUER, "RUBRIK_MCP_TRUSTED_ISSUERS": OKTA + "/oauth2/default"})
    with pytest.raises(http_auth.AuthConfigError, match="RUBRIK_MCP_TRUSTED_ISSUERS"):
        http_auth.XaaConfig.from_env({"RUBRIK_MCP_ISSUER": ISSUER})
    with pytest.raises(http_auth.AuthConfigError, match="https"):
        http_auth.XaaConfig.from_env({"RUBRIK_MCP_ISSUER": "http://mcp.example.com", "RUBRIK_MCP_TRUSTED_ISSUERS": OKTA})
    cfg = http_auth.XaaConfig.from_env({"RUBRIK_MCP_ISSUER": ISSUER, "RUBRIK_MCP_TRUSTED_ISSUERS": OKTA})
    assert cfg.resource_url == RESOURCE and cfg.trusted_issuers == [OKTA]
    assert http_auth.CLAUDE_CLIENT_ID in cfg.public_clients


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
    handler.__self__._issuer_keys = _FakeIssuerKeys(okta_key.public_key())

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
    monkeypatch.setenv("RUBRIK_MCP_TRUSTED_ISSUERS", OKTA)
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



# --- items 1-4: replay, public clients, discovery, resource -----------------

def test_replay_rejected(authz, okta_key):
    server, secret, _ = authz
    tok = _id_jag(okta_key)
    server.redeem(_basic(CLIENT, secret), _form(tok))
    with pytest.raises(http_auth.OAuthError, match="already used"):
        server.redeem(_basic(CLIENT, secret), _form(tok))


def test_missing_jti_rejected(authz, okta_key):
    server, secret, _ = authz
    with pytest.raises(http_auth.OAuthError) as e:
        server.redeem(_basic(CLIENT, secret), _form(_id_jag(okta_key, jti=None)))
    assert e.value.error == "invalid_grant"


def test_claude_public_client(authz, okta_key):
    server, _, _ = authz
    cid = http_auth.CLAUDE_CLIENT_ID
    out = server.redeem({}, _form(_id_jag(okta_key, client_id=cid), client_id=cid))
    assert out["access_token"]


def test_unknown_public_client_rejected(authz, okta_key):
    server, _, _ = authz
    with pytest.raises(http_auth.OAuthError) as e:
        server.redeem({}, _form(_id_jag(okta_key, client_id="someone"), client_id="someone"))
    assert e.value.error == "invalid_client"


def test_registered_client_needs_secret(authz, okta_key):
    server, _, _ = authz
    with pytest.raises(http_auth.OAuthError) as e:
        server.redeem({}, _form(_id_jag(okta_key), client_id=CLIENT))
    assert e.value.error == "invalid_client"


def test_extra_trusted_issuer(env, okta_key, tmp_path):
    claude_iss = "https://identity.anthropic.com/issuers/abc"
    cfg = http_auth.XaaConfig.from_env({**env, "RUBRIK_MCP_TRUSTED_ISSUERS": f"{OKTA} {claude_iss}"})
    reg = http_auth.ClientRegistry(tmp_path / "c.json")
    keys = _FakeIssuerKeys(okta_key.public_key())
    server = http_auth.XaaAuthorizationServer(cfg, http_auth.load_or_create_signing_key(tmp_path), reg, issuer_keys=keys)
    cid = http_auth.CLAUDE_CLIENT_ID
    server.redeem({}, _form(_id_jag(okta_key, iss=claude_iss, client_id=cid), client_id=cid))
    assert keys.calls == [claude_iss]
    # A prefix of a trusted issuer is not trusted.
    with pytest.raises(http_auth.OAuthError, match="untrusted"):
        server.redeem({}, _form(_id_jag(okta_key, iss=claude_iss + "x", client_id=cid), client_id=cid))


def test_untrusted_issuer_never_fetches_keys(authz, okta_key):
    server, secret, _ = authz
    with pytest.raises(http_auth.OAuthError):
        server.redeem(_basic(CLIENT, secret), _form(_id_jag(okta_key, iss="https://evil.example.com")))
    assert server._issuer_keys.calls == []


@pytest.mark.parametrize("resource,ok", [
    (None, True), (RESOURCE, True), (ISSUER, True), (RESOURCE + "/", True),
    ("https://other.example.com/mcp", False),
])
def test_resource_parameter(authz, okta_key, resource, ok):
    server, secret, _ = authz
    form = _form(_id_jag(okta_key))
    if resource:
        form["resource"] = resource
    if ok:
        assert server.redeem(_basic(CLIENT, secret), form)["access_token"]
    else:
        with pytest.raises(http_auth.OAuthError) as e:
            server.redeem(_basic(CLIENT, secret), form)
        assert e.value.error == "invalid_target"


def test_resource_claim_checked(authz, okta_key):
    server, secret, _ = authz
    with pytest.raises(http_auth.OAuthError) as e:
        server.redeem(_basic(CLIENT, secret), _form(_id_jag(okta_key, resource="https://other.example.com")))
    assert e.value.error == "invalid_target"


def test_metadata_advertises_public_client_auth(authz):
    server, _, _ = authz
    assert "none" in server.metadata()["token_endpoint_auth_methods_supported"]


def test_issuer_keys_discovery_checks_issuer():
    class _Resp:
        def __init__(self, doc, status=200):
            self._doc, self.status_code = doc, status
        def json(self):
            return self._doc

    keys = http_auth.IssuerKeys(http_get=lambda url: _Resp({"issuer": "https://other", "jwks_uri": "https://x/keys"}))
    with pytest.raises(ValueError, match="does not match"):
        keys._jwks_client("https://idp.example.com")
    keys = http_auth.IssuerKeys(http_get=lambda url: _Resp({"issuer": "https://idp.example.com", "jwks_uri": "http://x/keys"}))
    with pytest.raises(ValueError, match="https jwks_uri"):
        keys._jwks_client("https://idp.example.com")


def test_issuer_keys_falls_back_to_rfc8414():
    class _Resp:
        def __init__(self, doc, status=200):
            self._doc, self.status_code = doc, status
        def json(self):
            return self._doc
    seen = []

    def get(url):
        seen.append(url)
        if "openid-configuration" in url:
            return _Resp({}, 404)
        return _Resp({"issuer": "https://as.example.com/tenant1", "jwks_uri": "https://as.example.com/keys"})
    assert http_auth.IssuerKeys(http_get=get)._discover_jwks_uri("https://as.example.com/tenant1") == \
        "https://as.example.com/keys"
    assert seen[1] == "https://as.example.com/.well-known/oauth-authorization-server/tenant1"


def test_legacy_okta_org_setting_still_works():
    cfg = http_auth.XaaConfig.from_env({"RUBRIK_MCP_ISSUER": ISSUER, "RUBRIK_MCP_OKTA_ORG": OKTA + "/"})
    assert cfg.trusted_issuers == [OKTA]
    cfg = http_auth.XaaConfig.from_env({"RUBRIK_MCP_ISSUER": ISSUER, "RUBRIK_MCP_OKTA_ORG": OKTA,
                                        "RUBRIK_MCP_TRUSTED_ISSUERS": "https://idp.example.com"})
    assert cfg.trusted_issuers == ["https://idp.example.com", OKTA]


def test_non_okta_issuer_with_oauth2_path_allowed():
    # The custom-authorization-server guard applies to Okta hosts only.
    cfg = http_auth.XaaConfig.from_env({"RUBRIK_MCP_ISSUER": ISSUER,
                                        "RUBRIK_MCP_TRUSTED_ISSUERS": "https://idp.example.com/oauth2/x"})
    assert cfg.trusted_issuers == ["https://idp.example.com/oauth2/x"]


def test_auth_okta_is_alias_for_xaa(env, monkeypatch):
    from rubrik import server
    assert server._parse_args(["--transport", "http"]).auth == "xaa"
    assert server._parse_args(["--transport", "http", "--auth", "okta"]).auth == "okta"
