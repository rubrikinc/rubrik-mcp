"""OIDC sign-in and the MCP OAuth authorization code flow, end to end over HTTP."""

import base64
import hashlib
import logging
import re
import time
from urllib.parse import parse_qs, urlencode, urlparse

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from rubrik import http_auth, oauth_flow

ISSUER = "https://mcp.example.com"
IDP = "https://idp.example.com"
CIMD_ID = "https://client.example.com/oauth/metadata.json"
CLIENT_CB = "https://client.example.com/callback"


@pytest.fixture(autouse=True)
def _isolated_audit_log(monkeypatch, tmp_path):
    from rubrik import server
    audit = logging.getLogger("rubrik.mcp.audit.test_oauth_flow")
    audit.handlers = [logging.FileHandler(tmp_path / "audit.log")]
    audit.propagate = False
    monkeypatch.setattr(server, "audit_logger", audit)


@pytest.fixture(scope="module")
def idp_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


class _Resp:
    def __init__(self, status, body):
        self.status_code, self._body = status, body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(self.status_code)

    def json(self):
        return self._body


class _Key:
    def __init__(self, key):
        self.key = key


class FakeIdP:
    """Discovery, token endpoint, and JWKS for a fake OIDC provider."""

    def __init__(self, key):
        self.key = key
        self.claims = {}
        self.nonce = None
        self.token_requests = []

    def get(self, url):
        assert url == f"{IDP}/.well-known/openid-configuration"
        return _Resp(200, {"issuer": IDP, "authorization_endpoint": f"{IDP}/authorize",
                           "token_endpoint": f"{IDP}/token", "jwks_uri": f"{IDP}/keys",
                           "token_endpoint_auth_methods_supported": ["client_secret_basic"]})

    def post(self, url, data=None, auth=None):
        self.token_requests.append((url, data, auth))
        now = int(time.time())
        claims = {"iss": IDP, "aud": "mcp-app", "sub": "00u-user", "email": "user@example.com",
                  "iat": now, "exp": now + 300, "nonce": self.nonce, **self.claims}
        return _Resp(200, {"id_token": jwt.encode(claims, self.key, algorithm="RS256")})

    def get_signing_key_from_jwt(self, token):
        return _Key(self.key.public_key())


def _secret_file(tmp_path, name="oidc-secret", value="app-secret"):
    f = tmp_path / name
    f.write_text(value)
    f.chmod(0o600)
    return str(f)


def _cimd_doc(client_id):
    return {"client_id": client_id, "client_name": "Example AI", "redirect_uris": [CLIENT_CB]}


@pytest.fixture
def app(monkeypatch, tmp_path, idp_key):
    from mcp.server.fastmcp import FastMCP
    from starlette.testclient import TestClient
    from rubrik import server

    env = {"RUBRIK_MCP_CONFIG_DIR": str(tmp_path), "RUBRIK_MCP_ISSUER": ISSUER,
           "RUBRIK_MCP_OIDC_ISSUER": IDP, "RUBRIK_MCP_OIDC_CLIENT_ID": "mcp-app",
           "RUBRIK_MCP_OIDC_CLIENT_SECRET_FILE": _secret_file(tmp_path),
           "RUBRIK_MCP_WRITE_GROUPS": "rubrik-writers", "RUBRIK_MCP_READ_GROUPS": "*",
           "RUBRIK_MCP_CIMD_ALLOWED_HOSTS": "client.example.com"}
    for k in ("RUBRIK_MCP_TRUSTED_ISSUERS", "RUBRIK_MCP_OKTA_ORG", "RUBRIK_MCP_DCR_ENABLED",
              "RUBRIK_MCP_OIDC_CLIENT_SECRET", "RUBRIK_MCP_READ_GROUPS"):
        monkeypatch.delenv(k, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    fresh = FastMCP("rubrik-test")
    monkeypatch.setattr(server, "mcp", fresh)
    server._configure_http(server._parse_args(["--transport", "http"]))
    interactive = next(r for r in fresh._custom_starlette_routes if r.path == "/login").endpoint.__self__
    idp = FakeIdP(idp_key)
    interactive.provider = oauth_flow.OidcProvider(interactive.oidc, http_get=idp.get, http_post=idp.post,
                                                   jwks_client=idp)
    interactive.cimd = oauth_flow.CimdResolver(fetch=_cimd_doc)

    class Ctx:
        pass
    ctx = Ctx()
    ctx.idp, ctx.interactive, ctx.mcp = idp, interactive, fresh
    with TestClient(fresh.streamable_http_app(), base_url=ISSUER, follow_redirects=False) as client:
        ctx.client = client
        yield ctx


def _pkce():
    verifier = "v" * 50
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def _authorize_params(challenge, client_id=CIMD_ID, scope="rsc.read rsc.write", **extra):
    return {"response_type": "code", "client_id": client_id, "redirect_uri": CLIENT_CB, "state": "s1",
            "code_challenge": challenge, "code_challenge_method": "S256", "scope": scope, **extra}


def _sign_in_then_authorize(ctx, params, groups=None, consent="allow"):
    """Run /authorize through sign-in and consent; return the final redirect Location."""
    c = ctx.client
    r = c.get("/authorize?" + urlencode(params))
    assert r.status_code in (200, 302)
    if r.status_code == 302 and not r.headers["location"].startswith("/login?"):
        return r.headers["location"]  # already signed in, trusted client
    if r.status_code == 200:  # already signed in, consent page
        return _consent(c, r, consent)
    r = c.get(r.headers["location"])
    assert r.status_code == 302
    idp_url = urlparse(r.headers["location"])
    assert idp_url.netloc == "idp.example.com"
    q = parse_qs(idp_url.query)
    assert q["code_challenge_method"] == ["S256"] and q["redirect_uri"] == [f"{ISSUER}/callback"]
    ctx.idp.nonce = q["nonce"][0]
    ctx.idp.claims = {"groups": groups or []}
    r = c.get("/callback?" + urlencode({"code": "idp-code", "state": q["state"][0]}))
    assert r.status_code == 302, r.text
    r = c.get(r.headers["location"])
    if r.status_code == 302:  # trusted client: no consent page
        return r.headers["location"]
    return _consent(c, r, consent)


def _consent(c, r, consent):
    assert r.status_code == 200 and "Allow access?" in r.text
    rid = re.search(r"name='request_id' value='([^']+)'", r.text).group(1)
    csrf = re.search(r"name='csrf' value='([^']+)'", r.text).group(1)
    r = c.post("/authorize", data={"request_id": rid, "csrf": csrf, "decision": consent})
    assert r.status_code == 302
    return r.headers["location"]


def _code_from(location):
    q = parse_qs(urlparse(location).query)
    assert q["state"] == ["s1"] and q["iss"] == [ISSUER]
    return q["code"][0]


def _token(ctx, **form):
    return ctx.client.post("/token", data=form)


# --- the full flow -----------------------------------------------------------

def test_full_flow_cimd_client_with_write_group(app, tmp_path):
    verifier, challenge = _pkce()
    loc = _sign_in_then_authorize(app, _authorize_params(challenge), groups=["rubrik-writers"])
    code = _code_from(loc)
    r = _token(app, grant_type="authorization_code", code=code, redirect_uri=CLIENT_CB,
               client_id=CIMD_ID, code_verifier=verifier)
    assert r.status_code == 200, r.text
    tok = r.json()
    assert tok["scope"] == "rsc.read rsc.write" and tok["refresh_token"]
    assert r.headers["cache-control"] == "no-store"
    claims = jwt.decode(tok["access_token"], options={"verify_signature": False})
    assert claims["auth_method"] == "oauth" and claims["idp_iss"] == IDP and claims["email"] == "user@example.com"

    r = app.client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
        headers={"authorization": f"Bearer {tok['access_token']}", "accept": "application/json, text/event-stream"})
    assert r.status_code == 200

    # Refresh rotates; reusing the old token revokes the whole family.
    r2 = _token(app, grant_type="refresh_token", refresh_token=tok["refresh_token"], client_id=CIMD_ID)
    assert r2.status_code == 200 and r2.json()["refresh_token"] != tok["refresh_token"]
    r3 = _token(app, grant_type="refresh_token", refresh_token=tok["refresh_token"], client_id=CIMD_ID)
    assert r3.status_code == 400 and r3.json()["error"] == "invalid_grant"
    r4 = _token(app, grant_type="refresh_token", refresh_token=r2.json()["refresh_token"], client_id=CIMD_ID)
    assert r4.status_code == 400

    # Each step of the sign-in and token flow is audited, with the client address.
    import json
    events = [json.loads(x) for x in (tmp_path / "audit.log").read_text().splitlines()]
    names = [e["event"] for e in events]
    for name in ("sso_sign_in", "oauth_consent_approved", "oauth_code_issued", "oauth_token_issued",
                 "oauth_refresh_reuse"):
        assert name in names, names
    issued = [e for e in events if e["event"] == "oauth_token_issued"]
    assert [e["grant_type"] for e in issued] == ["authorization_code", "refresh_token"]
    # Request events carry the client address; admin_state_loaded comes from startup, not a request.
    assert all(e.get("client_ip") for e in events if e["event"] not in ("sso_sign_in_failed", "admin_state_loaded"))


def test_user_without_group_gets_read_only(app):
    verifier, challenge = _pkce()
    code = _code_from(_sign_in_then_authorize(app, _authorize_params(challenge), groups=["other"]))
    r = _token(app, grant_type="authorization_code", code=code, redirect_uri=CLIENT_CB,
               client_id=CIMD_ID, code_verifier=verifier)
    assert r.json()["scope"] == "rsc.read"


def test_consent_denied(app):
    _, challenge = _pkce()
    loc = _sign_in_then_authorize(app, _authorize_params(challenge), consent="deny")
    assert parse_qs(urlparse(loc).query)["error"] == ["access_denied"]


def test_preregistered_confidential_client_skips_consent_and_needs_secret(app):
    reg = http_auth.ClientRegistry()
    secret = reg.add("copilot", redirect_uris=[CLIENT_CB])
    verifier, challenge = _pkce()
    code = _code_from(_sign_in_then_authorize(app, _authorize_params(challenge, client_id="copilot")))
    r = _token(app, grant_type="authorization_code", code=code, redirect_uri=CLIENT_CB,
               client_id="copilot", code_verifier=verifier)
    assert r.status_code == 401
    code = _code_from(_sign_in_then_authorize(app, _authorize_params(challenge, client_id="copilot")))
    r = _token(app, grant_type="authorization_code", code=code, redirect_uri=CLIENT_CB,
               client_id="copilot", client_secret=secret, code_verifier=verifier)
    assert r.status_code == 200, r.text


# --- refusals ----------------------------------------------------------------

def test_wrong_verifier_and_code_reuse(app):
    verifier, challenge = _pkce()
    code = _code_from(_sign_in_then_authorize(app, _authorize_params(challenge)))
    r = _token(app, grant_type="authorization_code", code=code, redirect_uri=CLIENT_CB,
               client_id=CIMD_ID, code_verifier="x" * 50)
    assert r.json()["error"] == "invalid_grant"
    # The code was consumed by the failed attempt.
    r = _token(app, grant_type="authorization_code", code=code, redirect_uri=CLIENT_CB,
               client_id=CIMD_ID, code_verifier=verifier)
    assert r.json()["error"] == "invalid_grant"


def _sign_in(ctx, groups=None):
    """Sign in through /login only, so later /authorize calls have a session."""
    c = ctx.client
    r = c.get("/login")
    q = parse_qs(urlparse(r.headers["location"]).query)
    ctx.idp.nonce = q["nonce"][0]
    ctx.idp.claims = {"groups": groups or []}
    r = c.get("/callback?" + urlencode({"code": "idp-code", "state": q["state"][0]}))
    assert r.status_code == 302, r.text


def test_unregistered_redirect_uri_is_not_followed(app):
    _, challenge = _pkce()
    params = _authorize_params(challenge, redirect_uri="https://evil.example.com/cb")
    # Before sign-in, a CIMD client goes to the local sign-in page only.
    r = app.client.get("/authorize?" + urlencode(params))
    assert r.status_code == 302 and r.headers["location"].startswith("/login?")
    _sign_in(app)
    r = app.client.get("/authorize?" + urlencode(params))
    assert r.status_code == 400 and "location" not in r.headers


def test_pkce_required(app):
    params = _authorize_params("x")
    params.pop("code_challenge_method")
    _sign_in(app)
    r = app.client.get("/authorize?" + urlencode(params))
    assert r.status_code == 302 and "error=invalid_request" in r.headers["location"]


def test_cimd_is_not_fetched_before_sign_in(app):
    fetched = []
    app.interactive.cimd = oauth_flow.CimdResolver(fetch=lambda url: fetched.append(url) or _cimd_doc(url))
    _, challenge = _pkce()
    r = app.client.get("/authorize?" + urlencode(_authorize_params(challenge)))
    assert r.status_code == 302 and r.headers["location"].startswith("/login?")
    assert fetched == []
    _sign_in(app)
    r = app.client.get("/authorize?" + urlencode(_authorize_params(challenge)))
    assert r.status_code == 200 and fetched == [CIMD_ID]


def test_cimd_url_syntax_is_checked_before_sign_in(app):
    _, challenge = _pkce()
    params = _authorize_params(challenge, client_id="https://user:pw@client.example.com/meta")
    r = app.client.get("/authorize?" + urlencode(params))
    assert r.status_code == 400 and "location" not in r.headers


def test_unknown_client(app):
    _, challenge = _pkce()
    r = app.client.get("/authorize?" + urlencode(_authorize_params(challenge, client_id="nobody")))
    assert r.status_code == 400


def test_id_token_nonce_mismatch_fails_sign_in(app):
    r = app.client.get("/login")
    q = parse_qs(urlparse(r.headers["location"]).query)
    app.idp.nonce = "wrong"
    r = app.client.get("/callback?" + urlencode({"code": "c", "state": q["state"][0]}))
    assert r.status_code == 403 and "rubrik_mcp_session" not in r.cookies


def test_callback_with_idp_error(app):
    r = app.client.get("/login")
    state = parse_qs(urlparse(r.headers["location"]).query)["state"][0]
    r = app.client.get("/callback?" + urlencode({"state": state, "error": "access_denied",
                                                "error_description": "User is not assigned"}))
    assert r.status_code == 403 and "User is not assigned" in r.text


def test_expired_session_refuses_refresh(app):
    verifier, challenge = _pkce()
    code = _code_from(_sign_in_then_authorize(app, _authorize_params(challenge)))
    tok = _token(app, grant_type="authorization_code", code=code, redirect_uri=CLIENT_CB,
                 client_id=CIMD_ID, code_verifier=verifier).json()
    entry = app.interactive._refresh.get(tok["refresh_token"])
    entry["session_expires"] = int(time.time()) - 1
    r = _token(app, grant_type="refresh_token", refresh_token=tok["refresh_token"], client_id=CIMD_ID)
    assert r.json()["error"] == "invalid_grant"


# --- landing page, metadata, DCR, CIMD -----------------------------------------

def test_landing_page(app):
    r = app.client.get("/")
    assert "Sign in" in r.text
    _, challenge = _pkce()
    _sign_in_then_authorize(app, _authorize_params(challenge))
    r = app.client.get("/")
    assert "user@example.com" in r.text and f"{ISSUER}/mcp" in r.text
    r = app.client.get("/logout")
    assert "Signed out" in r.text


def test_metadata(app):
    md = app.client.get("/.well-known/oauth-authorization-server").json()
    assert md["authorization_endpoint"] == f"{ISSUER}/authorize"
    assert md["code_challenge_methods_supported"] == ["S256"]
    assert md["client_id_metadata_document_supported"] is True
    assert "authorization_code" in md["grant_types_supported"]
    assert "registration_endpoint" not in md


def test_dcr_off_by_default(app):
    r = app.client.post("/register", json={"redirect_uris": [CLIENT_CB]})
    assert r.status_code == 404


DCR_TOKEN = "i" * 40


def test_dcr_when_enabled(app, monkeypatch):
    import dataclasses
    app.interactive.oidc = dataclasses.replace(app.interactive.oidc, dcr_enabled=True,
                                               dcr_initial_access_token=DCR_TOKEN)
    body = {"redirect_uris": [CLIENT_CB], "client_name": "Copilot Studio"}
    # No token, or the wrong one: refused, and nothing is registered.
    assert app.client.post("/register", json=body).status_code == 401
    r = app.client.post("/register", json=body, headers={"Authorization": "Bearer " + "x" * 40})
    assert r.status_code == 401 and r.headers["WWW-Authenticate"].startswith("Bearer")
    auth = {"Authorization": f"Bearer {DCR_TOKEN}"}
    r = app.client.post("/register", json=body, headers=auth)
    assert r.status_code == 201, r.text
    cid = r.json()["client_id"]
    assert "client_secret" not in r.json()
    verifier, challenge = _pkce()
    loc = _sign_in_then_authorize(app, _authorize_params(challenge, client_id=cid))  # consent shown
    code = _code_from(loc)
    r = _token(app, grant_type="authorization_code", code=code, redirect_uri=CLIENT_CB,
               client_id=cid, code_verifier=verifier)
    assert r.status_code == 200
    assert app.client.post("/register", json={"redirect_uris": ["http://evil.example.com/cb"]},
                           headers=auth).status_code == 400


def test_dcr_needs_an_initial_access_token_file(tmp_path):
    env = _oidc_env(RUBRIK_MCP_OIDC_CLIENT_SECRET_FILE=_secret_file(tmp_path), RUBRIK_MCP_DCR_ENABLED="true")
    with pytest.raises(http_auth.AuthConfigError, match="RUBRIK_MCP_DCR_INITIAL_ACCESS_TOKEN_FILE"):
        oauth_flow.OidcConfig.from_env(env)
    env["RUBRIK_MCP_DCR_INITIAL_ACCESS_TOKEN_FILE"] = _secret_file(tmp_path, "dcr", "short")
    with pytest.raises(http_auth.AuthConfigError, match="at least 32"):
        oauth_flow.OidcConfig.from_env(env)
    env["RUBRIK_MCP_DCR_INITIAL_ACCESS_TOKEN_FILE"] = _secret_file(tmp_path, "dcr", DCR_TOKEN)
    assert oauth_flow.OidcConfig.from_env(env).dcr_initial_access_token == DCR_TOKEN


def test_read_groups_limit_sign_in(app, monkeypatch):
    import dataclasses
    app.interactive.oidc = dataclasses.replace(app.interactive.oidc, read_groups=["rubrik-readers"])
    app.idp.claims = {"groups": ["everyone"]}
    r = app.client.get("/login")
    state = parse_qs(urlparse(r.headers["location"]).query)["state"][0]
    app.idp.nonce = app.interactive._pending.get(state)["nonce"]
    r = app.client.get(f"/callback?code=abc&state={state}")
    assert r.status_code == 403 and "not in a group" in r.text
    assert oauth_flow.OidcConfig.scopes_for(app.interactive.oidc, ["rubrik-readers"]) == {"rsc.read"}
    # A write group member needs no read group membership.
    assert "rsc.write" in app.interactive.oidc.scopes_for(["rubrik-writers"])


def test_cimd_document_must_match():
    res = oauth_flow.CimdResolver(fetch=lambda url: {"client_id": "https://other", "redirect_uris": [CLIENT_CB]})
    with pytest.raises(http_auth.OAuthError):
        res.resolve(CIMD_ID)


@pytest.mark.parametrize("url", ["https://127.0.0.1/meta", "https://localhost/meta", "http://example.com/m"])
def test_cimd_refuses_private_or_plain_http(url):
    with pytest.raises(http_auth.OAuthError):
        oauth_flow.CimdResolver._check_host(url)


def _fake_getaddrinfo(*ips):
    def fake(host, port, proto=0):
        return [(None, None, None, "", (ip, port)) for ip in ips]
    return fake


def test_cimd_check_host_returns_the_checked_public_address(monkeypatch):
    monkeypatch.setattr(oauth_flow.socket, "getaddrinfo", _fake_getaddrinfo("93.184.216.34"))
    assert str(oauth_flow.CimdResolver._check_host("https://client.example.com/meta")) == "93.184.216.34"


def test_cimd_refuses_a_host_with_any_private_address(monkeypatch):
    monkeypatch.setattr(oauth_flow.socket, "getaddrinfo", _fake_getaddrinfo("93.184.216.34", "10.0.0.5"))
    with pytest.raises(http_auth.OAuthError):
        oauth_flow.CimdResolver._check_host("https://client.example.com/meta")


@pytest.mark.parametrize("url,ip,want_url,want_host", [
    ("https://client.example.com/oauth/meta.json?x=1", "93.184.216.34",
     "https://93.184.216.34/oauth/meta.json?x=1", "client.example.com"),
    ("https://client.example.com:8443/meta", "93.184.216.34",
     "https://93.184.216.34:8443/meta", "client.example.com:8443"),
    ("https://client.example.com/meta", "2606:2800:220:1::1",
     "https://[2606:2800:220:1::1]/meta", "client.example.com"),
])
def test_cimd_request_is_pinned_to_the_checked_address(url, ip, want_url, want_host):
    import ipaddress
    pinned, headers, ext = oauth_flow.CimdResolver._pinned_request(url, ipaddress.ip_address(ip))
    assert pinned == want_url
    assert headers["Host"] == want_host
    # SNI and certificate checks still use the original host name.
    assert ext == {"sni_hostname": "client.example.com"}


def test_cimd_fetch_connects_to_the_checked_address(monkeypatch):
    import httpx
    monkeypatch.setattr(oauth_flow.socket, "getaddrinfo", _fake_getaddrinfo("93.184.216.34"))
    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        seen["host"] = request.headers["host"]
        seen["sni"] = request.extensions.get("sni_hostname")
        return httpx.Response(200, json={"client_id": CIMD_ID, "redirect_uris": [CLIENT_CB]})

    real_client = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw))
    doc = oauth_flow.CimdResolver()._http_fetch(CIMD_ID)
    assert doc["client_id"] == CIMD_ID
    assert seen == {"url": "https://93.184.216.34/oauth/metadata.json", "host": "client.example.com",
                    "sni": "client.example.com"}


# --- configuration ---------------------------------------------------------------

def test_oidc_only_server_is_valid_and_xaa_is_refused(tmp_path):
    cfg = http_auth.XaaConfig.from_env({"RUBRIK_MCP_ISSUER": ISSUER, "RUBRIK_MCP_OIDC_ISSUER": IDP,
                                        "RUBRIK_MCP_READ_GROUPS": "*"})
    assert cfg.trusted_issuers == []
    server = http_auth.XaaAuthorizationServer(cfg, http_auth.load_or_create_signing_key(tmp_path),
                                              http_auth.ClientRegistry(tmp_path / "c.json"))
    with pytest.raises(http_auth.OAuthError) as e:
        server.redeem({}, {"grant_type": http_auth.GRANT_JWT_BEARER, "assertion": "x", "client_id": "a"})
    assert e.value.error == "unsupported_grant_type"


def test_server_needs_xaa_or_oidc():
    with pytest.raises(http_auth.AuthConfigError, match="RUBRIK_MCP_EXTERNAL_ISSUERS"):
        http_auth.XaaConfig.from_env({"RUBRIK_MCP_ISSUER": ISSUER})


def test_oidc_config_validation(tmp_path):
    assert oauth_flow.OidcConfig.from_env({}) is None
    with pytest.raises(http_auth.AuthConfigError, match="CLIENT_ID"):
        oauth_flow.OidcConfig.from_env({"RUBRIK_MCP_OIDC_ISSUER": IDP})
    cfg = oauth_flow.OidcConfig.from_env({"RUBRIK_MCP_OIDC_ISSUER": IDP, "RUBRIK_MCP_OIDC_CLIENT_ID": "a",
                                          "RUBRIK_MCP_OIDC_CLIENT_SECRET_FILE": _secret_file(tmp_path),
                                          "RUBRIK_MCP_OIDC_SCOPES": "email groups",
                                          "RUBRIK_MCP_WORKFLOW_ADMIN_GROUPS": "admins"})
    assert cfg.scopes[0] == "openid" and cfg.session_hours == 8 and not cfg.dcr_enabled
    assert cfg.scopes_for(["admins"]) == {"rsc.read", "rsc.workflows.admin"}


def _oidc_env(**extra):
    return {"RUBRIK_MCP_OIDC_ISSUER": IDP, "RUBRIK_MCP_OIDC_CLIENT_ID": "app", **extra}


def test_oidc_client_secret_from_file(tmp_path):
    f = tmp_path / "oidc-secret"
    f.write_text("from-file\n")
    f.chmod(0o600)
    cfg = oauth_flow.OidcConfig.from_env(_oidc_env(RUBRIK_MCP_OIDC_CLIENT_SECRET_FILE=str(f)))
    assert cfg.client_secret == "from-file"


def test_oidc_client_secret_file_errors(tmp_path):
    f = tmp_path / "oidc-secret"
    f.write_text("s")
    f.chmod(0o600)
    # The secret is never taken from an environment variable, alone or with the file.
    for extra in ({"RUBRIK_MCP_OIDC_CLIENT_SECRET": "v"},
                  {"RUBRIK_MCP_OIDC_CLIENT_SECRET": "v", "RUBRIK_MCP_OIDC_CLIENT_SECRET_FILE": str(f)}):
        with pytest.raises(http_auth.AuthConfigError, match="is not accepted"):
            oauth_flow.OidcConfig.from_env(_oidc_env(**extra))
    with pytest.raises(http_auth.AuthConfigError, match="does not exist"):
        oauth_flow.OidcConfig.from_env(_oidc_env(RUBRIK_MCP_OIDC_CLIENT_SECRET_FILE=str(tmp_path / "nope")))
    f.write_text("  \n")
    with pytest.raises(http_auth.AuthConfigError, match="is empty"):
        oauth_flow.OidcConfig.from_env(_oidc_env(RUBRIK_MCP_OIDC_CLIENT_SECRET_FILE=str(f)))
    f.write_text("s")
    f.chmod(0o644)
    with pytest.raises(http_auth.AuthConfigError, match="chmod 600"):
        oauth_flow.OidcConfig.from_env(_oidc_env(RUBRIK_MCP_OIDC_CLIENT_SECRET_FILE=str(f)))
    with pytest.raises(http_auth.AuthConfigError, match="RUBRIK_MCP_OIDC_CLIENT_SECRET_FILE"):
        oauth_flow.OidcConfig.from_env(_oidc_env())


def test_cimd_host_not_allowed_is_refused_before_any_fetch(app):
    fetched = []
    app.interactive.cimd = oauth_flow.CimdResolver(fetch=lambda url: fetched.append(url) or _cimd_doc(url))
    _, challenge = _pkce()
    evil = "https://evil.example.net/oauth/metadata.json"
    # Before sign-in: refused on the host alone, with no outbound fetch.
    r = app.client.get("/authorize?" + urlencode(_authorize_params(challenge, client_id=evil)))
    assert r.status_code == 400 and "not allowed" in r.text and fetched == []
    # After sign-in too.
    _sign_in(app)
    r = app.client.get("/authorize?" + urlencode(_authorize_params(challenge, client_id=evil)))
    assert r.status_code == 400 and fetched == []


def test_cimd_off_without_allowed_hosts(app):
    import dataclasses
    app.interactive.oidc = dataclasses.replace(app.interactive.oidc, cimd_allowed_hosts=[])
    _, challenge = _pkce()
    r = app.client.get("/authorize?" + urlencode(_authorize_params(challenge)))
    assert r.status_code == 400 and "RUBRIK_MCP_CIMD_ALLOWED_HOSTS" in r.text
    md = app.client.get("/.well-known/oauth-authorization-server").json()
    assert md["client_id_metadata_document_supported"] is False


def test_consent_page_shows_publishing_host(app):
    _, challenge = _pkce()
    _sign_in(app)
    r = app.client.get("/authorize?" + urlencode(_authorize_params(challenge)))
    assert r.status_code == 200 and "Published by <strong>client.example.com</strong>" in r.text
