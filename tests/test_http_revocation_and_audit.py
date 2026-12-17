"""HTTP transport, second hardening pass: user revocation, admin change audit,
TLS key strength, fail-closed read groups, client address on tool calls, and
memory-only RSC tokens."""

import base64
import json
import logging
import time
import uuid

import anyio
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from rubrik import http_auth

OKTA = "https://acme.okta.com"
ISSUER = "http://localhost:8000"
CLIENT = "agent-1"


class _ListHandler(logging.Handler):
    def __init__(self):
        super().__init__()
        self.events = []

    def emit(self, record):
        self.events.append(json.loads(record.getMessage()))


@pytest.fixture
def audit():
    log = logging.getLogger(f"rubrik.test.audit.{uuid.uuid4()}")
    handler = _ListHandler()
    log.handlers = [handler]
    log.propagate = False
    log.setLevel(logging.INFO)
    log.events = handler.events
    return log


@pytest.fixture(scope="module")
def okta_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


class _Keys:
    def __init__(self, pub):
        self.pub = pub

    def signing_key(self, issuer, token):
        return self.pub


def _id_jag(priv, **over):
    now = int(time.time())
    claims = {"iss": OKTA, "aud": ISSUER, "sub": "00u1", "client_id": CLIENT, "scope": "rsc.read",
              "jti": str(uuid.uuid4()), "iat": now, "exp": now + 300, **over}
    return jwt.encode(claims, priv, algorithm="RS256", headers={"typ": "oauth-id-jag+jwt", "kid": "k"})


def _write_revoked(path, sub, at):
    path.write_text(json.dumps({sub: {"revoked_at": at}}))
    path.chmod(0o600)


# --- user revocation -------------------------------------------------------------

def test_revoked_users_compare_issue_time(tmp_path):
    rv = http_auth.RevokedUsers(tmp_path / "r.json")
    assert not rv.is_revoked("u1", time.time())
    at = rv.revoke("u1", changed_by="ops")
    assert rv.is_revoked("u1", at - 100)          # issued before: refused
    assert rv.is_revoked("u1", at)                # same second: refused
    assert not rv.is_revoked("u1", at + 1)        # new sign-in after: allowed
    assert rv.is_revoked("u1", None)              # unknown issue time: refused
    assert not rv.is_revoked("u2", at - 100)
    assert json.loads((tmp_path / "r.json").read_text())["u1"]["changed_by"] == "ops"
    assert (tmp_path / "r.json").stat().st_mode & 0o777 == 0o600


def test_revocation_file_is_reread_when_it_changes(tmp_path):
    path = tmp_path / "r.json"
    rv = http_auth.RevokedUsers(path)
    assert rv.revoked_at("u1") is None
    # Another process (the CLI) writes the file.
    http_auth.RevokedUsers(path).revoke("u1")
    assert rv.revoked_at("u1") is not None


def test_access_token_of_revoked_user_is_rejected(tmp_path, audit):
    cfg = http_auth.XaaConfig.from_env({"RUBRIK_MCP_ISSUER": ISSUER, "RUBRIK_MCP_TRUSTED_ISSUERS": OKTA})
    key = http_auth.load_or_create_signing_key(tmp_path)
    rv = http_auth.RevokedUsers(tmp_path / "r.json")
    verifier = http_auth.LocalTokenVerifier(cfg, key.public_key(), audit=audit, revoked=rv)
    token, _ = http_auth.mint_access_token(cfg, key, sub="00u1", client_id=CLIENT, scope="rsc.read",
                                           idp_iss=OKTA, auth_method="xaa")
    assert anyio.run(verifier.verify_token, token) is not None
    rv.revoke("00u1")
    assert anyio.run(verifier.verify_token, token) is None
    assert audit.events[-1]["event"] == "bearer_token_rejected"
    assert audit.events[-1]["reason"] == "user access revoked"
    # Other users are not affected.
    other, _ = http_auth.mint_access_token(cfg, key, sub="00u2", client_id=CLIENT, scope="rsc.read",
                                           idp_iss=OKTA, auth_method="xaa")
    assert anyio.run(verifier.verify_token, other) is not None


def test_id_jag_from_before_revocation_is_refused(tmp_path, okta_key):
    cfg = http_auth.XaaConfig.from_env({"RUBRIK_MCP_ISSUER": ISSUER, "RUBRIK_MCP_TRUSTED_ISSUERS": OKTA})
    reg = http_auth.ClientRegistry(tmp_path / "c.json")
    secret = reg.add(CLIENT)
    rv = http_auth.RevokedUsers(tmp_path / "r.json")
    now = int(time.time())
    _write_revoked(tmp_path / "r.json", "00u1", now)
    server = http_auth.XaaAuthorizationServer(
        cfg, http_auth.load_or_create_signing_key(tmp_path), reg, issuer_keys=_Keys(okta_key.public_key()),
        replay=http_auth.ReplayCache(), revoked=rv)
    basic = {"authorization": "Basic " + base64.b64encode(f"{CLIENT}:{secret}".encode()).decode()}
    form = {"grant_type": http_auth.GRANT_JWT_BEARER}
    with pytest.raises(http_auth.OAuthError, match="revoked"):
        server.redeem(basic, {**form, "assertion": _id_jag(okta_key, iat=now - 10)})
    # An ID-JAG the identity provider issues after the revocation works.
    out = server.redeem(basic, {**form, "assertion": _id_jag(okta_key, iat=now + 1)})
    assert out["token_type"] == "Bearer"


def _interactive(tmp_path, rv, audit):
    from rubrik import oauth_flow
    secret = tmp_path / "oidc-secret"
    secret.write_text("app-secret")
    secret.chmod(0o600)
    env = {"RUBRIK_MCP_ISSUER": ISSUER, "RUBRIK_MCP_OIDC_ISSUER": "https://idp.example.com",
           "RUBRIK_MCP_OIDC_CLIENT_ID": "app", "RUBRIK_MCP_OIDC_CLIENT_SECRET_FILE": str(secret),
           "RUBRIK_MCP_READ_GROUPS": "*"}
    xaa = http_auth.XaaConfig.from_env(env)
    oidc = oauth_flow.OidcConfig.from_env(env)
    return oauth_flow.InteractiveAuth(xaa, oidc, http_auth.load_or_create_signing_key(tmp_path),
                                      http_auth.ClientRegistry(tmp_path / "c.json"), audit=audit, revoked=rv)


def test_refresh_token_of_revoked_user_is_refused(tmp_path, audit):
    rv = http_auth.RevokedUsers(tmp_path / "r.json")
    ia = _interactive(tmp_path, rv, audit)
    now = int(time.time())
    user = {"sub": "00u1", "email": "u@example.com", "iss": "https://idp.example.com",
            "signed_in": now - 60, "expires": now + 3600}
    grant = {"user": user, "client": {"client_id": "pub", "public": True}, "scope": "rsc.read"}
    first = ia._tokens(grant, family="f1", session_expires=user["expires"])
    _write_revoked(tmp_path / "r.json", "00u1", now)
    with pytest.raises(http_auth.OAuthError, match="revoked"):
        ia.redeem({}, {"grant_type": "refresh_token", "refresh_token": first["refresh_token"],
                       "client_id": "pub"})
    assert audit.events[-1]["event"] == "oauth_token_denied_revoked_user"
    # The whole refresh family is gone.
    assert ia._refresh.get(first["refresh_token"]) is None


def test_sign_in_session_of_revoked_user_ends(tmp_path, audit):
    rv = http_auth.RevokedUsers(tmp_path / "r.json")
    ia = _interactive(tmp_path, rv, audit)
    now = int(time.time())
    ia._sessions.put("sid", {"sub": "00u1", "signed_in": now - 60}, 3600)

    class _Req:
        cookies = {"rubrik_mcp_session": "sid"}

    from rubrik import oauth_flow
    _Req.cookies = {oauth_flow._SESSION_COOKIE: "sid"}
    assert ia._session(_Req()) is not None
    _write_revoked(tmp_path / "r.json", "00u1", now)
    assert ia._session(_Req()) is None
    assert ia._sessions.get("sid") is None


def test_cli_revoke_user(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("RUBRIK_MCP_CONFIG_DIR", str(tmp_path))
    http_auth.admin_main(["revoke-user", "00u1"])
    assert "Revoked 00u1" in capsys.readouterr().out
    data = json.loads((tmp_path / http_auth._REVOKED_FILE).read_text())
    assert data["00u1"]["revoked_at"] and data["00u1"]["changed_by"]
    http_auth.admin_main(["list-revoked-users"])
    assert capsys.readouterr().out.startswith("00u1\t")


# --- admin changes reach the server's audit stream -------------------------------

def test_watcher_audits_registry_and_revocation_changes(tmp_path, audit):
    reg = http_auth.ClientRegistry(tmp_path / "c.json")
    rv = http_auth.RevokedUsers(tmp_path / "r.json")
    reg.add("existing", changed_by="alice")
    w = http_auth.AdminChangeWatcher(reg, rv, audit)
    w.check()
    assert audit.events[-1] == {**audit.events[-1], "event": "admin_state_loaded",
                                "clients": ["existing"], "revoked_users": []}

    reg.add("new-agent", redirect_uris=["https://app.example.com/cb"], changed_by="bob")
    w.check()
    added = audit.events[-1]
    assert added["event"] == "client_registry_added" and added["client_id"] == "new-agent"
    assert added["changed_by"] == "bob"
    assert "secret_sha256" not in json.dumps(audit.events)

    reg.remove("existing")
    w.check()
    assert audit.events[-1]["event"] == "client_registry_removed"
    assert audit.events[-1]["client_id"] == "existing"

    # A hand edit, without the CLI, is seen too.
    data = json.loads((tmp_path / "c.json").read_text())
    data["new-agent"]["scopes"] = ["rsc.write"]
    (tmp_path / "c.json").write_text(json.dumps(data))
    w.check()
    assert audit.events[-1]["event"] == "client_registry_changed"

    rv.revoke("00u1", changed_by="carol")
    w.check()
    assert audit.events[-1]["event"] == "user_revoked"
    assert audit.events[-1]["sub"] == "00u1" and audit.events[-1]["changed_by"] == "carol"

    count = len(audit.events)
    w.check()                                     # no change, no entry
    assert len(audit.events) == count


def test_server_wires_the_watcher_and_revocation(monkeypatch, tmp_path, audit):
    from mcp.server.fastmcp import FastMCP
    from rubrik import server
    monkeypatch.setenv("RUBRIK_MCP_CONFIG_DIR", str(tmp_path))
    monkeypatch.setenv("RUBRIK_MCP_ISSUER", ISSUER)
    monkeypatch.setenv("RUBRIK_MCP_TRUSTED_ISSUERS", OKTA)
    for var in ("RUBRIK_MCP_SIGNING_KEY_FILE", "RUBRIK_MCP_OIDC_ISSUER", "RUBRIK_MCP_EXTERNAL_ISSUERS",
                "RUBRIK_MCP_OKTA_ORG", "RUBRIK_MCP_READ_SERVICE_ACCOUNT_FILE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(server, "mcp", FastMCP("rubrik-test"))
    monkeypatch.setattr(server, "audit_logger", audit)
    server._configure_http(server._parse_args(["--transport", "http"]))
    assert audit.events[0]["event"] == "admin_state_loaded"
    assert server.mcp._token_verifier._revoked is not None


# --- TLS key strength ------------------------------------------------------------

def _pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


@pytest.mark.parametrize("key, ok", [
    (lambda: rsa.generate_private_key(public_exponent=65537, key_size=1024), False),
    (lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048), True),
    (lambda: ec.generate_private_key(ec.SECP256R1()), True),
    (lambda: ec.generate_private_key(ec.SECP384R1()), True),
    (lambda: ec.generate_private_key(ec.SECP256K1()), False),
])
def test_tls_key_strength(tmp_path, key, ok):
    path = tmp_path / "tls.key"
    path.write_bytes(_pem(key()))
    path.chmod(0o600)
    if ok:
        assert http_auth.check_tls_key_strength(path)
    else:
        with pytest.raises(http_auth.AuthConfigError, match="TLS key"):
            http_auth.check_tls_key_strength(path)


def test_weak_tls_key_stops_the_server(monkeypatch, tmp_path):
    from types import SimpleNamespace
    from rubrik import server
    key = tmp_path / "tls.key"
    key.write_bytes(_pem(rsa.generate_private_key(public_exponent=65537, key_size=1024)))
    key.chmod(0o600)
    cert = tmp_path / "tls.crt"
    cert.write_text("not checked before the key")
    monkeypatch.setenv("RUBRIK_MCP_TLS_CERT_FILE", str(cert))
    monkeypatch.setenv("RUBRIK_MCP_TLS_KEY_FILE", str(key))
    with pytest.raises(http_auth.AuthConfigError, match="RSA 1024"):
        server._http_tls_files(SimpleNamespace(host="0.0.0.0"), auth_on=True)


# --- read groups fail closed -----------------------------------------------------

def test_oidc_and_external_need_read_groups():
    base = {"RUBRIK_MCP_ISSUER": ISSUER}
    for extra in ({"RUBRIK_MCP_OIDC_ISSUER": "https://idp.example.com"},
                  {"RUBRIK_MCP_EXTERNAL_ISSUERS": "https://login.example.com"}):
        with pytest.raises(http_auth.AuthConfigError, match="RUBRIK_MCP_READ_GROUPS is required"):
            http_auth.XaaConfig.from_env({**base, **extra})
        http_auth.XaaConfig.from_env({**base, **extra, "RUBRIK_MCP_READ_GROUPS": "rubrik-readers"})
        http_auth.XaaConfig.from_env({**base, **extra, "RUBRIK_MCP_READ_GROUPS": "*"})
    # XAA alone: the Okta app assignment decides who gets an ID-JAG.
    http_auth.XaaConfig.from_env({**base, "RUBRIK_MCP_TRUSTED_ISSUERS": OKTA})


def test_read_groups_everyone():
    assert http_auth.scopes_from_groups([], [], [], ["*"]) == {"rsc.read"}
    assert http_auth.scopes_from_groups([], [], [], ["rubrik-readers"]) == set()
    assert http_auth.scopes_from_groups(["rubrik-readers"], [], [], ["rubrik-readers"]) == {"rsc.read"}


# --- client address on tool-call entries -----------------------------------------

def test_tool_call_entry_carries_client_address(monkeypatch):
    from types import SimpleNamespace
    from mcp.server.auth.provider import AccessToken
    from rubrik import server
    token = AccessToken(token="t", client_id=CLIENT, scopes=["rsc.read"], subject="00u1",
                        claims={"email": "u@example.com"})
    monkeypatch.setattr(server, "get_access_token", lambda: token)
    request = SimpleNamespace(client=SimpleNamespace(host="203.0.113.7"))
    ctx = SimpleNamespace(request_context=SimpleNamespace(request=request))
    monkeypatch.setattr(server.mcp, "get_context", lambda: ctx)
    fields = server._caller_fields()
    assert fields["client_ip"] == "203.0.113.7" and fields["sub"] == "00u1"


def test_tool_call_entry_without_request_has_no_address(monkeypatch):
    from mcp.server.auth.provider import AccessToken
    from rubrik import server
    token = AccessToken(token="t", client_id=CLIENT, scopes=["rsc.read"], subject="00u1", claims={})
    monkeypatch.setattr(server, "get_access_token", lambda: token)
    assert "client_ip" not in server._caller_fields()


# --- RSC tokens in memory over HTTP ----------------------------------------------

def test_http_mode_keeps_rsc_tokens_in_memory(monkeypatch):
    from rubrik import server
    seen = {}

    class _Client:
        def __init__(self, **kwargs):
            seen.update(kwargs)

    monkeypatch.setattr(server, "RSCClient", _Client)
    monkeypatch.setattr(server, "_mcp_client_app", lambda: None)
    monkeypatch.setattr(server, "_TRANSPORT_TOKEN", None)
    monkeypatch.setattr(server, "_RSC_TOKEN_CACHE", "memory")
    server._mcp_rsc_client(write=True)
    assert seen["token_cache"] == "memory"
    seen.clear()
    monkeypatch.setattr(server, "_RSC_TOKEN_CACHE", None)
    server._mcp_rsc_client(write=True)
    assert "token_cache" not in seen               # stdio: rsc-client's file cache
