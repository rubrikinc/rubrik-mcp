"""HTTP transport hardening: TLS on the listener, credential rules, logs and audit."""

import datetime
import json
import logging
import ssl

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from rubrik import http_auth

ISSUER = "https://mcp.example.com"
OKTA = "https://acme.okta.com"


@pytest.fixture
def http_env(monkeypatch, tmp_path):
    """A minimal XAA configuration, with its own config dir and server instance."""
    from mcp.server.fastmcp import FastMCP
    from rubrik import server
    monkeypatch.setenv("RUBRIK_MCP_CONFIG_DIR", str(tmp_path))
    monkeypatch.setenv("RUBRIK_MCP_ISSUER", ISSUER)
    monkeypatch.setenv("RUBRIK_MCP_TRUSTED_ISSUERS", OKTA)
    for var in ("RUBRIK_MCP_SIGNING_KEY_FILE", "RUBRIK_MCP_READ_SERVICE_ACCOUNT_FILE", "RUBRIK_MCP_OIDC_ISSUER",
                "RUBRIK_MCP_EXTERNAL_ISSUERS", "RUBRIK_MCP_OKTA_ORG"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(server, "mcp", FastMCP("rubrik-test"))
    monkeypatch.setattr(server, "_HTTP_TLS", None)
    return tmp_path


def _secret(path, data: bytes | str, mode=0o600):
    path.write_bytes(data if isinstance(data, bytes) else data.encode())
    path.chmod(mode)
    return str(path)


def _signing_key_file(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    return _secret(tmp_path / "signing.pem", pem)


def _self_signed(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mcp.example.com")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=1)).sign(key, hashes.SHA256()))
    cert_file = tmp_path / "tls.crt"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file = _secret(tmp_path / "tls.key", key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return str(cert_file), key_file


def _configure(*argv):
    from rubrik import server
    server._configure_http(server._parse_args(["--transport", "http", *argv]))


# --- TLS on the listener -------------------------------------------------------

def test_non_loopback_needs_tls(http_env, monkeypatch):
    monkeypatch.setenv("RUBRIK_MCP_SIGNING_KEY_FILE", _signing_key_file(http_env))
    with pytest.raises(http_auth.AuthConfigError, match="needs TLS"):
        _configure("--host", "0.0.0.0")


def test_loopback_stays_plain_http(http_env):
    from rubrik import server
    _configure()
    assert server._HTTP_TLS is None


def test_plain_http_opt_out_for_a_service_mesh(http_env, monkeypatch):
    from rubrik import server
    monkeypatch.setenv("RUBRIK_MCP_SIGNING_KEY_FILE", _signing_key_file(http_env))
    monkeypatch.setenv("RUBRIK_MCP_ALLOW_PLAIN_HTTP", "true")
    _configure("--host", "0.0.0.0")
    assert server._HTTP_TLS is None


def test_tls_files_are_checked(http_env, monkeypatch):
    from rubrik import server
    cert, key = _self_signed(http_env)
    monkeypatch.setenv("RUBRIK_MCP_SIGNING_KEY_FILE", _signing_key_file(http_env))
    monkeypatch.setenv("RUBRIK_MCP_TLS_CERT_FILE", cert)
    with pytest.raises(http_auth.AuthConfigError, match="both"):
        _configure("--host", "0.0.0.0")
    monkeypatch.setenv("RUBRIK_MCP_TLS_KEY_FILE", str(http_env / "missing.key"))
    with pytest.raises(http_auth.AuthConfigError, match="does not exist"):
        _configure("--host", "0.0.0.0")
    (http_env / "tls.key").chmod(0o644)
    monkeypatch.setenv("RUBRIK_MCP_TLS_KEY_FILE", key)
    with pytest.raises(http_auth.AuthConfigError, match="mode"):
        _configure("--host", "0.0.0.0")
    (http_env / "tls.key").chmod(0o600)
    _configure("--host", "0.0.0.0")
    assert server._HTTP_TLS == (cert, key)


def test_uvicorn_serves_tls_1_2_or_later(http_env, monkeypatch):
    from rubrik import server
    cert, key = _self_signed(http_env)
    monkeypatch.setenv("RUBRIK_MCP_TLS_CERT_FILE", cert)
    monkeypatch.setenv("RUBRIK_MCP_TLS_KEY_FILE", key)
    _configure()
    config = server._uvicorn_config()
    assert config.ssl is not None
    assert config.ssl.minimum_version >= ssl.TLSVersion.TLSv1_2


# --- signing key -----------------------------------------------------------------

def test_signing_key_not_created_off_loopback(http_env, monkeypatch):
    cert, key = _self_signed(http_env)
    monkeypatch.setenv("RUBRIK_MCP_TLS_CERT_FILE", cert)
    monkeypatch.setenv("RUBRIK_MCP_TLS_KEY_FILE", key)
    with pytest.raises(http_auth.AuthConfigError, match="RUBRIK_MCP_SIGNING_KEY_FILE is required"):
        _configure("--host", "0.0.0.0")
    assert not (http_env / "xaa-signing-key.pem").exists()


def test_signing_key_created_on_loopback(http_env):
    _configure()
    assert (http_env / "xaa-signing-key.pem").exists()


# --- RSC credentials ---------------------------------------------------------------

@pytest.mark.uses_rsc_credentials
def test_rsc_secret_from_environment_refused(http_env, monkeypatch):
    monkeypatch.setenv("RSC_CLIENT_SECRET", "s")
    with pytest.raises(http_auth.AuthConfigError, match="RSC_CLIENT_SECRET is not accepted"):
        _configure()


@pytest.mark.uses_rsc_credentials
def test_read_only_service_account_required(http_env, monkeypatch):
    from rubrik import server
    monkeypatch.delenv("RSC_CLIENT_SECRET", raising=False)
    monkeypatch.setattr(server, "_credential_source_present", lambda: True)
    with pytest.raises(http_auth.AuthConfigError, match="RUBRIK_MCP_READ_SERVICE_ACCOUNT_FILE is required"):
        _configure()
    monkeypatch.setenv("RUBRIK_MCP_READ_SERVICE_ACCOUNT_FILE", str(http_env / "nope.json"))
    with pytest.raises(http_auth.AuthConfigError, match="does not exist"):
        _configure()
    monkeypatch.setenv("RUBRIK_MCP_READ_SERVICE_ACCOUNT_FILE", _secret(http_env / "ro.json", "{}"))
    _configure()


@pytest.mark.uses_rsc_credentials
def test_discovery_only_server_needs_no_read_account(http_env, monkeypatch):
    from rubrik import server
    monkeypatch.delenv("RSC_CLIENT_SECRET", raising=False)
    monkeypatch.setattr(server, "_credential_source_present", lambda: False)
    _configure()


def test_auth_none_on_loopback_skips_http_credential_rules(http_env, monkeypatch):
    monkeypatch.setenv("RSC_CLIENT_SECRET", "s")
    _configure("--auth", "none")


# --- logs and audit ----------------------------------------------------------------

def _access_record(path):
    return logging.LogRecord("uvicorn.access", logging.INFO, __file__, 1,
                             '%s - "%s %s HTTP/%s" %d', ("1.2.3.4:5", "GET", path, "1.1", 302), None)


def test_access_log_drops_query_strings():
    from rubrik import server
    f = server._StripQueryFilter()
    rec = _access_record("/callback?code=SECRET&state=abc")
    assert f.filter(rec)
    assert "SECRET" not in rec.getMessage() and "/callback?[query removed]" in rec.getMessage()
    rec = _access_record("/mcp")
    f.filter(rec)
    assert rec.getMessage().endswith('"GET /mcp HTTP/1.1" 302')


def test_audit_destination(http_env, monkeypatch, capsys):
    from rubrik import server
    audit = logging.getLogger("rubrik.mcp.audit.test_hardening")
    audit.handlers = []
    audit.propagate = False
    monkeypatch.setattr(server, "audit_logger", audit)
    monkeypatch.setenv("RUBRIK_MCP_AUDIT_LOG", "syslog")
    with pytest.raises(http_auth.AuthConfigError, match="RUBRIK_MCP_AUDIT_LOG"):
        _configure()
    monkeypatch.setenv("RUBRIK_MCP_AUDIT_LOG", "stdout")
    _configure()
    audit.info('{"event": "x"}')
    assert '{"event": "x"}' in capsys.readouterr().out


def test_cli_remove_client_and_audit(http_env, monkeypatch, capsys):
    import logging as _l
    monkeypatch.setattr(_l.getLogger("rubrik.mcp.audit.cli"), "handlers", [])
    http_auth.admin_main(["add-client", "agent-1"])
    assert http_auth.ClientRegistry().get("agent-1") is not None
    http_auth.admin_main(["remove-client", "agent-1"])
    assert http_auth.ClientRegistry().get("agent-1") is None
    with pytest.raises(SystemExit):
        http_auth.admin_main(["remove-client", "agent-1"])
    lines = [json.loads(x) for x in (http_env / "mcp-audit.log").read_text().splitlines()]
    assert [e["event"] for e in lines] == ["client_added", "client_removed"]
    assert all(e["os_user"] and e["via"] == "rubrik-mcp-xaa" for e in lines)


def test_audit_event_carries_client_ip():
    records = []

    class _H(logging.Handler):
        def emit(self, record):
            records.append(json.loads(record.getMessage()))
    log = logging.getLogger("rubrik.mcp.audit.test_ip")
    log.handlers = [_H()]
    log.propagate = False
    log.setLevel(logging.INFO)

    class _Req:
        class client:
            host = "203.0.113.7"
    token = http_auth._client_ip.set(None)
    try:
        http_auth.remember_client_ip(_Req())
        http_auth.audit_event(log, "token_denied", error="invalid_grant", detail=None)
    finally:
        http_auth._client_ip.reset(token)
    assert records[0]["client_ip"] == "203.0.113.7" and "detail" not in records[0]


@pytest.mark.parametrize("issuer,warns", [("https://mcp.example.com", False),
                                          ("https://mcp.example.com/", True),
                                          ("https://mcp.example.com/rubrik", True)])
def test_issuer_with_path_warns(http_env, monkeypatch, capsys, issuer, warns):
    monkeypatch.setenv("RUBRIK_MCP_ISSUER", issuer)
    _configure()
    assert ("has a path or a trailing slash" in capsys.readouterr().err) is warns


# --- replay cache that survives a restart ---------------------------------------

def test_replay_cache_survives_restart(tmp_path):
    import time as _t
    path = tmp_path / "xaa-replay.jsonl"
    exp = int(_t.time()) + 300
    first = http_auth.ReplayCache(path)
    assert first.check_and_remember("https://acme.okta.com", "jti-1", exp)
    assert not first.check_and_remember("https://acme.okta.com", "jti-1", exp)
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    # A new process (restart) still refuses the used assertion.
    second = http_auth.ReplayCache(path)
    assert not second.check_and_remember("https://acme.okta.com", "jti-1", exp)
    assert second.check_and_remember("https://acme.okta.com", "jti-2", exp)


def test_replay_file_drops_expired_and_skips_torn_lines(tmp_path):
    import time as _t
    now = int(_t.time())
    path = tmp_path / "xaa-replay.jsonl"
    path.write_text(json.dumps({"iss": "i", "jti": "old", "until": now - 10}) + "\n"
                    + json.dumps({"iss": "i", "jti": "live", "until": now + 300}) + "\n"
                    + '{"iss": "i", "jti": "tor')
    path.chmod(0o600)
    cache = http_auth.ReplayCache(path)
    assert not cache.check_and_remember("i", "live", now + 100)
    assert cache.check_and_remember("i", "old", now + 100)
    # Compacted at load: only live entries remain, and the torn line is gone.
    lines = [json.loads(x) for x in path.read_text().splitlines()]
    assert {e["jti"] for e in lines} == {"live", "old"}


def test_replay_file_with_loose_mode_is_refused(tmp_path):
    path = tmp_path / "xaa-replay.jsonl"
    path.write_text("")
    path.chmod(0o666)
    with pytest.raises(http_auth.AuthConfigError):
        http_auth.ReplayCache(path)


def test_replay_write_failure_refuses_the_assertion(tmp_path, monkeypatch):
    import time as _t
    cache = http_auth.ReplayCache(tmp_path / "xaa-replay.jsonl")
    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(cache, "_append", boom)
    with pytest.raises(http_auth.OAuthError) as exc:
        cache.check_and_remember("i", "j", int(_t.time()) + 300)
    assert exc.value.status == 503
    # Not remembered in memory either, so a retry after the disk recovers works.
    monkeypatch.undo()
    assert cache.check_and_remember("i", "j", int(_t.time()) + 300)


def test_xaa_server_uses_the_replay_file(http_env):
    _configure()
    assert (http_env / "xaa-replay.jsonl").exists()
