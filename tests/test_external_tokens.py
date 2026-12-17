"""Access tokens from external authorization servers (RUBRIK_MCP_EXTERNAL_ISSUERS)."""

import logging
import time

import anyio
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from rubrik import http_auth

ISSUER = "https://mcp.example.com"
RESOURCE = f"{ISSUER}/mcp"
EXT = "https://bam.example.com"


@pytest.fixture(autouse=True)
def _isolated_audit_log(monkeypatch, tmp_path):
    from rubrik import server
    audit = logging.getLogger("rubrik.mcp.audit.test_external_tokens")
    audit.handlers = [logging.FileHandler(tmp_path / "audit.log")]
    audit.propagate = False
    monkeypatch.setattr(server, "audit_logger", audit)


@pytest.fixture(scope="module")
def ext_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


class _Keys:
    def __init__(self, pub):
        self.pub, self.calls = pub, []

    def signing_key(self, issuer, token):
        self.calls.append(issuer)
        return self.pub


def _cfg(**env):
    return http_auth.XaaConfig.from_env({"RUBRIK_MCP_ISSUER": ISSUER, "RUBRIK_MCP_EXTERNAL_ISSUERS": EXT,
                                         "RUBRIK_MCP_WRITE_GROUPS": "rubrik-writers",
                                         "RUBRIK_MCP_READ_GROUPS": "*", **env})


def _tok(key, **over):
    now = int(time.time())
    claims = {"iss": EXT, "aud": RESOURCE, "sub": "u-1", "email": "u@example.com", "azp": "gateway",
              "iat": now, "exp": now + 300, **over}
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, key, algorithm="RS256")


def _verify(cfg, key, token, tmp_path=None):
    v = http_auth.LocalTokenVerifier(cfg, public_key=None, external_keys=_Keys(key.public_key()))
    return anyio.run(v.verify_token, token)


def test_external_token_accepted_read_only_by_default(ext_key):
    at = _verify(_cfg(), ext_key, _tok(ext_key))
    assert at.subject == "u-1" and at.scopes == ["rsc.read"] and at.client_id == "gateway"
    assert at.claims["auth_method"] == "external" and at.claims["idp_iss"] == EXT
    assert at.claims["email"] == "u@example.com"


def test_groups_map_to_write(ext_key):
    at = _verify(_cfg(), ext_key, _tok(ext_key, groups=["rubrik-writers"]))
    assert at.scopes == ["rsc.read", "rsc.write"]


@pytest.mark.parametrize("claim", [{"scp": "rsc.write other"}, {"scp": ["rsc.write"]}, {"scope": "rsc.write"}])
def test_scope_claims_honored_and_imply_read(ext_key, claim):
    at = _verify(_cfg(), ext_key, _tok(ext_key, **claim))
    assert at.scopes == ["rsc.read", "rsc.write"]


def test_custom_groups_claim_and_audience(ext_key):
    cfg = _cfg(RUBRIK_MCP_EXTERNAL_GROUPS_CLAIM="roles", RUBRIK_MCP_EXTERNAL_AUDIENCE="api://rubrik-mcp")
    assert _verify(cfg, ext_key, _tok(ext_key)) is None  # audience is the resource URL, not the app ID URI
    at = _verify(cfg, ext_key, _tok(ext_key, aud="api://rubrik-mcp", roles=["rubrik-writers"]))
    assert "rsc.write" in at.scopes


@pytest.mark.parametrize("over", [
    {"aud": "https://other.example.com/mcp"},  # issued for something else: MCP spec forbids accepting it
    {"exp": int(time.time()) - 3600},
    {"sub": None},
    {"iss": "https://evil.example.com"},
])
def test_external_token_rejections(ext_key, over):
    assert _verify(_cfg(), ext_key, _tok(ext_key, **over)) is None


def test_untrusted_issuer_never_fetches_keys(ext_key):
    keys = _Keys(ext_key.public_key())
    v = http_auth.LocalTokenVerifier(_cfg(), public_key=None, external_keys=keys)
    assert anyio.run(v.verify_token, _tok(ext_key, iss="https://evil.example.com")) is None
    assert keys.calls == []


def test_hs256_rejected(ext_key):
    now = int(time.time())
    tok = jwt.encode({"iss": EXT, "aud": RESOURCE, "sub": "x", "exp": now + 60}, "s" * 32, algorithm="HS256")
    assert _verify(_cfg(), ext_key, tok) is None


def test_local_tokens_still_accepted(tmp_path, ext_key):
    cfg = _cfg(RUBRIK_MCP_TRUSTED_ISSUERS="https://idp.example.com")
    key = http_auth.load_or_create_signing_key(tmp_path)
    tok, _ = http_auth.mint_access_token(cfg, key, sub="s", client_id="c", scope="rsc.read",
                                         idp_iss="https://idp.example.com", auth_method="xaa")
    v = http_auth.LocalTokenVerifier(cfg, key.public_key(), external_keys=_Keys(ext_key.public_key()))
    at = anyio.run(v.verify_token, tok)
    assert at.subject == "s" and at.scopes == ["rsc.read"]


def test_config_rules():
    cfg = _cfg()
    assert cfg.external_issuers == [EXT] and not cfg.has_local_auth_server
    assert cfg.external_audience == RESOURCE
    with pytest.raises(http_auth.AuthConfigError, match="own issuer"):
        _cfg(RUBRIK_MCP_EXTERNAL_ISSUERS=ISSUER)
    with pytest.raises(http_auth.AuthConfigError, match="exactly one"):
        _cfg(RUBRIK_MCP_EXTERNAL_ISSUERS=f"{EXT} https://b.example.com",
             RUBRIK_MCP_EXTERNAL_JWKS_URI="https://bam.example.com/keys")
    cfg = _cfg(RUBRIK_MCP_EXTERNAL_JWKS_URI="https://bam.example.com/keys")
    v = http_auth.LocalTokenVerifier(cfg, public_key=None)
    assert v._external_keys._overrides == {EXT: "https://bam.example.com/keys"}


def test_external_only_server_end_to_end(monkeypatch, tmp_path, ext_key):
    from mcp.server.fastmcp import FastMCP
    from starlette.testclient import TestClient
    from rubrik import server

    for k in ("RUBRIK_MCP_TRUSTED_ISSUERS", "RUBRIK_MCP_OKTA_ORG", "RUBRIK_MCP_OIDC_ISSUER"):
        monkeypatch.delenv(k, raising=False)
    for k, v in {"RUBRIK_MCP_CONFIG_DIR": str(tmp_path), "RUBRIK_MCP_ISSUER": ISSUER,
                 "RUBRIK_MCP_EXTERNAL_ISSUERS": EXT, "RUBRIK_MCP_READ_GROUPS": "*"}.items():
        monkeypatch.setenv(k, v)
    fresh = FastMCP("rubrik-test")
    monkeypatch.setattr(server, "mcp", fresh)
    server._configure_http(server._parse_args(["--transport", "http"]))
    fresh._token_verifier._external_keys = _Keys(ext_key.public_key())

    with TestClient(fresh.streamable_http_app(), base_url=ISSUER) as c:
        prm = c.get("/.well-known/oauth-protected-resource/mcp").json()
        assert [a.rstrip("/") for a in prm["authorization_servers"]] == [EXT]
        assert c.post("/token", data={"grant_type": "x"}).status_code in (404, 405)
        r = c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
            headers={"authorization": f"Bearer {_tok(ext_key)}", "accept": "application/json, text/event-stream"})
        assert r.status_code == 200, r.text
        r = c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
                   headers={"authorization": f"Bearer {_tok(ext_key, aud='https://other/mcp')}"})
        assert r.status_code == 401
