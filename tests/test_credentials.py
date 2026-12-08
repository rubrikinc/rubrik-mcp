"""
Unit tests for running without RSC credentials (discovery-only mode) and for
the setup guidance when credentials are missing or invalid. No RSC connection
required.
"""

import json
from unittest.mock import MagicMock, patch

import pytest
from mcp.server.fastmcp.exceptions import ToolError

import rubrik.server as server

CREDENTIAL_ENV_VARS = (
    "RSC_SERVICE_ACCOUNT_FILE", "RSC_URL", "RSC_CLIENT_ID", "RSC_CLIENT_SECRET",
    "RSC_CA_CERT_FILE", "RSC_INSECURE_HTTP",
)


@pytest.fixture
def no_credentials(monkeypatch, tmp_path):
    """No credential env vars and an empty home directory (no ~/.rsc/config.json)."""
    for var in CREDENTIAL_ENV_VARS:
        monkeypatch.delenv(var, raising=False)
    # server.Path and rsc.config.Path are the same pathlib.Path class.
    monkeypatch.setattr(server.Path, "home", staticmethod(lambda: tmp_path))
    return tmp_path


@pytest.fixture(autouse=True)
def _restore_instructions():
    original = server.mcp._mcp_server.instructions
    yield
    server.mcp._mcp_server.instructions = original


def test_client_without_credentials_raises_setup_guidance(no_credentials):
    with pytest.raises(ToolError) as exc:
        server._mcp_rsc_client()
    message = str(exc.value)
    assert message.startswith("No RSC credentials are configured")
    assert "RSC_SERVICE_ACCOUNT_FILE" in message
    assert "personal access token" in message
    assert "rsc_search_schema" in message


def test_client_with_missing_credential_file_reports_load_error(no_credentials, monkeypatch):
    monkeypatch.setenv("RSC_SERVICE_ACCOUNT_FILE", str(no_credentials / "missing.json"))
    with pytest.raises(ToolError) as exc:
        server._mcp_rsc_client()
    message = str(exc.value)
    assert message.startswith("RSC credentials could not be loaded")
    assert "missing.json" in message


def test_client_with_incomplete_credential_file_reports_load_error(no_credentials, monkeypatch):
    path = no_credentials / "sa.json"
    path.write_text(json.dumps({"client_id": "client|x", "client_secret": "s"}))
    path.chmod(0o600)
    monkeypatch.setenv("RSC_SERVICE_ACCOUNT_FILE", str(path))
    with pytest.raises(ToolError) as exc:
        server._mcp_rsc_client()
    assert "access_token_uri" in str(exc.value)


def test_client_with_credential_file_missing_key_names_the_key(no_credentials, monkeypatch):
    path = no_credentials / "sa.json"
    path.write_text(json.dumps({
        "client_secret": "s", "access_token_uri": "https://example.my.rubrik.com/api/client_token",
    }))
    path.chmod(0o600)
    monkeypatch.setenv("RSC_SERVICE_ACCOUNT_FILE", str(path))
    with pytest.raises(ToolError, match="missing key 'client_id'"):
        server._mcp_rsc_client()


@pytest.mark.parametrize("token_path", ["api/client_token", "api/pat_login"])
def test_credentials_error_is_none_with_valid_file(no_credentials, monkeypatch, token_path):
    path = no_credentials / "cred.json"
    path.write_text(json.dumps({
        "client_id": "x", "client_secret": "s",
        "access_token_uri": f"https://example.my.rubrik.com/{token_path}",
    }))
    path.chmod(0o600)
    monkeypatch.setenv("RSC_SERVICE_ACCOUNT_FILE", str(path))
    assert server._rsc_credentials_problem() is None


def test_execute_operation_query_without_credentials(no_credentials):
    with pytest.raises(ToolError, match="No RSC credentials are configured"):
        server.rsc_execute_operation("query { accountId }")


def test_execute_operation_mutation_without_credentials_still_blocked(no_credentials):
    # Code generation for mutations must keep working without a connection.
    result = server.rsc_execute_operation("mutation { assignSla(input: {}) { success } }")
    assert result["error"] == "mutation_blocked"


def _policy():
    pol = MagicMock()
    pol.any_writes_enabled.return_value = False
    pol.summary.return_value = "test"
    return pol


def _run_main():
    with patch.object(server, "_warn_legacy_config"), \
         patch.object(server.policy, "load", return_value=_policy()), \
         patch.object(server, "_writes_disabled_message", return_value=""), \
         patch.object(server, "_register_write_tools"), \
         patch.object(server, "_load_workflows"), \
         patch.object(server, "_check_schema_sync") as sync, \
         patch.object(server, "_check_admin_pat") as admin, \
         patch.object(server.mcp, "run"):
        server.main([])
    return sync, admin


def test_main_without_credentials_runs_discovery_only(no_credentials, capsys):
    sync, admin = _run_main()
    sync.assert_not_called()
    admin.assert_not_called()
    assert "No RSC connection is configured" in server.mcp._mcp_server.instructions
    assert "no RSC connection: discovery tools only" in capsys.readouterr().err


def test_main_with_broken_credentials_reports_the_reason(no_credentials, monkeypatch, capsys):
    monkeypatch.setenv("RSC_SERVICE_ACCOUNT_FILE", str(no_credentials / "typo.json"))
    sync, admin = _run_main()
    sync.assert_not_called()
    admin.assert_not_called()
    instructions = server.mcp._mcp_server.instructions
    assert "configured for this MCP server but could not be loaded" in instructions
    assert "typo.json" in instructions
    assert "No RSC connection is configured" not in instructions
    err = capsys.readouterr().err
    assert "RSC credentials could not be loaded" in err
    assert "typo.json" in err
    assert "Set RSC_SERVICE_ACCOUNT_FILE to connect" not in err


def test_main_with_credentials_runs_startup_checks(no_credentials):
    with patch.object(server, "_rsc_credentials_problem", return_value=None):
        sync, admin = _run_main()
    sync.assert_called_once()
    admin.assert_called_once()
    assert "No RSC connection is configured" not in (server.mcp._mcp_server.instructions or "")
