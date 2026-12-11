"""Scope enforcement and per-caller audit logging over authenticated HTTP."""

import json
import logging

import pytest
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken

from rubrik import server


@pytest.fixture
def audit(monkeypatch, tmp_path):
    path = tmp_path / "audit.log"
    log = logging.getLogger("rubrik.mcp.audit.test_http_scopes")
    log.handlers = [logging.FileHandler(path)]
    log.setLevel(logging.INFO)
    log.propagate = False
    monkeypatch.setattr(server, "audit_logger", log)

    def entries():
        for h in log.handlers:
            h.flush()
        return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    return entries


def _as_caller(*scopes, email="u@example.com"):
    tok = AccessToken(token="t", client_id="agent", scopes=list(scopes), subject="00u1",
                      claims={"email": email, "idp_iss": "https://idp.example.com"})
    return auth_context_var.set(AuthenticatedUser(tok))


@pytest.fixture
def caller():
    tokens = []

    def set_scopes(*scopes):
        tokens.append(_as_caller(*scopes))
    yield set_scopes
    for t in reversed(tokens):
        auth_context_var.reset(t)



def test_stdio_has_no_scope_checks(audit):
    @server.audit_tool
    def rsc_take_on_demand_snapshot():
        return {"ok": True}
    assert rsc_take_on_demand_snapshot() == {"ok": True}
    e = audit()[-1]
    assert e["status"] == "ok" and "sub" not in e


def test_write_tool_needs_write_scope(audit, caller):
    @server.audit_tool
    def rsc_take_on_demand_snapshot():
        return {"ok": True}
    caller("rsc.read")
    with pytest.raises(server.ScopeError):
        rsc_take_on_demand_snapshot()
    e = audit()[-1]
    assert e["status"] == "denied" and e["tool"] == "rsc_take_on_demand_snapshot"
    assert e["sub"] == "00u1" and e["email"] == "u@example.com" and e["scopes"] == ["rsc.read"]
    caller("rsc.read", "rsc.write")
    assert rsc_take_on_demand_snapshot() == {"ok": True}
    assert audit()[-1]["status"] == "ok"


def test_read_tool_needs_read_scope(audit, caller):
    @server.audit_tool
    def rsc_get_clusters():
        return {"ok": True}
    caller()
    with pytest.raises(server.ScopeError):
        rsc_get_clusters()


def test_broader_scopes_include_read(caller):
    # MCP spec: servers must honor scope hierarchies.
    @server.audit_tool
    def rsc_get_clusters():
        return {"ok": True}
    caller("rsc.write")
    assert rsc_get_clusters() == {"ok": True}
    caller("rsc.workflows.admin")
    assert rsc_get_clusters() == {"ok": True}


def test_workflow_admin_scope():
    assert server._tool_scope("rsc_save_workflow") == "rsc.workflows.admin"
    assert server._tool_scope("rsc_delete_workflow") == "rsc.workflows.admin"
    assert server._tool_scope("rsc_list_workflows") == "rsc.read"
    assert server._tool_scope("rsc_assign_sla") == "rsc.write"


def test_workflow_step_write_needs_scope(caller):
    # Write tools in the dispatch map check the scope themselves, so a workflow
    # run by a read-only caller can't reach them.
    guarded = server._scope_guarded(lambda: "wrote", "rsc.write")
    caller("rsc.read")
    with pytest.raises(server.ScopeError):
        guarded()
    for name, fn in server._WRITE_TOOLS.items():
        caller("rsc.read")
        with pytest.raises(server.ScopeError):
            fn()


def test_reads_use_read_service_account_for_every_caller(monkeypatch, caller):
    # Least privilege per operation: a caller with rsc.write still reads with
    # the read-only account, so RSC refuses write-as-query operations.
    monkeypatch.setenv("RUBRIK_MCP_READ_SERVICE_ACCOUNT_FILE", "/secrets/read.json")
    caller("rsc.read")
    assert server._service_account_for(write=False) == "/secrets/read.json"
    caller("rsc.read", "rsc.write")
    assert server._service_account_for(write=False) == "/secrets/read.json"
    assert server._service_account_for(write=True) is None


def test_no_read_service_account_configured(monkeypatch, caller):
    monkeypatch.delenv("RUBRIK_MCP_READ_SERVICE_ACCOUNT_FILE", raising=False)
    caller("rsc.read", "rsc.write")
    assert server._service_account_for(write=False) is None
    assert server._service_account_for(write=True) is None


def test_only_write_tools_ask_for_the_main_credential():
    import inspect
    import re
    src = inspect.getsource(server)
    writers = set()
    for m in re.finditer(r"\ndef (\w+)\(.*?(?=\ndef |\Z)", src, re.S):
        if "_mcp_rsc_client(write=True)" in m.group(0):
            writers.add(m.group(1))
    assert writers == set(server.policy.WRITE_TOOL_NAMES)


def test_execute_operation_logs_fields_and_blocked_mutation(audit, caller, monkeypatch):
    caller("rsc.read")
    wrapped = server.rsc_execute_operation  # already @audit_tool
    out = wrapped(operation="mutation { assignSla(input: {}) { success } }")
    assert out["error"] == "mutation_blocked"
    assert audit()[-1]["outcome"] == "mutation_blocked"

    class _Pol:
        def query_allowed(self, f):
            return False
    monkeypatch.setattr(server, "_get_policy", lambda: _Pol())
    out = wrapped(operation="query { clusterConnection { count } }")
    e = audit()[-1]
    assert e["rsc_fields"] == ["clusterConnection"] and e["outcome"] == "query_blocked_by_policy"


def test_sdk_rejected_call_is_logged(audit, caller):
    import anyio
    caller("rsc.read")
    with pytest.raises(Exception):
        anyio.run(server._call_tool_with_audit, "rsc_search_schema", {"wrong": 1})
    e = audit()[-1]
    assert e["status"] == "rejected" and e["tool"] == "rsc_search_schema" and e["sub"] == "00u1"


def test_tool_error_logged_once(audit, caller):
    import anyio
    caller("rsc.read")
    before = len(audit())
    with pytest.raises(Exception):
        # Unknown tool: rejected by the SDK, logged once by the wrapper.
        anyio.run(server._call_tool_with_audit, "no_such_tool", {})
    assert len(audit()) == before + 1
