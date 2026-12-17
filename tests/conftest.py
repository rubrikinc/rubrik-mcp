"""Shared pytest configuration for the rubrik-mcp test suite.

Tests marked ``integration`` (via each integration module's module-level
``pytestmark``) hit a live RSC tenant. They run only when
``RSC_SERVICE_ACCOUNT_FILE`` points at a readable service-account credential;
otherwise they self-skip here, so unit-only runs and forks without the secret
stay green.
"""

import os

import pytest


def _have_sa() -> bool:
    sa = os.environ.get("RSC_SERVICE_ACCOUNT_FILE", "")
    return bool(sa and os.path.exists(os.path.expanduser(sa)))


def pytest_collection_modifyitems(config, items):
    if _have_sa():
        return
    skip_integration = pytest.mark.skip(
        reason="RSC_SERVICE_ACCOUNT_FILE not set / file missing — skipping live-RSC tests"
    )
    for item in items:
        if "integration" in item.keywords:
            item.add_marker(skip_integration)


_HTTP_MODULES = {"test_external_tokens", "test_http_auth", "test_oauth_flow", "test_http_hardening",
                 "test_http_revocation_and_audit"}


@pytest.fixture(autouse=True)
def _no_local_rsc_credentials(request, monkeypatch):
    """HTTP setup tests must not see the developer's ~/.rsc/config.json or RSC_* variables.

    An authenticated HTTP server refuses to start with RSC credentials but no
    read-only service account. Tests that check that rule set the credential
    sources themselves (mark them ``uses_rsc_credentials``).
    """
    if request.module.__name__.rsplit(".", 1)[-1] not in _HTTP_MODULES:
        return
    if "uses_rsc_credentials" in request.keywords:
        return
    from rubrik import server
    monkeypatch.setattr(server, "_credential_source_present", lambda: False)
    for var in ("RSC_CLIENT_SECRET", "RUBRIK_MCP_TLS_CERT_FILE", "RUBRIK_MCP_TLS_KEY_FILE",
                "RUBRIK_MCP_AUDIT_LOG", "RUBRIK_MCP_ALLOW_PLAIN_HTTP"):
        monkeypatch.delenv(var, raising=False)
