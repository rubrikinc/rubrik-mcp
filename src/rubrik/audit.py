"""Where audit entries go: JSON lines in <config-dir>/mcp-audit.log, or stdout.

The server's tool calls and auth events and the ``rubrik-mcp-xaa`` admin CLI
all write here. Over HTTP, an operator can send the server's entries to stdout
instead (``RUBRIK_MCP_AUDIT_LOG=stdout``), so the container platform forwards
them to a SIEM and the server process cannot change entries it already wrote.
"""

from __future__ import annotations

import logging
import sys
from logging.handlers import RotatingFileHandler

from rubrik import policy

AUDIT_FILE = "mcp-audit.log"
AUDIT_DESTINATIONS = ("file", "stdout")


def _file_handler() -> logging.Handler:
    log_dir = policy.rubrik_dir()
    log_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    handler = RotatingFileHandler(
        log_dir / AUDIT_FILE,
        maxBytes=10 * 1024 * 1024,  # 10 MB
        backupCount=3,
        encoding="utf-8",
    )
    # Emit the raw message only: callers format each entry as JSON.
    handler.setFormatter(logging.Formatter("%(message)s"))
    return handler


def file_logger(name: str = "rubrik.mcp.audit") -> logging.Logger:
    """A logger that writes JSON lines to the audit file.

    Degrades to a NullHandler on any filesystem error, so a log setup failure
    never stops the server (or the CLI) from starting.
    """
    audit = logging.getLogger(name)
    audit.setLevel(logging.INFO)
    audit.propagate = False
    if audit.handlers:
        return audit
    try:
        audit.addHandler(_file_handler())
    except Exception as exc:
        audit.addHandler(logging.NullHandler())
        logging.getLogger(__name__).warning("Audit log setup failed, disabling: %s", exc)
    return audit


def send_to_stdout(audit: logging.Logger) -> None:
    """Replace the logger's handlers with one that writes to stdout.

    Only for the HTTP transport: on stdio, stdout carries the MCP protocol.
    """
    for h in list(audit.handlers):
        audit.removeHandler(h)
        h.close()
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("%(message)s"))
    audit.addHandler(handler)
