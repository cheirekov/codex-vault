"""Desktop tools expose status, approval URLs, and bounded operational results."""

import json
import socket

from mcp.server.fastmcp import FastMCP

from .desktop import endpoint
from .scope import send

mcp = FastMCP("vault-desktop")


def call(op, **fields):
    try:
        with socket.socket(socket.AF_UNIX) as conn:
            conn.settimeout(45)
            conn.connect(str(endpoint()))
            send(conn, {"op": op, **fields})
            with conn.makefile("rb") as stream:
                data = stream.readline(128 * 1024)
        response = json.loads(data)
        return response["result"] if response.get("ok") else {"error": response["error"]}
    except (OSError, ValueError):
        return {"error": "Desktop Vault broker is unavailable. Run codex-vault setup, then start codex-vault.service."}


@mcp.tool()
def vault_status() -> dict:
    """Check the Vault window for Desktop Codex. If locked, call vault_request_approval and show the link in chat."""
    return call("status")


@mcp.tool()
def vault_request_approval() -> dict:
    """Get YubiKey and, when available, mobile passkey links for this Desktop instance. Show the appropriate link in chat."""
    return call("request-approval")


@mcp.tool()
def vault_find(kind: str, query: str) -> dict:
    """Find AWS environments or SSH hosts. If approval_required, show the appropriate approval link in chat and retry after approval."""
    return call("find", kind=kind, query=query)


@mcp.tool()
def vault_aws_identity(environment: str) -> dict:
    """Verify the AWS account and principal for a selected live Vault environment via STS."""
    return call("aws-identity", environment=environment)


@mcp.tool()
def vault_aws_read(environment: str, service: str, operation: str,
                   parameters: dict | None = None, region: str | None = None,
                   limit: int = 100, max_pages: int = 10) -> dict:
    """Run an identity-verified AWS read. If approval_required, show the appropriate approval link in chat and resume after approval."""
    request = {"environment": environment, "service": service, "operation": operation,
               "parameters": parameters or {}, "limit": limit, "max_pages": max_pages}
    if region:
        request["region"] = region
    return call("aws-read", request=request)


@mcp.tool()
def vault_ssh_status(host: str, unit: str) -> dict:
    """Check systemd service status on a selected SSH host with a destination-bound software key."""
    return call("ssh-status", host=host, unit=unit)


@mcp.tool()
def vault_lock() -> dict:
    """Close the current Desktop instance's Vault window."""
    return call("lock")
