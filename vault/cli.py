"""Codex Vault setup, approval and MCP commands."""

import argparse
from pathlib import Path
import subprocess
import sys

from . import desktop, scope, setup
from .desktop_auth import DEFAULT_MINUTES, WINDOW_MINUTES


def main():
    parser = argparse.ArgumentParser(prog="codex-vault", description=__doc__)
    parser.add_argument("--bw", default="bw", help="Bitwarden CLI executable.")
    parser.add_argument("--system", action="store_true", help=argparse.SUPPRESS)
    commands = parser.add_subparsers(dest="command", required=True)
    configure = commands.add_parser("setup", help="Connect a Vaultwarden server and enroll a security key.")
    configure.add_argument("--server", help="HTTPS origin to use instead of opening the local setup page.")
    configure.add_argument("--totp", action="store_true", help="Enroll an authenticator on this host.")
    commands.add_parser("enroll-totp", help="Add master-password and TOTP approval on this host.")
    run = commands.add_parser("run", help="Start an isolated Vault-enabled Codex CLI instance.")
    run.add_argument("--fixture", action="store_true", help="Use synthetic data and separate enrollment.")
    run.add_argument("codex_args", nargs=argparse.REMAINDER, metavar="-- codex")
    unlock = commands.add_parser("unlock", help="Approve one running CLI instance from your terminal.")
    unlock.add_argument("--session", required=True, help="Session ID shown by Codex.")
    unlock.add_argument("--minutes", type=int, choices=WINDOW_MINUTES, default=DEFAULT_MINUTES)
    enroll = commands.add_parser("desktop-enroll", help="Enroll a desktop security key or optional mobile passkey.")
    enroll.add_argument("--mobile", action="store_true", help="Use the configured private HTTPS listener.")
    enroll.add_argument("--fixture", action="store_true", help="Use synthetic data and separate enrollment.")
    serve = commands.add_parser("desktop-serve", help="Run the locked desktop broker.")
    serve.add_argument("--fixture", action="store_true", help="Use synthetic data and separate enrollment.")
    commands.add_parser("desktop-status", help="Check the active desktop instance's window.")
    commands.add_parser("desktop-unlock", help="Get a browser approval link for the desktop instance.")
    commands.add_parser("desktop-lock", help="Close the desktop access window.")
    commands.add_parser("desktop-mcp", help="Start the MCP stdio adapter.")
    aws = commands.add_parser("aws", help="Run an AWS tool inside an approved Codex window.")
    aws_commands = aws.add_subparsers(dest="aws_command", required=True)
    execute = aws_commands.add_parser("exec", help="Start an AWS tool from the requesting Codex instance.")
    execute.add_argument("--environment", required=True, help="Exact name from the Vault AWS lookup.")
    execute.add_argument("tool_args", nargs=argparse.REMAINDER, metavar="-- COMMAND [ARG ...]")
    helper = commands.add_parser("aws-credential-process", help=argparse.SUPPRESS)
    helper.add_argument("--run", required=True, help=argparse.SUPPRESS)
    broker = commands.add_parser("system-serve", help="Run the Unix broker under the system account.")
    broker.add_argument("--operator-uid", type=int, required=True)
    broker.add_argument("--fixture", action="store_true")
    system = commands.add_parser("system-install", help="Install the system CLI broker as root.")
    system.add_argument("--operator", required=True, help="Local Linux account that runs Codex CLI.")
    system.add_argument("--config", type=Path, help="Existing Codex Vault production state directory.")
    system.add_argument("--relay-config", type=Path, help="Register this CLI broker with a private mobile approval relay.")
    relay = commands.add_parser("relay-serve", help="Serve the private mobile approval page behind HTTPS.")
    relay.add_argument("--origin", required=True)
    relay.add_argument("--devices", type=Path, required=True)
    relay.add_argument("--port", type=int, default=48711)
    args = parser.parse_args()
    try:
        if args.command in {"aws", "aws-credential-process"}:
            from . import aws_exec
            desktop.block_dumps()
            if args.command == "aws":
                return aws_exec.run(args.environment, args.tool_args)
            return aws_exec.emit_credentials(args.run)
        if args.command == "desktop-mcp":
            from .desktop_mcp import mcp
            mcp.run(transport="stdio")
            return 0
        if args.command == "setup":
            desktop.block_dumps()
            return setup.main(args)
        if args.command == "enroll-totp":
            desktop.block_dumps()
            return setup.enroll_totp(args.bw)
        if args.command == "run":
            from .cli_session import run as run_session
            desktop.block_dumps()
            return run_session(args)
        if args.command == "unlock":
            from .cli_session import unlock as unlock_session
            desktop.block_dumps()
            return unlock_session(args)
        if args.command == "system-serve":
            from .system_broker import serve as serve_system
            desktop.block_dumps()
            return serve_system(args)
        if args.command == "system-install":
            from .system_install import install
            desktop.block_dumps()
            return install(args)
        if args.command == "relay-serve":
            from .relay_server import serve
            desktop.block_dumps()
            return serve(args)
        if args.system:
            raise scope.Rejected("Use the system launcher for Codex CLI run and unlock.")
        return desktop.main(args)
    except scope.Rejected as error:
        print(error, file=sys.stderr)
    except (OSError, ValueError, subprocess.SubprocessError):
        print("Vault command failed. Check the local setup and Bitwarden CLI account.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
