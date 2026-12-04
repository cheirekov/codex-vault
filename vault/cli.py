"""Codex Vault setup, approval and MCP commands."""

import argparse
import subprocess
import sys

from . import desktop, scope, setup


def main():
    parser = argparse.ArgumentParser(prog="codex-vault", description=__doc__)
    parser.add_argument("--bw", default="bw", help="Bitwarden CLI executable.")
    commands = parser.add_subparsers(dest="command", required=True)
    configure = commands.add_parser("setup", help="Connect a Vaultwarden server and enroll a security key.")
    configure.add_argument("--server", help="HTTPS origin to use instead of opening the local setup page.")
    configure.add_argument("--totp", action="store_true", help="Enroll an authenticator on this host.")
    commands.add_parser("enroll-totp", help="Add master-password and TOTP approval on this host.")
    run = commands.add_parser("run", help="Start an isolated Vault-enabled Codex CLI instance.")
    run.add_argument("--approval-port", type=int, default=0, help="Use a fixed loopback port for SSH forwarding.")
    run.add_argument("--mobile", action="store_true", help="Enable the configured private HTTPS listener.")
    run.add_argument("--fixture", action="store_true", help="Use synthetic data and separate enrollment.")
    run.add_argument("codex_args", nargs=argparse.REMAINDER, metavar="-- codex")
    enroll = commands.add_parser("desktop-enroll", help="Enroll a desktop security key or optional mobile passkey.")
    enroll.add_argument("--mobile", action="store_true", help="Use the configured private HTTPS listener.")
    enroll.add_argument("--fixture", action="store_true", help="Use synthetic data and separate enrollment.")
    serve = commands.add_parser("desktop-serve", help="Run the locked desktop broker.")
    serve.add_argument("--fixture", action="store_true", help="Use synthetic data and separate enrollment.")
    commands.add_parser("desktop-status", help="Check the active desktop instance's window.")
    commands.add_parser("desktop-unlock", help="Get a browser approval link for the desktop instance.")
    commands.add_parser("desktop-lock", help="Close the desktop access window.")
    commands.add_parser("desktop-mcp", help="Start the MCP stdio adapter.")
    args = parser.parse_args()
    try:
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
        return desktop.main(args)
    except scope.Rejected as error:
        print(error, file=sys.stderr)
    except (OSError, ValueError, subprocess.SubprocessError):
        print("Vault command failed. Check the local setup and Bitwarden CLI account.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
