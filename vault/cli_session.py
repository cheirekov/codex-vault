"""Own one Codex CLI process, one socket, and one Vault approval window."""

from contextlib import ExitStack
import os
from pathlib import Path
import signal
import subprocess
import tempfile

from . import desktop, scope, totp
from .desktop_auth import Approval, serve

SOCKET_ENV = "CODEX_VAULT_CLI_SOCKET"


class CliScope(desktop.DesktopScope):
    mode_name = "cli"
    instance_label = "This Codex CLI launch"
    cli_root = None
    retired = False

    def owner(self, pid, *, operator):
        if not operator and not self.retired and self.cli_root and scope.descendant(pid, self.cli_root):
            return self.cli_root
        return None

    def instance_alive(self, root):
        return not self.retired and root == self.cli_root and scope.descendant(root[0], root)


def stop_http(server):
    server.shutdown()
    server.server_close()


def run(args):
    command = args.codex_args
    if command[:1] == ["--"]:
        command = command[1:]
    if not command:
        command = ["codex"]
    if Path(command[0]).name != "codex":
        raise scope.Rejected("Start the CLI with codex-vault run -- codex and optional Codex arguments.")
    if args.approval_port and not 1024 <= args.approval_port <= 65535:
        raise scope.Rejected("Choose an approval port from 1024 through 65535.")
    home = desktop.VAULT_HOME / ("fixture" if args.fixture else "production")
    key = home / "security-key.json"
    with tempfile.TemporaryDirectory(prefix="cv-", dir=scope.private_runtime()) as runtime, ExitStack() as stack:
        path = Path(runtime) / "broker.sock"
        session = CliScope(runtime, args.bw, home, fixture=args.fixture)
        context = b"fixture" if args.fixture else desktop.envelope_context(session.policy)
        authenticator = totp.Authenticator(home, context)
        if not (key.is_file() or authenticator.available()):
            raise scope.Rejected("Run codex-vault setup to enroll a security key or authenticator.")
        session.approval = Approval(key if key.is_file() else None, context=context, unlock=session.open,
                                    authenticator=authenticator)
        try:
            http = serve(session.approval, port=args.approval_port)
        except OSError:
            raise scope.Rejected("The CLI approval port is already in use or unavailable.") from None
        stack.callback(stop_http, http)
        if args.mobile:
            origin, transport = desktop.mobile_config(home)
            mobile_key = home / "mobile-security-key.json"
            if not (mobile_key.is_file() or authenticator.available()):
                raise scope.Rejected("Enroll a mobile passkey or an authenticator before using --mobile.")
            mobile = Approval(mobile_key if mobile_key.is_file() else None, origin=origin, context=context,
                              shared=session.approval, unlock=session.open, authenticator=authenticator)
            try:
                mobile_http = serve(mobile, **transport)
            except OSError:
                raise scope.Rejected("The private HTTPS approval listener is unavailable.") from None
            stack.callback(stop_http, mobile_http)
            session.mobile_approval = mobile

        # The containing directory is mode 0700. The listener also checks
        # SO_PEERCRED plus the specific Codex process and its start time.
        local = stack.enter_context(scope.Server(str(path), desktop.DesktopHandler))
        path.chmod(0o600)
        local.scope, local.operator = session, os.getuid()
        local.timeout = 0.25
        env = dict(os.environ, **{SOCKET_ENV: str(path)})
        for name in ("BW_SESSION", "BW_PASSWORD", "BW_CLIENTID", "BW_CLIENTSECRET",
                     "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
            env.pop(name, None)
        # A terminal interrupt goes to Codex for its normal turn-cancellation UX.
        # Caught handlers (including this one) are reset when the child execs.
        signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
        stop = False

        def handle_signal(signum, _frame):
            nonlocal stop
            if signum != signal.SIGINT:
                stop = True

        for signum in signals:
            previous = signal.signal(signum, handle_signal)
            stack.callback(signal.signal, signum, previous)
        with subprocess.Popen(command, env=env) as child:
            try:
                current = scope.process(child.pid)
                if current is not None:
                    session.cli_root = (child.pid, current[1])
                while not stop and child.poll() is None:
                    local.handle_request()
                    if session.token and session.guard.acquire(blocking=False):
                        try:
                            if not session.remaining():
                                session.close()
                        finally:
                            session.guard.release()
            finally:
                session.retired = True
                if session.cli_root:
                    session.approval.cancel(session.cli_root)
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()
                with session.guard:
                    session.close()
            status = child.returncode
            return status if status >= 0 else 128 - status
