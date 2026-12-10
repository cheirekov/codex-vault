"""Own one Codex CLI process, one socket, and one Vault approval window."""

from contextlib import ExitStack
import os
from pathlib import Path
import re
import shlex
import signal
import socket
import stat
import subprocess
import sys
import tempfile

from . import desktop, scope, totp
from .desktop_auth import DEFAULT_MINUTES, WINDOW_MINUTES

SOCKET_ENV = "CODEX_VAULT_CLI_SOCKET"
SESSION_ENV = "CODEX_VAULT_CLI_SESSION"
SESSION_NAME = re.compile(r"cv-[a-zA-Z0-9_]{1,32}\Z")
TERMINAL_REQUIRED = "Run the command from your own foreground terminal on the Codex host."


def launcher_command(*args):
    executable = os.environ.get("CODEX_VAULT_COMMAND", "codex-vault")
    return shlex.join([executable, *args])


class CliScope(desktop.DesktopScope):
    mode_name = "cli"
    cli_root = None
    retired = False

    def __init__(self, runtime, bw, home, *, fixture=False, profiles=None, command=None):
        super().__init__(runtime, bw, home, fixture=fixture, profiles=profiles)
        context = b"fixture" if fixture else desktop.envelope_context(self.policy)
        self.authenticator = totp.Authenticator(home, context)
        self.command = command or launcher_command

    def owner(self, pid, *, operator):
        if not operator and not self.retired and self.cli_root and scope.descendant(pid, self.cli_root):
            return self.cli_root
        return None

    def instance_alive(self, root):
        return not self.retired and root == self.cli_root and scope.descendant(root[0], root)

    def approval_options(self, root):
        options = {
            "unlock_command": self.command("unlock", "--session", self.runtime.name,
                                           "--minutes", str(DEFAULT_MINUTES)),
            "unlock_host": socket.gethostname(),
        }
        if not self.authenticator.available():
            options["setup_command"] = self.command("enroll-totp")
        else:
            self.share_mobile(options, root, self.runtime.name,
                              lambda payload: self.authenticator.verify(payload["password"], payload["code"]))
        return options

    def dispatch(self, message, pid):
        op = message["op"]
        if op not in {"terminal-unlock-info", "terminal-unlock"}:
            return super().dispatch(message, pid)
        if (not scope.foreground_terminal(pid) or self.owner(pid, operator=False)
                or desktop.process_owner(pid)):
            raise scope.Rejected(TERMINAL_REQUIRED)
        if not self.cli_root or not self.instance_alive(self.cli_root):
            raise scope.Rejected("This Codex CLI instance has closed.")
        if not self.authenticator.available():
            raise scope.Rejected(f"Enroll the authenticator first with {self.command('enroll-totp')}")
        if op == "terminal-unlock-info":
            return {"session": self.runtime.name}
        minutes = message.get("minutes")
        if type(minutes) is not int or minutes not in WINDOW_MINUTES:
            raise scope.Rejected("Choose a supported Vault window.")
        password = self.authenticator.verify(message.get("password"), message.get("code"))
        return self.open({"root": self.cli_root, "minutes": minutes}, password)


def request(path, op, *, expected_peer=None, authenticate=None, **fields):
    try:
        with socket.socket(socket.AF_UNIX) as conn:
            conn.settimeout(120)
            conn.connect(str(path))
            pid, uid, _ = scope.peer_credentials(conn)
            if authenticate is None:
                data = scope.process(pid)
                peer = (pid, data[1]) if uid == os.getuid() and data else None
            else:
                peer = authenticate(pid, uid)
            if peer is None or (expected_peer is not None and peer != expected_peer):
                raise scope.Rejected("The Vault broker identity changed. Request a fresh command in Codex.")
            scope.send(conn, {"op": op, **fields})
            reply = scope.frame(conn, scope.RESPONSE_LIMIT)
    except (OSError, ValueError):
        raise scope.Rejected("This Codex CLI Vault session is unavailable. Check that Codex is still running.") from None
    if not reply.get("ok"):
        raise scope.Rejected(reply["error"])
    return reply["result"], peer


def unlock(args):
    if (not all(stream.isatty() for stream in (sys.stdin, sys.stdout, sys.stderr))
            or not scope.foreground_terminal(os.getpid()) or os.environ.get(SOCKET_ENV)
            or desktop.process_owner(os.getpid())):
        raise scope.Rejected(TERMINAL_REQUIRED)
    if not SESSION_NAME.fullmatch(args.session):
        raise scope.Rejected("Copy the session ID from the command returned by Codex.")
    if getattr(args, "system", False):
        from .system_broker import request as system_request
        exchange = lambda op, **fields: system_request(op, session=args.session, **fields)
    else:
        path = local_endpoint(args.session)
        exchange = lambda op, **fields: request(path, op, **fields)
    result, peer = exchange("terminal-unlock-info")
    if result.get("session") != args.session:
        raise scope.Rejected("The Vault broker returned a different session ID.")
    print(f"Approve Codex CLI session {args.session} on {socket.gethostname()} for {args.minutes} minutes.",
          file=sys.stderr)
    password = desktop.local_password("Vault master password: ").decode()
    code = desktop.local_password("Authenticator code: ").decode()
    result, _ = exchange("terminal-unlock", expected_peer=peer, minutes=args.minutes,
                         password=password, code=code)
    del password, code
    if not result.get("unlocked"):
        raise scope.Rejected("The Vault session could not be unlocked.")
    print(f"Vault unlocked for {args.minutes} minutes. Return to this Codex CLI session.")
    return 0


def local_endpoint(session):
    directory = scope.private_runtime() / session
    try:
        info = directory.lstat()
    except OSError:
        raise scope.Rejected("This Codex CLI instance has closed.") from None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise scope.Rejected("The Codex Vault session directory is invalid.")
    return directory / "broker.sock"


def codex_environment(**fields):
    env = dict(os.environ, **fields)
    for name in ("BW_SESSION", "BW_PASSWORD", "BW_CLIENTID", "BW_CLIENTSECRET",
                 "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        env.pop(name, None)
    return env


def run(args):
    command = args.codex_args
    if command[:1] == ["--"]:
        command = command[1:]
    if not command:
        command = ["codex"]
    if Path(command[0]).name != "codex":
        raise scope.Rejected("Start the CLI with codex-vault run -- codex and optional Codex arguments.")
    if getattr(args, "system", False):
        from .system_broker import launch
        if args.fixture:
            raise scope.Rejected("The system broker's mode is set by the system service.")
        return launch(command)
    home = desktop.VAULT_HOME / ("fixture" if args.fixture else "production")
    with tempfile.TemporaryDirectory(prefix="cv-", dir=scope.private_runtime()) as runtime, ExitStack() as stack:
        path = Path(runtime) / "broker.sock"
        session = CliScope(runtime, args.bw, home, fixture=args.fixture)
        # The containing directory is mode 0700. The listener also checks
        # SO_PEERCRED plus the specific Codex process and its start time.
        local = stack.enter_context(scope.Server(str(path), desktop.DesktopHandler))
        path.chmod(0o600)
        local.scope, local.operator = session, os.getuid()
        local.timeout = 0.25
        env = codex_environment(**{SOCKET_ENV: str(path)})
        env.pop(SESSION_ENV, None)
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
