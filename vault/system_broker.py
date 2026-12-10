"""System-owned Unix endpoint for independently scoped Codex CLI instances."""

import hashlib
import hmac
import json
import os
from pathlib import Path
import pwd
import secrets
import shlex
import signal
import stat
import subprocess
import sys
import threading

from . import cli_session, desktop, relay, scope, totp

ACCOUNT = "codex-vault-broker"
RUNTIME = Path("/run/codex-vault-system")
ENDPOINT = RUNTIME / "broker.sock"
STATE = Path("/var/lib/codex-vault-system")
COMMAND = "/usr/local/bin/codex-vault-system"
UNAVAILABLE = "The system Vault broker is unavailable or untrusted. Check codex-vault-broker.service."


def trusted_uid():
    try:
        uid = pwd.getpwnam(ACCOUNT).pw_uid
        directory, endpoint = RUNTIME.lstat(), ENDPOINT.lstat()
    except (KeyError, OSError):
        raise scope.Rejected(UNAVAILABLE) from None
    if (uid in {0, os.getuid()} or directory.st_uid != uid or endpoint.st_uid != uid
            or not stat.S_ISDIR(directory.st_mode) or directory.st_mode & 0o022
            or not stat.S_ISSOCK(endpoint.st_mode)):
        raise scope.Rejected(UNAVAILABLE)
    return uid


def request(op, **fields):
    wanted = trusted_uid()

    def authenticate(pid, uid):
        if uid == wanted and (data := scope.process(pid)) is not None:
            return pid, data[1]
        raise scope.Rejected(UNAVAILABLE)

    return cli_session.request(ENDPOINT, op, authenticate=authenticate, **fields)


def system_command(*args):
    return shlex.join([COMMAND, *args])


class SystemBroker:
    def __init__(self, bw, home, *, fixture=False):
        self.bw, self.home, self.fixture = bw, home, fixture
        self.profiles = {} if fixture else json.loads((home / "profiles.json").read_text())
        self.context = b"fixture" if fixture else desktop.envelope_context(desktop.load_policy(home))
        self.authenticator = totp.Authenticator(home, self.context)
        try:
            self.relay = relay.BrokerRelay.load(home)
        except scope.Rejected:
            self.relay = None
            print(relay.MOBILE_UNAVAILABLE, file=sys.stderr)
        self.sessions = {}
        self.guard = threading.RLock()

    def retire(self, name):
        _, session = self.sessions.pop(name)
        session.retired = True
        if self.relay is not None:
            self.relay.cancel(session.cli_root)
        with session.guard:
            session.close()
        session.runtime.rmdir()

    def reap(self):
        with self.guard:
            for name, (_, session) in list(self.sessions.items()):
                if not session.instance_alive(session.cli_root):
                    if session.guard.acquire(blocking=False):
                        try:
                            self.retire(name)
                        finally:
                            session.guard.release()
                elif session.token and session.guard.acquire(blocking=False):
                    try:
                        if not session.remaining():
                            session.close()
                    finally:
                        session.guard.release()

    def dispatch(self, message, pid):
        name, op = message.get("session"), message["op"]
        if op == "verify-mobile-totp":
            context = message.get("context")
            if (self.fixture or not isinstance(context, str)
                    or not hmac.compare_digest(context, hashlib.sha256(self.context).hexdigest())):
                raise scope.Rejected("The Desktop and CLI Vault accounts must match.")
            self.authenticator.verify(message.get("password"), message.get("code"))
            return {"verified": True}
        if not isinstance(name, str) or not cli_session.SESSION_NAME.fullmatch(name):
            raise scope.Rejected("Invalid Codex CLI session ID.")
        with self.guard:
            if op == "register":
                return self.register(name, pid, message.get("child"))
            if name not in self.sessions:
                raise scope.Rejected("This Codex CLI instance has closed.")
            launcher, session = self.sessions[name]
            if op == "retire":
                if pid != launcher[0] or not scope.descendant(pid, launcher):
                    raise scope.Rejected("Only the session launcher can close this instance.")
                self.retire(name)
                return {}
        return session.dispatch(message, pid)

    def register(self, name, pid, child):
        parent = scope.process(pid)
        target = scope.process(child) if type(child) is int and child > 1 else None
        if not parent or not target or target[0] != pid or name in self.sessions:
            raise scope.Rejected("Codex must be a new child of this launcher.")
        if len(self.sessions) >= 64:
            raise scope.Rejected("Too many Codex CLI sessions on this host.")
        runtime = RUNTIME / name
        session = cli_session.CliScope(runtime, self.bw, self.home, fixture=self.fixture,
                                       profiles=self.profiles, command=system_command)
        session.cli_root = child, target[1]
        session.relay = self.relay
        runtime.mkdir(mode=0o700)
        self.sessions[name] = ((pid, parent[1]), session)
        return {}


def serve(args):
    uid = os.getuid()
    if uid == 0 or uid != pwd.getpwnam(ACCOUNT).pw_uid or args.operator_uid == uid:
        raise scope.Rejected("Run the broker under its dedicated system account.")
    home = STATE / ("fixture" if args.fixture else "production")
    broker = SystemBroker(args.bw, home, fixture=args.fixture)
    with scope.Server(str(ENDPOINT), desktop.DesktopHandler) as listener:
        ENDPOINT.chmod(0o666)
        listener.scope, listener.operator = broker, args.operator_uid
        listener.timeout = 0.25
        while True:
            listener.handle_request()
            broker.reap()


def launch(command):
    name = "cv-" + secrets.token_hex(12)
    env = cli_session.codex_environment(**{
        cli_session.SOCKET_ENV: str(ENDPOINT), cli_session.SESSION_ENV: name,
    })
    read_gate, write_gate = os.pipe()
    with_parent = """
import os, sys
with os.fdopen(int(sys.argv[1]), 'rb') as gate:
    if gate.read(1) != b'1':
        sys.exit(1)
os.execvpe(sys.argv[2], sys.argv[2:], os.environ)
"""
    try:
        child = subprocess.Popen([sys.executable, "-c", with_parent, str(read_gate), *command],
                                 env=env, pass_fds=(read_gate,))
    except BaseException:
        os.close(write_gate)
        raise
    finally:
        os.close(read_gate)

    registered = False
    signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
    previous = {signum: signal.getsignal(signum) for signum in signals}

    def stop(signum, _frame):
        if signum != signal.SIGINT:
            child.send_signal(signum)

    try:
        for signum in signals:
            signal.signal(signum, stop)
        try:
            request("register", session=name, child=child.pid)
            registered = True
            os.write(write_gate, b"1")
        finally:
            os.close(write_gate)
        status = child.wait()
        return status if status >= 0 else 128 - status
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        if registered:
            try:
                request("retire", session=name)
            except scope.Rejected:
                pass  # The system broker also reaps exited instances.
        for signum, handler in previous.items():
            signal.signal(signum, handler)
