"""Loopback-only setup for the server address, followed by terminal authentication."""

import fcntl
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import threading
from socket import gethostname

from .desktop import (VAULT_HOME, account, desktop_registration, envelope_context,
                      load_policy, local_password, open_bw, server_url)
from .desktop_auth import ApprovalServer, Handler
from .scope import Rejected, bw_environment, private_lock
from .totp import Authenticator


class SetupHandler(Handler):
    assets = {
        "/connect": ("setup.html", "text/html; charset=utf-8"),
        "/setup.js": ("setup.js", "text/javascript; charset=utf-8"),
        "/approval.css": ("approval.css", "text/css; charset=utf-8"),
    }

    def do_GET(self):
        if self.headers.get("Host") != self.server.host or self.path not in self.assets:
            self.reply(404, b"Not found", "text/plain")
            return
        name, media = self.assets[self.path]
        self.reply(200, Path(__file__).with_name(name).read_bytes(), media)

    def do_POST(self):
        try:
            count = int(self.headers.get("Content-Length", "0"))
            if (self.path != "/connect" or self.headers.get("Host") != self.server.host
                    or self.headers.get("Origin") != f"http://{self.server.host}"
                    or self.headers.get_content_type() != "application/json" or not 0 < count <= 1024):
                raise Rejected("Open the setup link from your terminal.")
            data = json.loads(self.rfile.read(count))
            if not secrets.compare_digest(data["ticket"], self.server.ticket):
                raise Rejected("Open the setup link from your terminal.")
            origin = server_url(data["server"])
            with self.server.guard:
                if self.server.origin is not None:
                    raise Rejected("Setup already accepted. Return to your terminal.")
                self.server.origin = origin
                try:
                    self.reply(200, b'{"ok":true}', "application/json")
                finally:
                    self.server.completed.set()
        except Rejected as error:
            self.reply(400, json.dumps({"error": str(error)}).encode(), "application/json")
        except (ValueError, KeyError, TypeError):
            self.reply(400, b'{"error":"Invalid setup request."}', "application/json")


def choose_server():
    with ApprovalServer(("127.0.0.1", 0), SetupHandler) as server:
        server.host = f"localhost:{server.server_port}"
        server.ticket = secrets.token_urlsafe(32)
        server.completed = threading.Event()
        server.guard = threading.Lock()
        server.origin = None
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            print(f"Connect Vault at http://{server.host}/connect#{server.ticket}", flush=True)
            if not server.completed.wait(300):
                raise Rejected("Setup link expired. Run codex-vault setup again.")
            return server.origin
        finally:
            server.shutdown()
            thread.join()


def connect(args, home):
    policy_path = home / "policy.json"
    if policy_path.exists():
        return load_policy(home)
    server = server_url(args.server) if args.server else choose_server()
    print(f"Vault server: {server}", file=sys.stderr)
    appdata = home / "bw"
    appdata.mkdir(mode=0o700, exist_ok=True)
    try:
        user = account(args.bw, appdata, server)
    except Rejected:
        env = bw_environment(appdata)
        subprocess.run([args.bw, "config", "server", server], env=env,
                       stdout=subprocess.DEVNULL, check=True)
        subprocess.run([args.bw, "login", "--raw"], env=env, stdout=subprocess.DEVNULL, check=True)
        user = account(args.bw, appdata, server)
    policy = {"server": server, "account_id": user, "collections": []}
    fd = os.open(policy_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as file:
        json.dump(policy, file, indent=2)
        file.write("\n")
    return policy


def main(args):
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        raise Rejected("Run codex-vault setup from an interactive terminal.")
    home = VAULT_HOME / "production"
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (home / ".setup.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Rejected("Vault setup is already running.") from None
        if args.server and (home / "policy.json").exists():
            if server_url(args.server) != load_policy(home)["server"]:
                raise Rejected("The Vault address has changed. Follow the endpoint migration guide.")
        policy = connect(args, home)
        if args.totp:
            authenticator = Authenticator(home, envelope_context(policy))
            if not authenticator.available():
                enroll_totp(args.bw, home, policy, authenticator)
        elif not (home / "security-key.json").exists():
            args.fixture, args.mobile = False, False
            desktop_registration(args, home)
        print("Vault connected. Open the Codex plugin in Desktop or start codex-vault run -- codex.")
    return 0


def enroll_totp(bw, home=None, policy=None, authenticator=None):
    if not all(stream.isatty() for stream in (sys.stdin, sys.stdout, sys.stderr)):
        raise Rejected("Enroll the authenticator from your own interactive terminal.")
    home = home or VAULT_HOME / "production"
    policy = policy or load_policy(home)
    authenticator = authenticator or Authenticator(home, envelope_context(policy))
    if authenticator.available():
        raise Rejected("A Codex Vault authenticator is already enrolled.")
    password = local_password("Vault master password: ")
    appdata = home / "bw"
    with private_lock(home / ".bw.lock"):
        if account(bw, appdata, policy["server"]) != policy["account_id"]:
            raise Rejected("The Vault CLI cache belongs to another account.")
        open_bw(bw, appdata, password)
    authenticator.enroll(password, gethostname())
    return 0
