"""Desktop Codex instance ownership and its browser-approved Vault window."""

import ctypes
import difflib
import getpass
import hashlib
from ipaddress import IPv4Address, IPv4Network
import json
import os
import secrets
from pathlib import Path
import re
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
from urllib.parse import urlsplit
import warnings

from . import aws_read, scope
from .aws_session import AwsSession
from .desktop_auth import (
    DEFAULT_MINUTES, ORIGIN, WINDOW_MINUTES, Approval, serve,
)

APP = Path(os.environ.get("CODEX_VAULT_DESKTOP_APP", "/usr/lib/chatgpt/ChatGPT")).resolve()
CODEX = Path(os.environ.get("CODEX_VAULT_DESKTOP_CODEX", APP.parent / "resources/codex")).resolve()
VAULT_HOME = Path(os.environ.get("XDG_CONFIG_HOME", "~/.config")).expanduser() / "codex-vault"
IDENTIFIER = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")
UNIT = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,80}\Z")
DNS_NAME = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\Z")
PRIVATE_NETWORKS = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")))


def endpoint():
    return scope.private_runtime() / "codex-vault" / "broker.sock"


def codex_server_command(arguments):
    # Desktop passes a config override before the server subcommand.
    remaining = iter(arguments[1:])
    for argument in remaining:
        if argument in {b"-c", b"--config", b"--enable", b"--disable"}:
            next(remaining, None)
        elif argument == b"--strict-config" or argument.startswith(
            (b"--config=", b"--enable=", b"--disable=")
        ):
            continue
        else:
            return argument in {b"app-server", b"exec-server"}
    return False


def process_owner(pid):
    """Require a local Codex server inside the installed Desktop process tree."""
    found = None
    codex_server = False
    while pid > 1:
        current = scope.process(pid)
        if current is None:
            return None
        try:
            executable = Path(os.readlink(f"/proc/{pid}/exe"))
            if executable == CODEX:
                arguments = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
                codex_server |= codex_server_command(arguments)
        except PermissionError:
            # A non-dumpable helper still has a kernel-visible parent.
            # Require both verified executable anchors higher in the tree.
            pid = current[0]
            continue
        except OSError:
            return None
        if executable == APP:
            found = (pid, current[1])
        pid = current[0]
    return found if codex_server else None


def desktop_instances():
    roots = set()
    for path in Path("/proc").iterdir():
        if not path.name.isdecimal():
            continue
        try:
            if path.stat().st_uid != os.getuid() or Path(os.readlink(path / "exe")) != CODEX:
                continue
        except OSError:
            continue
        if root := process_owner(int(path.name)):
            roots.add(root)
    return roots


def current_desktop():
    roots = desktop_instances()
    if len(roots) != 1:
        raise scope.Rejected("Open one local ChatGPT Desktop instance before requesting approval from the terminal.")
    return roots.pop()


def block_dumps():
    if ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0) != 0:
        raise scope.Rejected("Vault could not disable process memory dumps.")


def local_password(prompt):
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            return getpass.getpass(prompt).encode()
    except getpass.GetPassWarning:
        raise scope.Rejected("Run enrollment from your interactive terminal.") from None


def account(bw, appdata, server):
    result = subprocess.run(
        [bw, "status", "--nointeraction"], env=scope.bw_environment(appdata),
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        timeout=15, check=True,
    )
    status = json.loads(result.stdout)
    user = status.get("userId")
    if (str(status.get("serverUrl") or "").rstrip("/") != server
            or not isinstance(user, str) or not IDENTIFIER.fullmatch(user)):
        raise scope.Rejected("Sign in to the configured Vault account first.")
    return user


def server_url(value):
    try:
        address = urlsplit(value)
        if (len(value) > 280 or not value.isascii() or any(char.isspace() for char in value)
                or address.scheme != "https" or not address.hostname
                or not DNS_NAME.fullmatch(address.hostname)
                or address.netloc != address.hostname + (f":{address.port}" if address.port else "")
                or address.path not in {"", "/"} or address.query or address.fragment
                or value.rstrip("/") != f"https://{address.netloc}"):
            raise ValueError
    except (AttributeError, TypeError, ValueError):
        raise scope.Rejected("Enter an HTTPS origin with a DNS name and an optional port.") from None
    return f"https://{address.netloc}"


def envelope_context(policy):
    return f"{policy['server']}\n{policy['account_id']}".encode()


def open_bw(bw, appdata, password):
    fd = os.memfd_create("vault-desktop-password", os.MFD_CLOEXEC)
    try:
        with os.fdopen(fd, "wb", closefd=False) as file:
            file.write(password + b"\n")
        os.lseek(fd, 0, os.SEEK_SET)
        output = subprocess.run(
            [bw, "unlock", "--raw", "--passwordfile", f"/proc/self/fd/{fd}"],
            pass_fds=(fd,), env=scope.bw_environment(appdata), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60, check=False,
        )
    finally:
        os.close(fd)
    token = output.stdout.decode().strip()
    if output.returncode or not 16 <= len(token) < 4096:
        raise scope.Rejected("Bitwarden could not unlock the configured Vault account.")
    return token


def mobile_config(home):
    try:
        config = json.loads((home / "mobile.json").read_text(encoding="utf-8"))
        origin = config["origin"]
        address = urlsplit(origin)
        if (address.scheme != "https" or not address.hostname or not DNS_NAME.fullmatch(address.hostname)
                or not address.port or address.port < 1024 or len(origin) > 280
                or origin != f"https://{address.hostname}:{address.port}"):
            raise ValueError
        bind = IPv4Address(config["bind"])
        networks = tuple(IPv4Network(network) for network in config["allowed_networks"])
        if (not any(bind in network for network in networks) or
                any(not any(network.subnet_of(private) for private in PRIVATE_NETWORKS) for network in networks)):
            raise ValueError
        certificate = Path(config["certificate"])
        private_key = Path(config["private_key"])
        if (not certificate.is_absolute() or not private_key.is_absolute()
                or private_key.stat().st_mode & 0o077):
            raise ValueError
    except (OSError, KeyError, TypeError, ValueError):
        raise scope.Rejected("Configure mobile.json with a private HTTPS address, network allowlist and TLS files.") from None
    return origin, {"bind": str(bind), "networks": networks,
                    "certificate": certificate, "private_key": private_key}


def desktop_registration(args, home):
    path = home / ("mobile-security-key.json" if args.mobile else "security-key.json")
    if path.exists():
        raise scope.Rejected("A Desktop key is already enrolled.")
    origin, transport = mobile_config(home) if args.mobile else (ORIGIN, {})
    context = b"fixture"
    if args.fixture:
        password = b"vault fixture"
    else:
        policy = load_policy(home)
        appdata = home / "bw"
        if account(args.bw, appdata, policy["server"]) != policy["account_id"]:
            raise scope.Rejected("The Vault CLI cache belongs to another account.")
        password = local_password("Vault master password: ")
        open_bw(args.bw, appdata, password)
        context = envelope_context(policy)
    approval = Approval(path, origin=origin, enroll_password=password, context=context)
    del password
    server = serve(approval, **transport)
    try:
        # A browser-opening command would expose the registration ticket in argv.
        link = f"{origin}/enroll#{approval.ticket}"
        if args.mobile:
            print(f"Open on a phone that can reach this host: {link}", flush=True)
            if sys.stdout.isatty():
                try:
                    subprocess.run(["qrencode", "-t", "UTF8", "-m", "2"], input=link.encode(),
                                   stderr=subprocess.DEVNULL, check=False)
                except OSError:
                    pass
        else:
            print(f"Open in your browser: {link}", flush=True)
        if not approval.enrolled.wait(300):
            raise scope.Rejected("Desktop enrollment expired.")
        print("Desktop Vault security key enrolled.")
    finally:
        server.shutdown()
        server.server_close()


def load_policy(home):
    try:
        document = json.loads((home / "policy.json").read_text(encoding="utf-8"))
        document["server"] = server_url(document["server"])
        if not isinstance(document["account_id"], str) or not IDENTIFIER.fullmatch(document["account_id"]):
            raise ValueError
        collections = document["collections"]
        if not isinstance(collections, list) or not all(isinstance(value, str) and
                                                        IDENTIFIER.fullmatch(value) for value in collections):
            raise ValueError
        aws_items = document.get("unfiled_aws", [])
        if not isinstance(aws_items, list) or not all(
            isinstance(item, str) and item.startswith("aws-") and scope.SAFE_NAME.fullmatch(item)
            for item in aws_items
        ):
            raise ValueError
        hosts = document.get("ssh_hosts", {})
        if not isinstance(hosts, dict) or not all(
            scope.SAFE_NAME.fullmatch(host) and isinstance(item, str) and scope.SAFE_NAME.fullmatch(item)
            for host, item in hosts.items()
        ):
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError):
        raise scope.Rejected("Run codex-vault setup and check the local policy.json.") from None
    return document


class DesktopScope(scope.Scope):
    mode_name = "desktop"
    instance_label = "Codex Desktop on this Linux host"

    def __init__(self, runtime, bw, home, *, fixture=False, profiles=None):
        if profiles is None:
            profiles = {} if fixture else scope.aws_profiles(Path("~/.aws/config").expanduser())
        policy = {} if fixture else load_policy(home)
        super().__init__(runtime, bw, profiles, home / "bw")
        self.fixture = fixture
        self.policy = policy
        self.registry = [] if fixture else aws_read.load_registry(home / "aws.json")
        self.instance = None
        self.approval = None
        self.mobile_approval = None
        self.relay = None

    def owner(self, pid, *, operator):
        return current_desktop() if operator else process_owner(pid)

    def instance_alive(self, root):
        return root in desktop_instances()

    def eligible(self, item, kind, folders):
        folder = item.get("folderId")
        collection_ids = set(item.get("collectionIds") or ())
        explicitly_unfiled = (kind == "aws" and folder is None and not item.get("organizationId")
                              and item.get("name") in self.policy.get("unfiled_aws", []))
        return scope.typed_item(item, kind, folder) and (
            explicitly_unfiled or folder in folders or bool(collection_ids.intersection(self.policy["collections"]))
        )

    def collect(self, token):
        if self.fixture:
            return (
                {name: {"item": f"aws-{name}", "region": "us-east-1", "account_id": number,
                        "role": None, "profile": name, "aliases": [name.replace("-", " ")]}
                 for name, number in (("example-dev", "123456789012"), ("example-prod", "123456789013"))},
                {"example-host": {"item": "ssh-example-host"}},
            )

        self.bw_call(token, "sync", load=False)
        folders = self.bw_call(token, "list", "folders")
        typed_folders = {kind: {row["id"] for row in folders if row.get("name") in names}
                         for kind, names in scope.FOLDERS.items()}
        items = {}
        for folder in typed_folders["aws"] | typed_folders["ssh"]:
            items.update((row["id"], row) for row in self.bw_call(token, "list", "items", "--folderid", folder))
        for collection in self.policy["collections"]:
            items.update((row["id"], row) for row in self.bw_call(token, "list", "items", "--collectionid", collection))
        for name in self.policy.get("unfiled_aws", []):
            rows = self.bw_call(token, "list", "items", "--folderid", "null", "--search", name)
            items.update((row["id"], row) for row in rows if row.get("name") == name)
        index = {}
        ssh = {}
        duplicates = set()
        for row in items.values():
            if self.eligible(row, "aws", typed_folders["aws"]):
                index.setdefault(row["name"].casefold(), []).append(row)
            elif self.eligible(row, "ssh", typed_folders["ssh"]):
                hosts = {host for host, item in self.policy.get("ssh_hosts", {}).items()
                         if item == row["name"]}
                if host := scope.safe_field(row, "host", scope.SAFE_NAME):
                    hosts.add(host)
                for host in hosts:
                    if host in ssh:
                        duplicates.add(host)
                    ssh[host] = {"item": row["name"], "id": row["id"], "folder": row.get("folderId"),
                                 "folders": typed_folders["ssh"]}
        return self.aws_routes(index, typed_folders["aws"]), {
            host: route for host, route in ssh.items() if host not in duplicates
        }

    def aws_routes(self, index, folders):
        entries = {entry["name"]: entry for entry in self.registry}
        for rows in index.values():
            if len(rows) != 1:
                continue
            row, = rows
            name = row["name"].removeprefix("aws-")
            principal = scope.safe_field(row, "principal_arn", aws_read.PRINCIPAL)
            region = scope.safe_field(row, "region", scope.AWS_REGION)
            if principal and region and scope.SAFE_NAME.fullmatch(name) and name != "default":
                entries.setdefault(name, {"name": name, "region": region, "principal_arn": principal,
                                          "account_id": aws_read.PRINCIPAL.fullmatch(principal)[2]})
        routes = {}
        for name, entry in entries.items():
            profile = entry.get("profile", name)
            route = self.profiles.get(profile, {"item": f"aws-{profile}", "role": None, "mfa": None})
            candidates = index.get(route["item"].casefold(), [])
            if len(candidates) != 1:
                continue
            row, = candidates
            login = row.get("login") or {}
            if (not login.get("username") or not login.get("password")
                    or (route["role"] and route["role"] != entry["principal_arn"])):
                continue
            mfa = route["mfa"] or scope.safe_field(row, "mfa_serial", scope.MFA)
            if bool(mfa) != bool(login.get("totp")):
                continue
            routes[name] = {
                **route, "id": row["id"], "folder": row.get("folderId"), "folders": folders,
                "mfa": mfa, "region": entry["region"], "profile": profile,
                "account_id": entry["account_id"], "aliases": entry.get("aliases", []),
                "principal_arn": entry["principal_arn"],
            }
        return routes

    def open(self, target, password):
        with self.guard:
            root = tuple(target["root"])
            minutes = target.get("minutes", DEFAULT_MINUTES)
            if target.get("cancelled") and target["cancelled"].is_set():
                raise scope.Rejected("Approval was cancelled. Request a new one in Codex.")
            if type(minutes) is not int or minutes not in WINDOW_MINUTES:
                raise scope.Rejected("Choose a supported Vault window.")
            if not self.instance_alive(root):
                raise scope.Rejected("That Codex instance has closed.")
            if self.fixture:
                token = "fixture"
            else:
                with scope.private_lock(self.appdata.parent / ".bw.lock"):
                    if account(self.bw, self.appdata, self.policy["server"]) != self.policy["account_id"]:
                        raise scope.Rejected("Bitwarden CLI signed in to the wrong account.")
                    token = open_bw(self.bw, self.appdata, password)
            aws, ssh = self.collect(token)
            if target.get("cancelled") and target["cancelled"].is_set():
                raise scope.Rejected("Approval was cancelled. Request a new one in Codex.")
            if not self.instance_alive(root):
                raise scope.Rejected("That Codex instance has closed.")
            self.close()
            self.instance = root
            self.token = token
            self.deadline = scope.boot_time() + minutes * 60
            self.aws = AwsSession()
            self.approved_aws = aws
            self.approved_ssh = ssh
            return self.status()

    def get_item(self, kind, route):
        row = self.bw_call(self.token, "get", "item", route["id"])
        if (row["id"] != route["id"] or row["name"].casefold() != route["item"].casefold()
                or not self.eligible(row, kind, route["folders"])):
            raise scope.Rejected("The automation item changed. Renew the Vault window.")
        return row

    def find(self, kind, query):
        if kind == "aws":
            entries = [{"name": name, "profile": data["profile"], "account_id": data["account_id"],
                        "region": data["region"], "role": data["role"], "aliases": data["aliases"]}
                       for name, data in self.approved_aws.items()]
        elif kind == "ssh":
            entries = [{"name": host, "item": data["item"], "aliases": []}
                       for host, data in self.approved_ssh.items()]
        else:
            raise scope.Rejected("Search AWS or SSH technical entries.")
        def normalized(name):
            return re.sub(r"[\s_]+", "-", name.strip().casefold())

        term = normalized(query)
        if not term:
            raise scope.Rejected("Enter a name to find.")
        matches = [(entry, {normalized(name) for name in
                            [entry["name"], *entry["aliases"], entry.get("account_id") or ""]})
                   for entry in entries]
        exact = [entry for entry, names in matches if term in names]
        if len(exact) == 1:
            return {"match": exact[0], "choices": [], "needs_confirmation": False}
        choices = exact or [entry for entry, names in matches if any(term in name for name in names)]
        if not choices:
            near = set(difflib.get_close_matches(term, [name for _, names in matches for name in names if name],
                                                 n=5, cutoff=0.56))
            choices = [entry for entry, names in matches if near & names]
        return {"match": None, "choices": choices[:12], "needs_confirmation": True}

    def bind_aws(self, environment):
        if environment not in self.approved_aws:
            raise scope.Rejected("Select an exact AWS environment shown by Vault search.")
        route = self.approved_aws[environment]
        credentials = self.credential(environment)
        identity = aws_read.verify_identity(route, credentials)
        if not self.remaining():
            raise scope.Rejected("Vault window expired.")
        return route, credentials, identity

    def begin_aws_run(self, environment, pid):
        route = self.approved_aws.get(scope.checked_name(environment))
        if not route or not route["role"]:
            raise scope.Rejected("Select an approved AWS environment with a configured STS role.")
        current = scope.process(pid)
        if current is None:
            raise scope.Rejected("The AWS command launcher has closed.")
        for ticket, run in list(self.aws_runs.items()):
            if not scope.descendant(run["root"][0], run["root"]):
                del self.aws_runs[ticket]
        if len(self.aws_runs) >= 32:
            raise scope.Rejected("Too many active Vault-backed AWS commands.")
        ticket = secrets.token_hex(24)
        self.aws_runs[ticket] = {"root": (pid, current[1]), "environment": environment, "verified": None}
        return {"run": ticket, "region": route["region"]}

    def aws_run_request(self, op, ticket, pid):
        run = self.aws_runs.get(ticket) if isinstance(ticket, str) else None
        if not run or not scope.descendant(pid, run["root"]):
            raise scope.Rejected("AWS credentials are available only to the registered Vault command.")
        launcher = pid == run["root"][0]
        if op == "aws-run-end" and launcher:
            del self.aws_runs[ticket]
            return {}
        if op != "aws-run-credentials" or launcher:
            raise scope.Rejected("Only the Vault command's SDK helper can request credentials.")
        environment = run["environment"]
        credentials = self.credential(environment, external=True)
        if not credentials.get("SessionToken") or not credentials.get("Expiration"):
            raise scope.Rejected("The broker did not issue temporary AWS credentials.")
        if run["verified"] != credentials["AccessKeyId"]:
            aws_read.verify_identity(self.approved_aws[environment], credentials)
            run["verified"] = credentials["AccessKeyId"]
        return credentials

    def aws_call(self, request, *, paginated=False):
        environment = request["environment"]
        if self.fixture:
            if environment not in self.approved_aws:
                raise scope.Rejected("Select an exact AWS environment shown by Vault search.")
            return {"ok": True, "fixture": True, "environment": environment, "result": {"buckets": []}}
        aws_read.validate_request(request, paginated=paginated)
        route, credentials, identity = self.bind_aws(environment)
        return aws_read.execute(route, credentials, request, identity, self.remaining, paginated=paginated)

    def ssh_status(self, host, unit):
        if host not in self.approved_ssh or not UNIT.fullmatch(unit):
            raise scope.Rejected("Select an exact SSH host and a valid systemd service.")
        if self.fixture:
            return {"ok": True, "fixture": True, "active": True}
        from .ssh_scope import prepare_agent
        # The broker owns the signing socket and runs this read-only check.
        self.root = (os.getpid(), scope.process(os.getpid())[1])
        config = prepare_agent(self, host)["config"]
        result = subprocess.run(
            ["ssh", "-F", config, "--", host, "systemctl", "is-active", "--", unit],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=min(20, self.remaining()), check=False,
        )
        status = result.stdout.decode("utf-8", "replace").strip()
        if result.returncode not in {0, 3, 4} or status not in {
            "active", "inactive", "failed", "activating", "deactivating", "reloading", "unknown",
        }:
            raise scope.Rejected("SSH service check failed. Verify the host key and Vault entry.")
        return {"unit": unit, "status": status, "active": status == "active"}

    def dispatch(self, message, pid):
        op = message["op"]
        # Desktop terminal helpers can request a window. Tool operations use
        # the authenticated process tree.
        operator_ops = {"terminal-status", "terminal-approval", "terminal-lock"}
        root = self.owner(pid, operator=op in operator_ops)
        if root is None:
            raise scope.Rejected(f"Vault is available only to its configured {self.mode_name} Codex instance.")
        with self.guard:
            if self.token and not self.remaining():
                self.close()
            if op in {"status", "terminal-status"}:
                return {"mode": "fixture" if self.fixture else self.mode_name, "unlocked": self.instance == root and bool(self.remaining()),
                        "remaining_seconds": self.remaining() if self.instance == root else 0}
            if op in {"request-approval", "terminal-approval"}:
                return self.approval_options(root)
            if op in {"lock", "terminal-lock"}:
                if self.approval is not None:
                    self.approval.cancel(root)
                if self.relay is not None:
                    self.relay.cancel(root)
                if self.instance == root:
                    self.close()
                return {"unlocked": False, "remaining_seconds": 0}
            if self.instance != root or not self.remaining():
                if op in {"find", "aws-call", "aws-read", "aws-identity", "ssh-status"}:
                    return {"unlocked": False, "approval_required": True,
                            **self.approval_options(root)}
                raise scope.Rejected("Vault is locked. Request approval once for this instance.")
            if op == "find":
                return self.find(message["kind"], message["query"])
            if op == "aws-run-begin":
                result = self.begin_aws_run(message.get("environment"), pid)
            elif op in {"aws-run-end", "aws-run-credentials"}:
                result = self.aws_run_request(op, message.get("run"), pid)
            elif op in {"aws-call", "aws-read"}:
                result = self.aws_call(message["request"], paginated=op == "aws-read")
                if not self.remaining():
                    # Preserve the outcome of an AWS request that already ran.
                    self.close()
                    result["vault_window_expired"] = True
                return result
            elif op == "aws-identity" and not self.fixture:
                _, _, result = self.bind_aws(message["environment"])
            elif op == "ssh-status":
                result = self.ssh_status(message["host"], message["unit"])
            else:
                raise scope.Rejected("Unsupported Vault operation.")
            if not self.remaining():
                self.close()
                raise scope.Rejected("Vault window expired.")
            return result

    def approval_options(self, root):
        url = self.approval.request({"root": root, "label": self.instance_label})
        links = {"url": url}
        if self.relay is not None:
            from .system_broker import request

            def verify(payload):
                password, code = payload["password"], payload["code"]
                result, _ = request("verify-mobile-totp", password=password, code=code,
                                    context=hashlib.sha256(envelope_context(self.policy)).hexdigest())
                if not result.get("verified"):
                    raise scope.Rejected("The system broker rejected the authenticator code.")
                return password.encode()

            self.share_mobile(links, root, f"Desktop {root[0]}", verify)
        elif self.mobile_approval is not None:
            links["mobile_url"] = self.mobile_approval.link(url.split("#", 1)[1])
        return links

    def share_mobile(self, links, root, label, verify):
        if self.relay is None:
            return

        def unlock(payload, cancelled):
            if not self.instance_alive(root) or cancelled.is_set():
                raise scope.Rejected("That Codex instance has closed.")
            password = verify(payload)
            self.open({"root": root, "minutes": payload["minutes"], "cancelled": cancelled}, password)

        try:
            links["mobile_url"] = self.relay.offer(root, label, unlock)
        except scope.Rejected as error:
            links["mobile_error"] = str(error)


class DesktopHandler(socketserver.BaseRequestHandler):
    def handle(self):
        conn = self.request
        conn.settimeout(4)
        pid, uid, _ = scope.peer_credentials(conn)
        if uid != self.server.operator:
            return
        try:
            value = self.server.scope.dispatch(scope.frame(conn), pid)
            data = {"ok": True, "result": value}
        except scope.Rejected as exc:
            data = {"ok": False, "error": str(exc)}
        except Exception:
            data = {"ok": False, "error": "Vault request failed. Check the broker and selected environment."}
        try:
            scope.send(conn, data)
        except OSError:
            pass


def desktop_serve(args, home):
    from .relay import BrokerRelay, MOBILE_UNAVAILABLE
    key = home / "security-key.json"
    if not key.is_file():
        raise scope.Rejected("Enroll an external security key before starting the Desktop broker.")
    path = endpoint()
    path.parent.mkdir(mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="vd-", dir=path.parent) as runtime:
        desktop = DesktopScope(runtime, args.bw, home, fixture=args.fixture)
        try:
            desktop.relay = BrokerRelay.load(home)
        except scope.Rejected:
            print(MOBILE_UNAVAILABLE, file=sys.stderr)
        context = b"fixture" if args.fixture else envelope_context(desktop.policy)
        desktop.approval = Approval(key, context=context, unlock=desktop.open)
        http = serve(desktop.approval)
        mobile_http = None
        mobile_key = home / "mobile-security-key.json"
        next_mobile_attempt = 0
        # Never unlink a listening socket. systemd owns the runtime directory lifecycle.
        try:
            umask = os.umask(0o177)
            try:
                local = scope.Server(str(path), DesktopHandler)
            finally:
                os.umask(umask)
            with local:
                local.scope, local.operator = desktop, os.getuid()
                local.timeout = 0.5
                stop = threading.Event()
                signal.signal(signal.SIGTERM, lambda *_: stop.set())
                signal.signal(signal.SIGINT, lambda *_: stop.set())
                try:
                    while not stop.is_set():
                        if (mobile_http is None and next_mobile_attempt <= scope.boot_time()
                                and mobile_key.is_file()):
                            try:
                                origin, transport = mobile_config(home)
                                mobile = Approval(mobile_key, origin=origin, shared=desktop.approval,
                                                  context=context, unlock=desktop.open)
                                mobile_http = serve(mobile, **transport)
                                desktop.mobile_approval = mobile
                            except (scope.Rejected, OSError, ValueError):
                                if not next_mobile_attempt:
                                    print("Waiting for the mobile approval listener. Check mobile.json, TLS and the private IP.",
                                          file=sys.stderr)
                                next_mobile_attempt = scope.boot_time() + 10
                        local.handle_request()
                        if desktop.token and desktop.guard.acquire(blocking=False):
                            try:
                                if not desktop.remaining() or not scope.descendant(desktop.instance[0], desktop.instance):
                                    desktop.close()
                            finally:
                                desktop.guard.release()
                finally:
                    with desktop.guard:
                        desktop.close()
                    path.unlink(missing_ok=True)
        finally:
            if mobile_http is not None:
                mobile_http.shutdown()
                mobile_http.server_close()
            http.shutdown()
            http.server_close()


def main(args):
    block_dumps()
    terminal_ops = {"desktop-unlock": "terminal-approval", "desktop-status": "terminal-status",
                    "desktop-lock": "terminal-lock"}
    if args.command in terminal_ops:
        from .desktop_mcp import call
        result = call(terminal_ops[args.command])
        if "error" in result:
            raise scope.Rejected(result["error"])
        if args.command == "desktop-unlock":
            print(f"Open in your desktop browser and approve this Codex window: {result['url']}")
            if "mobile_url" in result:
                print(f"Open on your phone if it can reach this private HTTPS address: {result['mobile_url']}")
        else:
            print(json.dumps(result))
        return 0
    home = VAULT_HOME / ("fixture" if args.fixture else "production")
    if args.command == "desktop-enroll":
        desktop_registration(args, home)
    else:
        desktop_serve(args, home)
    return 0
