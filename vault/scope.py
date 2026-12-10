"""Local broker state and validated technical entry metadata."""

import configparser
from contextlib import contextmanager
import fcntl
import json
import math
import os
from pathlib import Path
import re
import shlex
import socket
import socketserver
import stat
import struct
import subprocess
import threading
import time

from .aws_session import AwsSessionError

SAFE_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,87}\Z")
ROLE = re.compile(r"arn:aws(?:-[a-z]+)*:iam::(\d{12}):role/[\w+=,.@/-]+\Z")
MFA = re.compile(r"arn:aws(?:-[a-z]+)*:iam::\d{12}:mfa/[\w+=,.@/-]+\Z")
AWS_REGION = re.compile(r"[a-z]{2}(?:-[a-z]+)+-\d\Z")
FRAME_LIMIT = 1024 * 1024
RESPONSE_LIMIT = 8 * 1024 * 1024
FOLDERS = {"aws": ("Work/AWS", "Personal/AWS"), "ssh": ("Work/SSH", "Personal/SSH")}


class Rejected(Exception):
    """Fixed, safe user-facing broker error."""


def checked_name(value):
    if not isinstance(value, str) or not SAFE_NAME.fullmatch(value):
        raise Rejected("Invalid name. Use letters, digits, dot, underscore or hyphen.")
    return value


def private_runtime():
    path = Path(os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}"))
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise Rejected("Vault requires a private Linux user runtime directory.")
    return path


@contextmanager
def private_lock(path):
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "a") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield


def bw_environment(path, session=None):
    env = os.environ.copy()
    for key in ("BW_SESSION", "BW_PASSWORD", "BW_CLIENTID", "BW_CLIENTSECRET"):
        env.pop(key, None)
    env["BITWARDENCLI_APPDATA_DIR"] = str(path)
    if session:
        env["BW_SESSION"] = session
    return env


def boot_time():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def process_fields(pid):
    # The comm field can contain both spaces and parentheses.
    return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()


def process(pid):
    try:
        fields = process_fields(pid)
        return int(fields[1]), int(fields[19])
    except (OSError, ValueError, IndexError):
        return None


def foreground_terminal(pid):
    try:
        fields = process_fields(pid)
        return int(fields[4]) != 0 and int(fields[2]) == int(fields[5])
    except (OSError, ValueError, IndexError):
        return False


def descendant(pid, root):
    while pid > 1:
        current = process(pid)
        if current is None:
            return False
        if pid == root[0]:
            return current[1] == root[1]
        pid = current[0]
    return False


def peer_credentials(conn):
    return struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))


def frame(conn, limit=FRAME_LIMIT):
    with conn.makefile("rb") as stream:
        data = stream.readline(limit + 1)
    if len(data) > limit or not data.endswith(b"\n"):
        raise ValueError("invalid frame")
    obj = json.loads(data)
    if not isinstance(obj, dict):
        raise ValueError("invalid message")
    return obj


def send(conn, value):
    conn.sendall(json.dumps(value, separators=(",", ":"), default=str).encode() + b"\n")


def aws_profiles(path):
    """Read routing metadata from existing profiles, ignoring executable config."""
    config = configparser.ConfigParser(interpolation=None)
    config.read(path, encoding="utf-8")
    profiles = {}
    for section in config.sections():
        if not section.startswith("profile "):
            continue
        name = section[8:]
        if not SAFE_NAME.fullmatch(name):
            continue
        fields = config[section]
        try:
            command = shlex.split(fields.get("credential_process", ""))
            # Accept existing SSH-wrapped helpers as metadata without running them.
            if command and Path(command[0]).name == "ssh":
                command = shlex.split(command[-1])
            index = command.index("credential-process")
            if index < 1 or Path(command[index - 1]).name not in {"vault", "codex-vault"}:
                continue
            params = command[index + 1:]
            if len(params) % 2:
                continue
            options = dict(zip(params[::2], params[1::2]))
            if len(options) != len(params) // 2 or set(options) - {
                "--item", "--role-arn", "--mfa-serial", "--region", "--duration"
            }:
                continue
            item = checked_name(options["--item"])
            role, mfa = options.get("--role-arn"), options.get("--mfa-serial")
            region = options.get("--region") or fields.get("region", "")
            if not AWS_REGION.fullmatch(region) or (role and not ROLE.fullmatch(role)):
                continue
            if (mfa and not MFA.fullmatch(mfa)) or (role and not mfa):
                continue
            profiles[name] = {"item": item, "region": region, "role": role, "mfa": mfa}
        except (KeyError, ValueError, Rejected):
            continue
    return profiles


def safe_field(item, name, pattern):
    for field in item.get("fields") or []:
        value = field.get("value")
        if field.get("name") == name and isinstance(value, str) and pattern.fullmatch(value):
            return value
    return None


def typed_item(item, kind, folder):
    name = item.get("name")
    if not isinstance(name, str) or not SAFE_NAME.fullmatch(name):
        return False
    if item.get("deletedDate") or item.get("reprompt"):
        return False
    if item.get("folderId") != folder or not name.startswith(kind + "-"):
        return False
    return item.get("type") == {"aws": 1, "ssh": 2}[kind]


class Scope:
    def __init__(self, runtime, bw, profiles, appdata):
        self.runtime = Path(runtime)
        self.bw = bw
        self.profiles = profiles
        self.appdata = appdata
        self.root = None
        self.guard = threading.RLock()
        self.token = None
        self.deadline = 0
        self.approved_aws = {}
        self.approved_ssh = {}
        self.agents = {}
        self.aws = None
        self.aws_runs = {}

    def remaining(self):
        return max(0, math.ceil(self.deadline - boot_time())) if self.token else 0

    def close(self):
        self.token = None
        self.deadline = 0
        if self.aws is not None:
            self.aws.close()
            self.aws = None
        self.approved_aws.clear()
        self.approved_ssh.clear()
        self.aws_runs.clear()
        if self.agents:
            from .ssh_scope import close_agent
            for agent, reply in self.agents.values():
                close_agent(agent, reply)
        self.agents.clear()

    def bw_call(self, token, *parts, load=True):
        with private_lock(self.appdata.parent / ".bw.lock"):
            result = subprocess.run(
                [self.bw, *parts, "--nointeraction"], env=bw_environment(self.appdata, token),
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE if load else subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=30, check=False,
            )
        if result.returncode:
            raise Rejected("Bitwarden CLI could not sync or read the approved entries.")
        return json.loads(result.stdout) if load else None

    def status(self):
        remaining = self.remaining()
        return {"unlocked": bool(remaining), "remaining_seconds": remaining}

    def credential(self, profile, *, external=False):
        if profile not in self.approved_aws:
            raise Rejected("This AWS profile has no approval in the current Vault window.")
        route = self.approved_aws[profile]
        item = self.get_item("aws", route)
        try:
            return self.aws.credentials(
                item["login"], role_arn=route["role"], mfa_serial=route["mfa"],
                region=route["region"], duration=900, external=external,
                remaining_seconds=self.deadline - boot_time() if external else self.remaining(),
            )
        except AwsSessionError as exc:
            raise Rejected(str(exc)) from None


class Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True

    def handle_error(self, request, address):
        pass
