"""Load an approved software key into a short-lived, destination-bound agent."""

import ctypes
import json
import os
from pathlib import Path
import re
import shlex
import select
import shutil
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import time

from .scope import Rejected, boot_time, descendant, safe_field


DNS_HOST = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?\Z")
SSH_USER = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}\Z")
SSH_PORT = re.compile(r"[1-9][0-9]{0,4}\Z")


def ssh_target(entry):
    network_host = safe_field(entry, "hostname", DNS_HOST)
    user = safe_field(entry, "username", SSH_USER)
    fields = entry.get("fields") or []
    port = safe_field(entry, "port", SSH_PORT) if any(field.get("name") == "port" for field in fields) else "22"
    if not network_host or not user or not port or int(port) > 65535:
        raise Rejected("Set the SSH note's hostname, username, and optional port fields.")

    lookup = network_host if port == "22" else f"[{network_host}]:{port}"
    user_files = [str(path) for name in ("known_hosts", "known_hosts2")
                  if (path := Path.home() / ".ssh" / name).is_file()]
    system_files = [str(path) for name in ("ssh_known_hosts", "ssh_known_hosts2")
                    if (path := Path("/etc/ssh") / name).is_file()]
    existing = user_files + system_files
    if not existing:
        raise Rejected("Verify and save the SSH host key in known_hosts before using Vault.")
    return lookup, existing, {
        "HostName": network_host,
        "Port": port,
        "User": user,
        "UserKnownHostsFile": shlex.join(user_files) or "none",
        "GlobalKnownHostsFile": shlex.join(system_files) or "none",
    }


def prepare_agent(scope, host):
    route = scope.approved_ssh.get(host)
    if not route:
        raise Rejected("This SSH target has no approval in the current Vault window.")
    previous = scope.agents.get(host)
    if previous and previous[0].poll() is None:
        return previous[1]
    entry = scope.get_item("ssh", route)
    lookup, known_hosts, options = ssh_target(entry)
    key = entry.get("notes") or ""
    if not isinstance(key, str) or not key.startswith("-----BEGIN "):
        raise Rejected("Use a native private-key file format in the SSH note.")
    if any(field.get("name") == "passphrase" and field.get("value")
           for field in entry.get("fields") or []):
        raise Rejected("This SSH key needs interactive passphrase setup. Use the existing operator workflow.")

    directory = Path(tempfile.mkdtemp(prefix="s-", dir=scope.runtime))
    sock = directory / "agent"
    lifetime = max(1, scope.remaining() - 1)
    # The unfiltered OpenSSH agent socket lives in a separate mount namespace.
    # Only the ancestry-checked relay is visible in the host filesystem.
    if len(key.encode()) > 32767:
        raise Rejected("The SSH key is too large for the agent loader.")
    worker = subprocess.Popen(
        ["bwrap", "--unshare-user", "--die-with-parent", "--ro-bind", "/", "/",
         "--tmpfs", "/tmp", "--dev", "/dev", "--bind", str(directory), str(directory),
         "--", sys.executable, "-m", "vault.ssh_scope", str(sock),
         json.dumps(scope.root), str(lifetime), lookup, *known_hosts],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        try:
            worker.stdin.write((key.rstrip() + "\n").encode())
            worker.stdin.close()
        except BrokenPipeError:
            raise Rejected("Cannot start the private SSH agent namespace.") from None
        if not select.select([worker.stdout], [], [], 12)[0]:
            raise Rejected("The private SSH agent did not start in time.")
        public_key = worker.stdout.readline(8192).decode().split()
        worker.stdout.close()
        if len(public_key) != 2 or not sock.is_socket():
            raise Rejected("SSH key could not be loaded for the verified destination.")
        selector = directory / "public"
        selector.write_text(" ".join(public_key) + "\n", encoding="utf-8")
        selector.chmod(0o600)
        client = directory / "config"
        options.update({
            "IdentityAgent": str(sock),
            "IdentityFile": str(selector),
            "IdentitiesOnly": "yes",
            "StrictHostKeyChecking": "yes",
            "UpdateHostKeys": "no",
            "BatchMode": "yes",
            "ForwardAgent": "no",
            "ControlMaster": "no",
            "ControlPath": "none",
            "ClearAllForwardings": "yes",
            "PermitLocalCommand": "no",
        })
        lines = []
        for option, value in options.items():
            if any(char in value for char in "\n\r"):
                raise Rejected("Invalid SSH configuration.")
            # Known-hosts values already contain individual quoted paths.
            if option.endswith("KnownHostsFile"):
                value = " ".join('"' + path.replace('"', '\\"') + '"' for path in shlex.split(value))
            else:
                value = '"' + value.replace('"', '\\"') + '"'
            lines.append(f"{option} {value}")
        client.write_text("\n".join(lines) + "\n", encoding="utf-8")
        client.chmod(0o600)
        reply = {"config": str(client)}
        scope.agents[host] = (worker, reply)
        return reply
    except BaseException:
        close_agent(worker, {"config": str(directory / "config")})
        raise


def close_agent(worker, reply):
    # The worker may exit before its finally block runs during shutdown.
    try:
        if worker.poll() is None:
            os.killpg(worker.pid, signal.SIGTERM)
        worker.wait(timeout=2)
    except ProcessLookupError:
        worker.wait()
    except subprocess.TimeoutExpired:
        try:
            os.killpg(worker.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        worker.wait()
    finally:
        shutil.rmtree(Path(reply["config"]).parent, ignore_errors=True)


def stop_process(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def packet(stream):
    size = int.from_bytes(stream.read(4), "big")
    if not 0 < size <= 256 * 1024:
        return None
    data = stream.read(size)
    return data if len(data) == size else None


def write_packet(conn, data):
    conn.sendall(len(data).to_bytes(4, "big") + data)


class AgentRelay(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True

    def handle_error(self, request, address):
        pass


class AgentClient(socketserver.BaseRequestHandler):
    def handle(self):
        client = self.request
        pid, uid, _ = struct.unpack("3i", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid != os.getuid() or not descendant(pid, self.server.root):
            return
        with socket.socket(socket.AF_UNIX) as agent:
            agent.settimeout(10)
            agent.connect(self.server.agent)
            client.settimeout(30)
            with client.makefile("rb") as incoming, agent.makefile("rb") as outgoing:
                while boot_time() < self.server.deadline and (data := packet(incoming)):
                    kind = data[0]
                    if kind == 27:
                        length = int.from_bytes(data[1:5], "big")
                        permitted = data[5:5 + length] == b"session-bind@openssh.com"
                    else:
                        permitted = kind in {11, 13}
                    if not permitted:
                        write_packet(client, b"\x05")
                        continue
                    write_packet(agent, data)
                    reply = packet(outgoing)
                    if reply is None or boot_time() >= self.server.deadline:
                        return
                    write_packet(client, reply)


def agent_worker(path, root, lifetime, host, *known_hosts):
    # Minimize observation through /proc, including the private mount namespace.
    if ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0) != 0:
        return 1
    def terminate(_signal, _frame):
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, terminate)
    life = int(lifetime)
    inner = "/tmp/vault-agent.sock"
    agent = subprocess.Popen(["ssh-agent", "-D", "-a", inner, "-t", lifetime],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
    try:
        until = time.monotonic() + 2
        while not Path(inner).is_socket() and agent.poll() is None and time.monotonic() < until:
            time.sleep(0.02)
        env = dict(os.environ, SSH_AUTH_SOCK=inner, SSH_ASKPASS_REQUIRE="never")
        help_args = [arg for file in known_hosts for arg in ("-H", file)]
        key = sys.stdin.buffer.read(32769)
        if not 0 < len(key) <= 32768:
            return 1
        loaded = subprocess.run(
            ["ssh-add", "-t", lifetime, *help_args, "-h", host, "-"],
            input=key, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env=env, timeout=7, check=False, start_new_session=True,
        )
        del key
        if loaded.returncode:
            return 1
        pub = subprocess.run(["ssh-add", "-L"], env=env, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, text=True, timeout=3, check=True).stdout.splitlines()
        if len(pub) != 1 or pub[0].startswith("sk-"):
            return 1
        os.umask(0o177)
        with AgentRelay(path, AgentClient) as server:
            server.root = tuple(json.loads(root))
            server.deadline = boot_time() + life
            server.agent = inner
            server.timeout = 0.5
            print(" ".join(pub[0].split()[:2]), flush=True)
            while boot_time() < server.deadline and agent.poll() is None:
                server.handle_request()
        return 0
    finally:
        stop_process(agent)
        Path(path).unlink(missing_ok=True)


if __name__ == "__main__":
    sys.exit(agent_worker(*sys.argv[1:]))
