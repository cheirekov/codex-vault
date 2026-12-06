import json
import os
from pathlib import Path
import pty
import selectors
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from vault import scope, totp


CLIENT = '''
import json, os, socket, sys

def call(op, require_ok=True, **fields):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.connect(os.environ["CODEX_VAULT_CLI_SOCKET"])
        conn.sendall(json.dumps({"op": op, **fields}).encode() + b"\\n")
        with conn.makefile("rb") as reply:
            result = json.load(reply)
    if not require_ok:
        return result
    assert result["ok"], "authorized subprocess was refused"
    return result["result"]

print(json.dumps({"status": call("status"), "approval": call("request-approval")}), flush=True)
for line in sys.stdin:
    operation = line.strip()
    if operation == "exit":
        break
    if operation == "find":
        result = call("find", kind="aws", query="example-dev")
    elif operation == "operator":
        result = call("terminal-unlock-info", require_ok=False)
    else:
        result = call(operation)
    print(json.dumps(result), flush=True)
'''


def receive(process):
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        if not selector.select(10):
            raise AssertionError("Codex subprocess did not reply")
        return json.loads(process.stdout.readline())


def terminal_unlock(command, env, password, code):
    child, master = pty.fork()
    if child == 0:
        os.execve(sys.executable, [sys.executable, "-m", "vault.cli", *command], env)
    output = bytearray()
    sent = 0
    status = None
    prompts = ((b"Vault master password: ", password.encode()),
               (b"Authenticator code: ", code.encode()))
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(master, selectors.EVENT_READ)
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and selector.select(deadline - time.monotonic()):
                try:
                    fragment = os.read(master, 2048)
                except OSError:
                    break
                if not fragment:
                    break
                output.extend(fragment)
                if sent < len(prompts) and prompts[sent][0] in output:
                    os.write(master, prompts[sent][1] + b"\n")
                    sent += 1
        if sent != len(prompts):
            raise AssertionError(f"Terminal unlock prompts missing: {output!r}")
        if time.monotonic() >= deadline:
            raise AssertionError("Terminal unlock did not exit")
        _, status = os.waitpid(child, 0)
        return os.waitstatus_to_exitcode(status), bytes(output)
    finally:
        os.close(master)
        if status is None:
            try:
                os.kill(child, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(child, 0)


class CliApprovalTests(unittest.TestCase):
    def test_totp_is_bound_to_one_launch_and_cannot_be_replayed(self):
        seed, password = b"synthetic-test-seed", "fixture password"
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            runtime = directory / "runtime"
            runtime.mkdir(mode=0o700)
            fixture = directory / "codex-vault/fixture"
            fixture.mkdir(parents=True, mode=0o700)
            auth = totp.Authenticator(fixture, b"fixture")
            totp.save(auth.path, auth.protect(seed, password.encode()))
            executable = directory / "codex"
            executable.write_text(f"#!{sys.executable}\n" + CLIENT)
            executable.chmod(0o700)
            env = dict(os.environ, XDG_CONFIG_HOME=str(directory), XDG_RUNTIME_DIR=str(runtime))
            command = [sys.executable, "-m", "vault.cli", "run", "--fixture", "--", str(executable)]
            processes = []
            try:
                for _ in range(2):
                    processes.append(subprocess.Popen(command, env=env, stdin=subprocess.PIPE,
                                                      stdout=subprocess.PIPE, bufsize=0))
                first, second = processes
                start_one, start_two = map(receive, processes)
                self.assertFalse(start_one["status"]["unlocked"])
                self.assertFalse(start_two["status"]["unlocked"])
                first_command = shlex.split(start_one["approval"]["unlock_command"])[1:]
                second_command = shlex.split(start_two["approval"]["unlock_command"])[1:]
                self.assertNotEqual(first_command, second_command)
                self.assertNotIn("url", start_one["approval"])
                first.stdin.write(b"find\n")
                locked = receive(first)
                self.assertTrue(locked["approval_required"])
                self.assertEqual(locked["unlock_command"], start_one["approval"]["unlock_command"])
                self.assertFalse(locked.get("match"))
                first.stdin.write(b"operator\n")
                self.assertFalse(receive(first)["ok"])
                nonterminal = subprocess.run(
                    [sys.executable, "-m", "vault.cli", *first_command], env=env,
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=8,
                )
                self.assertNotEqual(nonterminal.returncode, 0)
                self.assertNotIn(b"master password:", nonterminal.stderr)
                otp = totp.code_for(seed, int(time.time() // 30))
                first_command[-1] = "90"
                code, output = terminal_unlock(first_command, env, password, otp)
                self.assertEqual(code, 0, output)
                self.assertIn(b"unlocked for 90 minutes", output)
                self.assertNotIn(password.encode(), output)
                self.assertNotIn(otp.encode(), output)
                first.stdin.write(b"status\n")
                second.stdin.write(b"status\n")
                self.assertGreater(receive(first)["remaining_seconds"], 5300)
                self.assertFalse(receive(second)["unlocked"])
                first.stdin.write(b"find\n")
                self.assertEqual(receive(first)["match"]["name"], "example-dev")
                for path in runtime.glob("cv-*/broker.sock"):
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                        conn.settimeout(2)
                        conn.connect(str(path))
                        scope.send(conn, {"op": "status"})
                        self.assertFalse(scope.frame(conn)["ok"])
                code, output = terminal_unlock(second_command, env, password, otp)
                self.assertNotEqual(code, 0, output)
                self.assertIn(b"already used", output)
                first.stdin.write(b"exit\n")
                self.assertEqual(first.wait(timeout=8), 0)
                self.assertEqual(len(list(runtime.glob("cv-*/broker.sock"))), 1)
                second.stdin.write(b"lock\n")
                self.assertFalse(receive(second)["unlocked"])
            finally:
                for process in processes:
                    if process.poll() is None:
                        process.terminate()
                    process.wait(timeout=8)
                    process.stdin.close()
                    process.stdout.close()

    def test_authenticator_password_is_required_and_rate_limited(self):
        with tempfile.TemporaryDirectory() as temporary:
            seed, password = b"synthetic-test-seed", "fixture password"
            auth = totp.Authenticator(Path(temporary), b"fixture")
            totp.save(auth.path, auth.protect(seed, password.encode()))
            otp = totp.code_for(seed, int(time.time() // 30))
            for _ in range(totp.MAX_FAILURES):
                with self.assertRaisesRegex(scope.Rejected, "was not accepted"):
                    auth.verify("incorrect", otp)
            with self.assertRaisesRegex(scope.Rejected, "Too many"):
                auth.verify(password, otp)
            self.assertNotIn(password, auth.path.read_text())

    def test_enrollment_retries_an_invalid_code_with_the_same_qr(self):
        seed, now = b"synthetic-test-seed1", 4200
        code = totp.code_for(seed, now // 30)
        tty = Mock(isatty=Mock(return_value=True))
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch("vault.totp.sys", SimpleNamespace(stdin=tty, stdout=tty, stderr=tty)),
            patch("vault.totp.secrets.token_bytes", side_effect=[seed, b"\x00" * 2, b"\x00" * 16, b"\x01" * 12]),
            patch("vault.totp.time.time", return_value=now),
            patch("vault.totp.subprocess.run", return_value=SimpleNamespace(returncode=0)) as qr,
            patch("vault.desktop.local_password", side_effect=[b"", code.encode()]) as prompt,
            patch("builtins.print"),
        ):
            auth = totp.Authenticator(Path(temporary), b"fixture")
            auth.enroll(b"fixture password", "test-host")
            self.assertTrue(auth.available())
            self.assertEqual(prompt.call_count, 2)
            qr.assert_called_once()


if __name__ == "__main__":
    unittest.main()
