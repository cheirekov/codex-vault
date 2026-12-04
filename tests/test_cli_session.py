import json
import os
from pathlib import Path
import selectors
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from vault import scope, totp


CLIENT = '''
import json, os, socket, sys

def call(op):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.connect(os.environ["CODEX_VAULT_CLI_SOCKET"])
        conn.sendall(json.dumps({"op": op}).encode() + b"\\n")
        with conn.makefile("rb") as reply:
            result = json.load(reply)
    assert result["ok"], "authorized subprocess was refused"
    return result["result"]

print(json.dumps({"status": call("status"), "approval": call("request-approval")}), flush=True)
for line in sys.stdin:
    if line.strip() == "exit":
        break
    print(json.dumps(call(line.strip())), flush=True)
'''


def receive(process):
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        if not selector.select(10):
            raise AssertionError("Codex subprocess did not reply")
        return json.loads(process.stdout.readline())


def post(link, route, **fields):
    url, ticket = link.split("/approve#", 1)
    request = Request(url + route, data=json.dumps({"ticket": ticket, **fields}).encode(),
                      headers={"Content-Type": "application/json", "Origin": url})
    with urlopen(request, timeout=8) as response:
        return json.load(response)["result"]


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
                first_link = start_one["approval"]["url"]
                second_link = start_two["approval"]["url"]
                self.assertNotEqual(first_link.split("/approve")[0], second_link.split("/approve")[0])
                self.assertRegex(first_link, r"^http://localhost:[0-9]+/approve#")
                details = post(first_link, "/approve/details")
                self.assertEqual(details["choices"], [30, 60, 90])
                self.assertFalse(details["security_key"])
                self.assertTrue(details["authenticator"])
                otp = totp.code_for(seed, int(time.time() // 30))
                fields = {"password": password, "code": otp, "minutes": 90}
                self.assertEqual(post(first_link, "/approve/totp", **fields)["status"], "approved")
                first.stdin.write(b"status\n")
                second.stdin.write(b"status\n")
                self.assertGreater(receive(first)["remaining_seconds"], 5300)
                self.assertFalse(receive(second)["unlocked"])
                for path in runtime.glob("cv-*/broker.sock"):
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                        conn.settimeout(2)
                        conn.connect(str(path))
                        scope.send(conn, {"op": "status"})
                        self.assertFalse(scope.frame(conn)["ok"])
                with self.assertRaises(HTTPError) as replay:
                    post(second_link, "/approve/totp", **fields)
                with replay.exception as response:
                    self.assertIn("already used", json.load(response)["error"])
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


if __name__ == "__main__":
    unittest.main()
