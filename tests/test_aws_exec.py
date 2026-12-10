import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from vault import aws_exec, desktop, scope


CREDENTIALS = {"Version": 1, "AccessKeyId": "fixture-key", "SecretAccessKey": "fixture-secret",
               "SessionToken": "fixture-token", "Expiration": "2099-01-01T00:00:00+00:00"}


class AwsExecTests(unittest.TestCase):
    def setUp(self):
        self.directory = self.enterContext(tempfile.TemporaryDirectory())
        home = Path(self.directory)
        self.broker = desktop.DesktopScope(home, "unused-bw", home, fixture=True)
        self.broker.instance = (os.getpid(), scope.process(os.getpid())[1])
        self.broker.owner = lambda pid, **_: (
            self.broker.instance if scope.descendant(pid, self.broker.instance) else None
        )
        self.broker.token = "fixture"
        self.broker.deadline = scope.boot_time() + 1800
        self.broker.approved_aws["example-dev"] = {
            "role": "arn:aws:iam::123456789012:role/Example", "region": "us-east-1",
        }
        self.credentials = self.enterContext(patch.object(self.broker, "credential", return_value=CREDENTIALS))
        self.identity = self.enterContext(patch("vault.desktop.aws_read.verify_identity"))
        path = home / "broker.sock"
        server = self.enterContext(scope.Server(str(path), desktop.DesktopHandler))
        server.scope, server.operator = self.broker, os.getuid()
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        self.env = {**os.environ, "XDG_RUNTIME_DIR": self.directory,
                    "CODEX_VAULT_CLI_SOCKET": str(path), "AWS_ACCESS_KEY_ID": "ambient-key",
                    "AWS_SECRET_ACCESS_KEY": "ambient-secret", "AWS_SESSION_TOKEN": "ambient-token",
                    "AWS_WEB_IDENTITY_TOKEN_FILE": "/some/ambient/token"}
        for key in ("CODEX_VAULT_CLI_SESSION", "CODEX_VAULT_COMMAND"):
            self.env.pop(key, None)

    def command(self, *args):
        return [sys.executable, "-m", "vault.cli", *args]

    def test_real_sdk_process_provider_and_private_config(self):
        script = """
import boto3, os, stat
from pathlib import Path
path = Path(os.environ['AWS_CONFIG_FILE'])
assert stat.S_IMODE(path.stat().st_mode) == 0o600
assert os.environ['AWS_SHARED_CREDENTIALS_FILE'] == '/dev/null'
assert 'AWS_ACCESS_KEY_ID' not in os.environ and 'AWS_WEB_IDENTITY_TOKEN_FILE' not in os.environ
assert 'fixture-secret' not in path.read_text()
creds = boto3.Session().get_credentials().get_frozen_credentials()
assert creds.access_key == 'fixture-key' and creds.token == 'fixture-token'
print(path)
"""
        result = subprocess.run(self.command("aws", "exec", "--environment", "example-dev", "--",
                                             sys.executable, "-c", script),
                                env=self.env, capture_output=True, text=True, timeout=15, check=True)
        path = Path(result.stdout.strip())
        self.assertEqual(path.parent.parent, Path(self.directory))
        self.assertFalse(path.exists())
        self.assertEqual(self.broker.aws_runs, {})
        self.credentials.assert_called_once_with("example-dev", external=True)
        self.identity.assert_called_once()

    def test_other_process_with_copied_grant_is_rejected(self):
        # A sibling of the launcher stays outside the registered process tree.
        marker = Path(self.directory) / "config-path"
        command = self.command("aws", "exec", "--environment", "example-dev", "--", sys.executable,
                               "-c", "import os,sys,time; from pathlib import Path; "
                               "Path(sys.argv[1]).write_text(os.environ['AWS_CONFIG_FILE']); time.sleep(20)",
                               str(marker))
        with subprocess.Popen(command, env=self.env, start_new_session=True) as launcher:
            try:
                for _ in range(100):
                    if marker.is_file() and (path := marker.read_text()):
                        break
                    time.sleep(0.025)
                else:
                    self.fail("AWS launcher did not create its config")
                config = Path(path).read_text()
                ticket = config.split("--run ")[1].strip()
                self.assertTrue(aws_exec.TICKET.fullmatch(ticket))
                result = subprocess.run(self.command("aws-credential-process", "--run", ticket),
                                        env=self.env, capture_output=True, text=True, timeout=5)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertIn("registered Vault command", result.stderr)
                self.credentials.assert_not_called()
            finally:
                os.killpg(launcher.pid, 15)

    def test_locked_or_static_profile_does_not_start_the_tool(self):
        self.broker.approved_aws["example-static"] = {"role": None}
        for environment, message in (("example-static", "configured STS role"),
                                     ("example-dev", "Vault is locked")):
            if environment == "example-dev":
                self.broker.close()
            result = subprocess.run(self.command("aws", "exec", "--environment", environment, "--",
                                                 sys.executable, "-c", "print('tool-started')"),
                                    env=self.env, capture_output=True, text=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            self.assertIn(message, result.stderr)
        self.credentials.assert_not_called()
