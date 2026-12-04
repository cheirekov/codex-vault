from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from vault import scope

try:
    from vault.desktop import DesktopScope, codex_server_command, mobile_config
    from vault.desktop_auth import APPROVAL_TTL, Approval
except ImportError:
    DesktopScope = None


@unittest.skipIf(DesktopScope is None, "Desktop test requires the packaged WebAuthn dependencies")
class DesktopWindowTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        home = Path(temp.name)
        self.desktop = DesktopScope(home, "fake-bw", home, fixture=True)
        self.desktop.approval = Approval(home / "security-key.json", unlock=self.desktop.open)
        self.first = (1000, 10)
        self.second = (1100, 11)
        owners = {1000: self.first, 1001: self.first, 1002: self.first, 1100: self.second, 1101: self.second}
        owner = patch("vault.desktop.process_owner", side_effect=owners.get)
        owner.start()
        self.addCleanup(owner.stop)
        alive = patch("vault.desktop.desktop_instances", return_value={self.first, self.second})
        alive.start()
        self.addCleanup(alive.stop)

    def call(self, pid, op, **args):
        return self.desktop.dispatch({"op": op, **args}, pid)

    def open(self):
        self.desktop.open({"root": self.first}, b"fixture")

    def test_one_window_for_every_caller_in_the_same_desktop_instance(self):
        self.assertFalse(self.call(1001, "status")["unlocked"])
        self.open()
        self.assertTrue(self.call(1002, "status")["unlocked"])
        self.assertEqual(self.call(1001, "find", kind="aws", query="example prod")["match"]["name"], "example-prod")
        choices = self.call(1002, "find", kind="aws", query="example")
        self.assertTrue(choices["needs_confirmation"])
        self.assertEqual({row["name"] for row in choices["choices"]}, {"example-dev", "example-prod"})
        self.assertTrue(self.call(1001, "ssh-status", host="example-host", unit="apache2.service")["active"])

    def test_outside_process_other_instance_and_untyped_operations_are_rejected(self):
        self.open()
        self.assertFalse(self.call(1101, "status")["unlocked"])
        other = self.call(1101, "find", kind="aws", query="example")
        self.assertTrue(other["approval_required"])
        self.assertNotIn("choices", other)
        with self.assertRaisesRegex(scope.Rejected, "only to"):
            self.call(os.getpid(), "status")
        with self.assertRaisesRegex(scope.Rejected, "Unsupported"):
            self.call(1001, "credential", profile="example-dev")
        with self.assertRaisesRegex(scope.Rejected, "valid systemd service"):
            self.call(1001, "ssh-status", host="example-host", unit="apache2; command")

    def test_lock_and_deadline_clear_the_desktop_window(self):
        self.open()
        ticket = self.call(1001, "request-approval")["url"].split("#", 1)[1]
        self.call(1001, "lock")
        self.assertIsNone(self.desktop.token)
        with self.assertRaisesRegex(scope.Rejected, "expired"):
            self.desktop.approval.handle("/approve/details", {"ticket": ticket})
        self.open()
        self.desktop.deadline = 1
        self.assertFalse(self.call(1001, "status")["unlocked"])
        self.assertIsNone(self.desktop.token)
        self.assertEqual(self.desktop.approved_ssh, {})

    def test_terminal_can_request_approval_and_lock_but_cannot_read(self):
        with patch("vault.desktop.current_desktop", return_value=self.first):
            request = self.call(os.getpid(), "terminal-approval")
            self.assertTrue(request["url"].startswith("http://localhost:48655/approve#"))
            self.assertFalse(self.call(os.getpid(), "terminal-status")["unlocked"])
            self.open()
            self.assertTrue(self.call(os.getpid(), "terminal-status")["unlocked"])
            with self.assertRaisesRegex(scope.Rejected, "only to"):
                self.call(os.getpid(), "aws-read", request={"environment": "example-dev"})
            self.assertFalse(self.call(os.getpid(), "terminal-lock")["unlocked"])

    def test_locked_codex_task_returns_the_approval_link_before_access(self):
        with patch.object(self.desktop, "aws_read", side_effect=AssertionError("AWS read while locked")):
            request = self.call(1001, "aws-read", request={"environment": "example-dev"})
        self.assertTrue(request["approval_required"])
        self.assertFalse(request["unlocked"])
        self.assertEqual(request["url"], self.call(1002, "request-approval")["url"])

    def test_mobile_link_has_the_same_ticket_and_window_stays_with_its_desktop(self):
        mobile = Approval(None, origin="https://approval.example.org:48654",
                          shared=self.desktop.approval, unlock=self.desktop.open)
        self.desktop.mobile_approval = mobile
        links = self.call(1001, "request-approval")
        self.assertEqual(links["url"].split("#")[1], links["mobile_url"].split("#")[1])
        self.assertTrue(links["mobile_url"].startswith("https://approval.example.org:48654/approve#"))
        with patch("vault.scope.boot_time", return_value=100):
            self.desktop.open({"root": self.first, "minutes": 60}, b"fixture")
            self.assertEqual(self.call(1002, "status")["remaining_seconds"], 3600)
            self.assertFalse(self.call(1101, "status")["unlocked"])

    def test_codex_server_command_handles_desktop_config_prefix(self):
        self.assertTrue(codex_server_command([b"codex", b"-c", b"key=true", b"app-server"]))
        self.assertTrue(codex_server_command([b"codex", b"exec-server"]))
        self.assertFalse(codex_server_command([b"codex", b"mcp", b"app-server"]))
        self.assertFalse(codex_server_command([b"codex", b"--config", b"app-server"]))

    def test_unfiled_aws_policy_is_limited_to_named_personal_login(self):
        self.desktop.policy = {"collections": [], "unfiled_aws": ["aws-example-unfiled"]}
        item = {"name": "aws-example-unfiled", "type": 1, "folderId": None}
        self.assertTrue(self.desktop.eligible(item, "aws", set()))
        self.assertFalse(self.desktop.eligible({**item, "name": "aws-other"}, "aws", set()))
        self.assertFalse(self.desktop.eligible({**item, "organizationId": "other"}, "aws", set()))
        self.assertFalse(self.desktop.eligible({**item, "reprompt": 1}, "aws", set()))


@unittest.skipIf(DesktopScope is None, "Desktop test requires the packaged WebAuthn dependencies")
class ApprovalResultTests(unittest.TestCase):
    def setUp(self):
        self.unlock = Mock()
        self.approval = Approval(Path("unused-security-key.json"), unlock=self.unlock)
        self.instance = {"root": (1000, 10), "label": "Codex test"}
        self.ticket = self.approval.request(self.instance).split("#", 1)[1]
        self.cancelled = self.approval.requests[self.ticket]["cancelled"]
        self.enterContext(patch("vault.desktop_auth.AttestedCredentialData"))
        self.enterContext(patch.object(self.approval, "record", return_value={
            "version": 1, "credential": "", "salt": "", "nonce": "", "sealed": "",
        }))
        self.enterContext(patch.object(self.approval, "assertion", return_value=({}, "challenge")))
        verify = self.enterContext(patch.object(self.approval, "verify"))
        verify.return_value.decrypt.return_value = b"fixture"

    def call(self, action, **data):
        return self.approval.handle(f"/approve/{action}", {"ticket": self.ticket, "credential": {}, **data})

    def test_slow_unlock_leaves_a_short_lived_read_only_result(self):
        entered = threading.Event()
        release = threading.Event()

        def unlock(instance, password):
            entered.set()
            if not release.wait(5):
                raise TimeoutError("Test did not release the unlock")

        self.unlock.side_effect = unlock
        self.assertEqual(self.call("details")["status"], "pending")
        self.call("start")
        with ThreadPoolExecutor(max_workers=1) as pool:
            result = pool.submit(self.call, "finish")
            try:
                self.assertTrue(entered.wait(5))
                self.assertEqual(self.call("details"), {"status": "processing"})
                self.assertEqual(self.approval.request(self.instance).split("#", 1)[1], self.ticket)
                with self.assertRaisesRegex(scope.Rejected, "already been used"):
                    self.call("finish")
            finally:
                release.set()
            self.assertEqual(result.result(timeout=5), {"status": "approved"})
        self.assertEqual(self.call("details"), {"status": "approved"})
        with self.assertRaisesRegex(scope.Rejected, "already been used"):
            self.call("start")
        self.assertNotEqual(self.approval.request(self.instance).split("#", 1)[1], self.ticket)
        self.unlock.assert_called_once_with({**self.instance, "minutes": 30, "cancelled": self.cancelled},
                                            b"fixture")
        with patch("vault.desktop_auth.boot_time", return_value=scope.boot_time() + APPROVAL_TTL + 1):
            with self.assertRaisesRegex(scope.Rejected, "expired"):
                self.call("details")

    def test_failed_unlock_reports_failure_and_consumes_the_link(self):
        self.unlock.side_effect = scope.Rejected("Fixture unlock failed.")
        self.call("start")
        with self.assertRaisesRegex(scope.Rejected, "Fixture unlock failed"):
            self.call("finish")
        self.assertEqual(self.call("details"), {"status": "failed"})
        with self.assertRaisesRegex(scope.Rejected, "already been used"):
            self.call("finish")
        self.unlock.assert_called_once()

    def test_duration_is_validated_and_the_challenge_is_bound_to_its_origin(self):
        mobile = Approval(None, origin="https://approval.example.org:48654",
                          shared=self.approval, unlock=self.unlock)
        for value in (True, "60", 60.0, 61):
            with self.subTest(value=value), self.assertRaisesRegex(scope.Rejected, "supported"):
                self.call("start", minutes=value)
        self.call("start", minutes=60)
        with self.assertRaisesRegex(scope.Rejected, "fresh approval"):
            mobile.handle("/approve/finish", {"ticket": self.ticket, "credential": {}})
        self.assertEqual(self.call("finish", minutes=15), {"status": "approved"})
        self.unlock.assert_called_once_with({**self.instance, "minutes": 60, "cancelled": self.cancelled},
                                            b"fixture")
        self.assertEqual(mobile.handle("/approve/details", {"ticket": self.ticket}), {"status": "approved"})

    def test_mobile_transport_requires_private_network_tls_and_explicit_origin(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            key = path / "tls.key"
            key.touch(mode=0o600)
            config = {
                "origin": "https://approval.example.org:48654", "bind": "192.168.10.10",
                "allowed_networks": ["192.168.10.0/24"],
                "certificate": str(path / "tls.crt"), "private_key": str(key),
            }
            settings = path / "mobile.json"
            settings.write_text(json.dumps(config))
            self.assertEqual(mobile_config(path)[0], config["origin"])
            for overrides in ({"bind": "0.0.0.0"}, {"allowed_networks": ["0.0.0.0/0"]},
                              {"origin": "http://approval.example.org:48654"},
                              {"origin": "https://approval.example.org:48654/"}):
                settings.write_text(json.dumps({**config, **overrides}))
                with self.subTest(overrides=overrides), self.assertRaises(scope.Rejected):
                    mobile_config(path)

    def test_lock_cancels_an_approval_already_processing(self):
        desktop = DesktopScope(Path("."), "fake-bw", Path("."), fixture=True)
        self.call("start")

        def lock_before_open(instance, password):
            self.approval.cancel(instance["root"])
            desktop.open(instance, password)

        self.unlock.side_effect = lock_before_open
        with self.assertRaisesRegex(scope.Rejected, "cancelled"):
            self.call("finish")
        self.assertIsNone(desktop.token)
        with self.assertRaisesRegex(scope.Rejected, "expired"):
            self.call("details")


if __name__ == "__main__":
    unittest.main()
