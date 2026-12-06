import http.client
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from vault import aws_read, scope
from vault.desktop import DesktopScope, envelope_context, server_url
from vault.desktop_auth import Approval, ApprovalServer
from vault.setup import SetupHandler
from vault.ssh_scope import ssh_target


class FirstRunTests(unittest.TestCase):
    def test_strict_server_origin(self):
        self.assertEqual(server_url("https://vault.example.org:8443/"), "https://vault.example.org:8443")
        for value in ("http://vault.example.org", "https://user@vault.example.org", "https://vault.example.org/path",
                      "https://vault.example.org?x=1", "https://vault.example.org#x", "https://vault.example.org:0",
                      "https://vault.example.org\\@other.example.org", "https://127.0.0.1",
                      "https://vault.example.org////", "https://vault.example.org\n"):
            with self.subTest(value=value), self.assertRaises(scope.Rejected):
                server_url(value)

    def test_setup_only_accepts_same_origin_one_time_submission(self):
        with ApprovalServer(("127.0.0.1", 0), SetupHandler) as server:
            server.host = f"localhost:{server.server_port}"
            server.ticket = "synthetic-ticket"
            server.guard = threading.Lock()
            server.completed = threading.Event()
            server.origin = None
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=2)
            try:
                conn.request("GET", "/connect", headers={"Host": server.host})
                page = conn.getresponse()
                self.assertEqual(page.status, 200)
                self.assertIn(b"Self-hosted Vaultwarden", page.read())
                for origin, ticket, expected in (
                    ("https://other.example.org", server.ticket, 400),
                    (f"http://{server.host}", "incorrect-ticket", 400),
                    (f"http://{server.host}", server.ticket, 200),
                    (f"http://{server.host}", server.ticket, 400),
                ):
                    conn.request("POST", "/connect", json.dumps({
                        "ticket": ticket, "server": "https://vault.example.org",
                    }), {"Origin": origin, "Host": server.host, "Content-Type": "application/json"})
                    response = conn.getresponse()
                    self.assertEqual(response.status, expected)
                    response.read()
                self.assertTrue(server.completed.wait(1))
                self.assertEqual(server.origin, "https://vault.example.org")
            finally:
                conn.close()
                server.shutdown()
                thread.join()

    def test_sealed_password_is_bound_to_both_server_and_account(self):
        policy = {"server": "https://vault.example.org", "account_id": "test-account"}
        cipher = AESGCM(AESGCM.generate_key(bit_length=256))
        nonce = b"0" * 12
        aad = Approval(None, context=envelope_context(policy)).aad
        sealed = cipher.encrypt(nonce, b"fixture", aad)
        self.assertEqual(cipher.decrypt(nonce, sealed, aad), b"fixture")
        for overrides in ({"server": "https://other.example.org"}, {"account_id": "other-account"}):
            context = envelope_context({**policy, **overrides})
            with self.assertRaises(InvalidTag):
                cipher.decrypt(nonce, sealed, Approval(None, context=context).aad)


class AwsReadTests(unittest.TestCase):
    route = {"account_id": "123456789012", "region": "us-east-1",
             "principal_arn": "arn:aws:iam::123456789012:role/team/Audit"}
    request = {"environment": "example", "service": "s3", "operation": "get_bucket_lifecycle_configuration",
               "parameters": {"Bucket": "synthetic-bucket"}, "limit": 10, "max_pages": 2}

    def test_rejects_mismatched_caller_role_and_account(self):
        with patch("vault.aws_read.client") as client:
            sts = client.return_value
            sts.get_caller_identity.return_value = {
                "Account": "123456789012", "Arn": "arn:aws:sts::123456789012:assumed-role/Audit/fixture",
            }
            self.assertEqual(aws_read.verify_identity(self.route, {})["account_id"], "123456789012")
            for identity in (
                {"Account": "123456789012", "Arn": "arn:aws:sts::123456789012:assumed-role/Admin/fixture"},
                {"Account": "123456789013", "Arn": "arn:aws:sts::123456789013:assumed-role/Audit/fixture"},
            ):
                sts.get_caller_identity.return_value = identity
                with self.assertRaisesRegex(scope.Rejected, "differs"):
                    aws_read.verify_identity(self.route, {})

    def test_desktop_rejects_write_before_requesting_credentials(self):
        desktop = DesktopScope(Path("."), "fake-bw", Path("."), fixture=True)
        desktop.fixture = False
        desktop.bind_aws = Mock(side_effect=AssertionError("attempted credential access"))
        with self.assertRaisesRegex(scope.Rejected, "not enabled in the Vault read policy"):
            desktop.aws_read({**self.request, "operation": "put_bucket_lifecycle_configuration"})
        desktop.bind_aws.assert_not_called()

    def test_s3_request_is_bound_to_account_and_metadata_is_removed(self):
        with patch("vault.aws_read.client") as client:
            sdk = client.return_value
            sdk.can_paginate.return_value = False
            operation = sdk.get_bucket_lifecycle_configuration
            operation.return_value = {"Rules": [], "ResponseMetadata": {"RequestId": "fixture"}}
            result = aws_read.read(self.route, {}, self.request, {"account_id": self.route["account_id"]}, lambda: 10)
            operation.assert_called_once_with(Bucket="synthetic-bucket", ExpectedBucketOwner="123456789012")
            self.assertEqual(result["pages"], [{"Rules": []}])

    def test_s3_version_paging_counts_delete_markers_and_preserves_service_cursors(self):
        request = {**self.request, "operation": "list_object_versions",
                   "limit": 3, "parameters": {"Bucket": "synthetic-bucket", "MaxKeys": 2}}
        aws_read.validate_request(request)
        with patch("vault.aws_read.client") as client:
            operation = client.return_value.list_object_versions
            operation.side_effect = [
                {"Versions": [{"Key": "a"}], "DeleteMarkers": [{"Key": "b"}],
                 "IsTruncated": True, "NextKeyMarker": "b", "NextVersionIdMarker": "first"},
                {"DeleteMarkers": [{"Key": "c"}], "IsTruncated": True,
                 "NextKeyMarker": "c", "NextVersionIdMarker": "second"},
            ]
            result = aws_read.read(self.route, {}, request, {}, lambda: 10)
            self.assertEqual(operation.call_count, 2)
            self.assertEqual(operation.call_args_list[0].kwargs,
                             {"Bucket": "synthetic-bucket", "ExpectedBucketOwner": "123456789012", "MaxKeys": 2})
            self.assertEqual(operation.call_args_list[1].kwargs,
                             {"Bucket": "synthetic-bucket", "ExpectedBucketOwner": "123456789012", "MaxKeys": 1,
                              "KeyMarker": "b", "VersionIdMarker": "first"})
            self.assertTrue(result["truncated"])
            self.assertEqual(result["pages"][-1]["NextVersionIdMarker"], "second")


class SshTargetTests(unittest.TestCase):
    def test_target_comes_from_validated_note_fields_without_running_ssh(self):
        with tempfile.TemporaryDirectory() as temporary, patch("vault.ssh_scope.Path.home") as home:
            home.return_value = Path(temporary)
            known_hosts = home.return_value / ".ssh/known_hosts"
            known_hosts.parent.mkdir()
            known_hosts.touch()
            entry = {"fields": [
                {"name": "hostname", "value": "host.example.org"},
                {"name": "username", "value": "operator"},
                {"name": "port", "value": "2222"},
            ]}
            lookup, hosts, options = ssh_target(entry)
            self.assertEqual(lookup, "[host.example.org]:2222")
            self.assertIn(str(known_hosts), hosts)
            self.assertEqual(options["User"], "operator")
            entry["fields"][0]["value"] = "host.example.org\nProxyCommand other"
            with self.assertRaisesRegex(scope.Rejected, "hostname"):
                ssh_target(entry)


if __name__ == "__main__":
    unittest.main()
