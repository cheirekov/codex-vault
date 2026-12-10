import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import threading
import unittest

from vault.aws_session import AwsSession, AwsSessionError


# RFC 6238 test seed. All credentials, accounts, and endpoints in these tests are synthetic.
SEED = base64.b32encode(b"12345678901234567890").decode("ascii")
LOGIN = {"username": "fake-key", "password": "fake-secret", "totp": SEED}
SERIAL = "arn:aws:iam::111111111111:mfa/example"
ROLE = "arn:aws:iam::222222222222:role/Example"
OTHER_ROLE = "arn:aws:iam::333333333333:role/Example"


class Clock:
    def __init__(self):
        self.wall = 58.0
        self.elapsed = 0.0
        self.sleeps = []

    def advance(self, seconds):
        self.wall += seconds
        self.elapsed += seconds

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.advance(seconds)


class FakeSts:
    def __init__(self, clock):
        self.clock = clock
        self.calls = []
        self.error = None
        self.landing_ttl = None
        self.role_delay = 0

    def client(self, **source):
        return FakeClient(self, source)

    def issue(self, operation, source, params, ttl):
        self.calls.append((operation, source, params))
        if self.error is not None:
            raise self.error
        if operation == "assume_role":
            self.clock.advance(self.role_delay)
        suffix = str(len(self.calls))
        return {"Credentials": {
            "AccessKeyId": "id-" + suffix,
            "SecretAccessKey": "secret-" + suffix,
            "SessionToken": "token-" + suffix,
            "Expiration": datetime.fromtimestamp(self.clock.wall + ttl, timezone.utc),
        }}


class FakeClient:
    def __init__(self, sts, source):
        self.sts = sts
        self.source = source

    def get_session_token(self, **params):
        ttl = self.sts.landing_ttl if self.sts.landing_ttl is not None else params["DurationSeconds"]
        return self.sts.issue("get_session_token", self.source, params, ttl)

    def assume_role(self, **params):
        return self.sts.issue("assume_role", self.source, params, params["DurationSeconds"])


class AwsSessionTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.sts = FakeSts(self.clock)
        self.session = AwsSession(
            sts_factory=self.sts.client, wall_clock=lambda: self.clock.wall,
            monotonic=lambda: self.clock.elapsed, sleep=self.clock.sleep,
        )

    def request(self, role=None, remaining=1800, **kwargs):
        return self.session.credentials(
            LOGIN, role_arn=role, mfa_serial=SERIAL, remaining_seconds=remaining, **kwargs,
        )

    def test_static_returns_only_version_and_key_pair(self):
        self.assertEqual(self.session.credentials(LOGIN, remaining_seconds=20), {
            "Version": 1, "AccessKeyId": "fake-key", "SecretAccessKey": "fake-secret",
        })
        self.assertEqual(self.sts.calls, [])

    def test_external_requires_a_role_and_does_not_issue_late_credentials(self):
        with self.assertRaisesRegex(AwsSessionError, "configured STS role"):
            self.session.credentials(LOGIN, remaining_seconds=1800, external=True)
        with self.assertRaisesRegex(AwsSessionError, "Too little Vault time"):
            self.request(ROLE, remaining=900, external=True)
        self.assertEqual(self.sts.calls, [])

    def test_external_reuses_a_role_only_while_aws_expiry_fits_the_window(self):
        issued = self.request(ROLE, external=True)
        self.clock.advance(30)
        self.assertEqual(self.request(ROLE, remaining=1770, external=True), issued)
        self.assertEqual(len(self.sts.calls), 2)
        with self.assertRaisesRegex(AwsSessionError, "Too little Vault time"):
            self.request(ROLE, remaining=600, external=True)
        self.assertEqual(len(self.sts.calls), 2)

    def test_landing_and_two_roles_share_mfa_and_cache_role(self):
        login = {**LOGIN, "totp": f"otpauth://totp/AWS?secret={SEED}&algorithm=SHA1&digits=6&period=30"}
        self.clock.advance(1.0)
        first = self.session.credentials(login, mfa_serial=SERIAL, remaining_seconds=1800)
        second = self.request()
        role = self.request(ROLE, region="eu-west-3")
        role["SessionToken"] = "modified-by-caller"
        self.assertEqual(self.request(ROLE, region="eu-west-3")["SessionToken"], "token-2")
        self.request(OTHER_ROLE)

        self.assertEqual(first, second)
        self.assertEqual(self.clock.sleeps, [1.0])
        mfa, jump, other = self.sts.calls
        self.assertEqual(mfa, ("get_session_token", {
            "aws_access_key_id": "fake-key", "aws_secret_access_key": "fake-secret",
            "aws_session_token": None, "region_name": "us-east-1",
        }, {"SerialNumber": SERIAL, "TokenCode": "359152", "DurationSeconds": 1799}))
        self.assertEqual(jump, ("assume_role", {
            "aws_access_key_id": "id-1", "aws_secret_access_key": "secret-1",
            "aws_session_token": "token-1", "region_name": "eu-west-3",
        }, {"RoleArn": ROLE, "RoleSessionName": "vault-codex", "DurationSeconds": 900}))
        self.assertEqual(other[1]["aws_session_token"], "token-1")

    def test_concurrent_requests_for_two_roles_issue_one_token(self):
        start = threading.Barrier(6)

        def jump(index):
            start.wait(timeout=5)
            return self.request(ROLE if index % 2 else OTHER_ROLE)["SessionToken"]

        with ThreadPoolExecutor(max_workers=6) as pool:
            tokens = list(pool.map(jump, range(6)))
        self.assertEqual(len(set(tokens)), 2)
        self.assertEqual([op for op, _, _ in self.sts.calls], [
            "get_session_token", "assume_role", "assume_role",
        ])

    def test_cache_isolation_by_source_device_role_region_and_duration(self):
        def jump(key="fake-key", device=SERIAL, region="us-east-1", duration=900):
            return self.session.credentials(
                {**LOGIN, "username": key}, role_arn=ROLE, mfa_serial=device,
                region=region, duration=duration, remaining_seconds=3600,
            )["SessionToken"]

        tokens = [jump(), jump(region="eu-west-3"), jump(duration=1200), jump(device="device-2")]
        self.clock.advance(30)
        tokens.append(jump(key="other-key"))
        self.assertEqual(len(set(tokens)), 5)
        self.assertEqual(sum(op == "get_session_token" for op, _, _ in self.sts.calls), 3)

    def test_role_refresh_reuses_landing_token(self):
        first = self.request(ROLE)
        self.clock.advance(886)
        refreshed = self.request(ROLE)
        self.assertNotEqual(first["SessionToken"], refreshed["SessionToken"])
        self.assertEqual([op for op, _, _ in self.sts.calls], [
            "get_session_token", "assume_role", "assume_role",
        ])
        self.assertEqual(self.sts.calls[-1][1]["aws_session_token"], "token-1")

    def test_short_window_uses_sts_minimum_and_caps_sdk_expiry(self):
        deadline = self.clock.wall + 40
        first = self.request(ROLE, remaining=40)
        self.assertEqual([params["DurationSeconds"] for _, _, params in self.sts.calls], [900, 900])
        self.assertEqual(datetime.fromisoformat(first["Expiration"]).timestamp(), deadline)
        self.clock.advance(10)
        shortened = self.request(ROLE, remaining=5)
        self.assertEqual(shortened["SessionToken"], first["SessionToken"])
        self.assertEqual(datetime.fromisoformat(shortened["Expiration"]).timestamp(), self.clock.wall + 5)
        self.clock.advance(5)
        with self.assertRaisesRegex(AwsSessionError, "window expired"):
            self.request(ROLE, remaining=500)
        self.assertEqual(len(self.sts.calls), 2)

    def test_expiry_during_sts_request_drops_result(self):
        self.sts.role_delay = 25
        with self.assertRaisesRegex(AwsSessionError, "window expired"):
            self.request(ROLE, remaining=20)
        with self.assertRaisesRegex(AwsSessionError, "window expired"):
            self.request(ROLE)

    def test_early_aws_landing_expiry_does_not_mint_again(self):
        self.sts.landing_ttl = 60
        self.request()
        self.clock.advance(50)
        with self.assertRaisesRegex(AwsSessionError, "MFA credentials are expiring"):
            self.request(ROLE)
        self.assertEqual(len(self.sts.calls), 1)

    def test_failed_mfa_is_sanitized_and_retries_only_with_new_code(self):
        self.sts.error = RuntimeError("sensitive request and response")
        with self.assertRaisesRegex(AwsSessionError, "^AWS STS GetSessionToken failed") as raised:
            self.request()
        self.assertIsNone(raised.exception.__context__)
        self.sts.error = None
        with self.assertRaisesRegex(AwsSessionError, "next AWS MFA code"):
            self.request()
        self.assertEqual(len(self.sts.calls), 1)
        self.clock.advance(30)
        self.request()
        self.assertEqual(len(self.sts.calls), 2)
        self.assertNotEqual(*(params["TokenCode"] for _, _, params in self.sts.calls))

    def test_jump_without_mfa_signs_with_static_pair(self):
        self.session.credentials(LOGIN, role_arn=ROLE, remaining_seconds=1800)
        [(op, source, params)] = self.sts.calls
        self.assertEqual(op, "assume_role")
        self.assertEqual(source["aws_access_key_id"], LOGIN["username"])
        self.assertIsNone(source["aws_session_token"])
        self.assertNotIn("SerialNumber", params)
        self.assertNotIn("TokenCode", params)

    def test_invalid_inputs_and_boundary_past_deadline_do_not_call_sts(self):
        for remaining in (True, float("inf"), float("nan"), "900"):
            with self.subTest(remaining=remaining), self.assertRaisesRegex(AwsSessionError, "finite number"):
                self.request(remaining=remaining)
        with self.assertRaisesRegex(AwsSessionError, "role duration"):
            self.request(ROLE, duration=899)
        with self.assertRaisesRegex(AwsSessionError, "requires a Base32 seed"):
            self.session.credentials({**LOGIN, "totp": None}, mfa_serial=SERIAL, remaining_seconds=60)
        with self.assertRaisesRegex(AwsSessionError, "before the next MFA code"):
            self.request(remaining=1)
        self.assertEqual(self.sts.calls, [])
        self.assertEqual(self.clock.sleeps, [])

    def test_close_clears_session_and_rejects_reuse(self):
        self.request(ROLE)
        self.session.close()
        with self.assertRaisesRegex(AwsSessionError, "window expired"):
            self.request(ROLE)
        self.assertEqual(len(self.sts.calls), 2)


if __name__ == "__main__":
    unittest.main()
