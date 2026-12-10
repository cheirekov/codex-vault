"""In-memory AWS credential provider. Own one instance per vault unlock."""

import base64
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
import hmac
import math
from numbers import Number
import os
import threading
import time
from urllib.parse import parse_qs, urlsplit


__all__ = ["AwsSession", "AwsSessionError"]

_MIN_STS_DURATION = 900
_MAX_ROLE_DURATION = 43_200
_MAX_IAM_TOKEN_DURATION = 129_600
_REFRESH_MARGIN = 15
_TOTP_PERIOD = 30
_TOTP_MARGIN = 3


class AwsSessionError(RuntimeError):
    """A credential request failed with a message safe to display."""


def _sts_client(**credentials):
    from botocore.config import Config
    from botocore.loaders import Loader
    from botocore.session import Session

    # This client uses the supplied keys even when its caller sets AWS_PROFILE.
    session = Session(session_vars={"profile": (None, None, None, None)})
    session.set_config_variable("config_file", os.devnull)
    session.set_config_variable("credentials_file", os.devnull)
    session.set_config_variable("sts_regional_endpoints", "regional")
    session.register_component("data_loader", Loader(
        extra_search_paths=[Loader.BUILTIN_DATA_PATH], include_default_search_paths=False,
    ))
    return session.create_client(
        "sts", **credentials,
        config=Config(
            ignore_configured_endpoint_urls=True,
            connect_timeout=3,
            read_timeout=5,
            retries={"total_max_attempts": 1},
        ),
    )


def _totp_key(value):
    if isinstance(value, str) and value.strip():
        try:
            if value.startswith("otpauth://"):
                uri = urlsplit(value)
                options = parse_qs(uri.query, keep_blank_values=True)
                if (
                    uri.netloc != "totp"
                    or [algorithm.upper() for algorithm in options.get("algorithm", ["SHA1"])] != ["SHA1"]
                    or options.get("digits", ["6"]) != ["6"]
                    or options.get("period", ["30"]) != ["30"]
                ):
                    raise ValueError
                value, = options["secret"]
            seed = "".join(value.split()).upper().rstrip("=")
            key = base64.b32decode(seed + "=" * (-len(seed) % 8))
            if key:
                return key
        except (ValueError, KeyError):
            pass
    raise AwsSessionError("AWS MFA requires a Base32 seed or a six-digit SHA1 TOTP URI with a 30-second period.")


@dataclass(frozen=True, repr=False)
class _Temporary:
    credentials: dict
    expires_at: float
    monotonic_expiry: float


class AwsSession:
    """Reuse temporary credentials within one trusted caller's unlock window.

    Supply the current remaining vault time on every call. The first call
    fixes the latest deadline and later calls can only shorten it. Call close()
    on lock and create a fresh instance on unlock. Close is serialized with
    requests and cannot revoke credentials already delivered to an SDK.

    The optional sts_factory accepts botocore client credential kwargs.
    """

    def __init__(
        self, *, sts_factory=_sts_client, wall_clock=time.time,
        monotonic=time.monotonic, sleep=time.sleep,
    ):
        self._sts_factory = sts_factory
        self._wall_clock = wall_clock
        self._monotonic = monotonic
        self._sleep = sleep
        self._lock = threading.Lock()
        self._deadline = math.inf
        self._landing = {}
        self._roles = {}
        self._last_mfa_step = {}

    def close(self):
        """Discard the cached material and permanently close this instance."""
        with self._lock:
            self._clear()

    def _clear(self):
        self._deadline = -math.inf
        self._landing.clear()
        self._roles.clear()
        self._last_mfa_step.clear()

    def _remaining(self):
        remaining = self._deadline - self._monotonic()
        if remaining <= 0:
            self._clear()
            raise AwsSessionError("AWS vault window expired. Unlock the vault to start a new session.")
        return remaining

    def credentials(
        self, login, *, role_arn=None, mfa_serial=None, region=None,
        duration=900, remaining_seconds, external=False,
    ):
        """Return a version 1 credential_process dictionary for a Vault login.

        username/password hold the IAM access key pair. A supplied mfa_serial
        also requires login["totp"]. Duration is the requested role lifetime.
        For a landing session the duration instead follows the unlock window.
        """
        if not isinstance(remaining_seconds, Number) or isinstance(remaining_seconds, (bool, complex)):
            raise AwsSessionError("AWS vault window must be a finite number of seconds.")
        try:
            seconds = float(remaining_seconds)
        except (ValueError, OverflowError):
            seconds = math.inf
        if not math.isfinite(seconds):
            raise AwsSessionError("AWS vault window must be a finite number of seconds.")
        deadline = self._monotonic() + seconds
        with self._lock:
            self._deadline = min(self._deadline, deadline)
            self._remaining()
            return self._credentials(login, role_arn, mfa_serial, region, duration, external)

    def _credentials(self, login, role_arn, mfa_serial, region, duration, external):
        if external and not role_arn:
            raise AwsSessionError("External AWS tools require a configured STS role.")
        if not isinstance(login, Mapping):
            raise AwsSessionError("AWS vault login requires an access key and secret key.")
        key, secret = login.get("username"), login.get("password")
        if not all(isinstance(value, str) and value.strip() for value in (key, secret)):
            raise AwsSessionError("AWS vault login requires an access key and secret key.")
        for value in (role_arn, mfa_serial, region):
            if value is not None and (not isinstance(value, str) or not value.strip()):
                raise AwsSessionError("Invalid AWS role, MFA device, or region.")
        if role_arn is not None and (
            type(duration) is not int or not _MIN_STS_DURATION <= duration <= _MAX_ROLE_DURATION
        ):
            raise AwsSessionError("AWS role duration must be an integer from 900 to 43200 seconds.")
        source = {"AccessKeyId": key, "SecretAccessKey": secret}
        if role_arn is None and mfa_serial is None:
            return {"Version": 1, **source}

        region = region or "us-east-1"
        identity = (key, mfa_serial)
        totp_key = _totp_key(login.get("totp")) if mfa_serial is not None else None
        role_key = (identity, role_arn, region, duration)
        if role_arn is not None:
            cached_role = self._roles.get(role_key)
            if cached_role is not None and self._aws_remaining(cached_role) > _REFRESH_MARGIN:
                if not external or cached_role.monotonic_expiry <= self._deadline:
                    return self._output(cached_role)
            self._roles.pop(role_key, None)

        if external and self._remaining() < _MIN_STS_DURATION + _REFRESH_MARGIN:
            raise AwsSessionError("Too little Vault time remains for a new STS role session. Renew the Vault window.")
        if totp_key is not None:
            landing = self._landing_session(identity, source, region, totp_key)
            if role_arn is None:
                return self._output(landing)
            source = landing.credentials

        client = self._client(source, region)
        remaining = self._remaining()
        if external and remaining < _MIN_STS_DURATION + _REFRESH_MARGIN:
            raise AwsSessionError("Too little Vault time remains for a new STS role session. Renew the Vault window.")
        limit = math.floor(remaining - _REFRESH_MARGIN) if external else math.ceil(remaining)
        seconds = max(_MIN_STS_DURATION, min(duration, limit))
        role = self._issue(
            "AssumeRole", client.assume_role, RoleArn=role_arn,
            RoleSessionName="vault-codex", DurationSeconds=seconds,
        )
        if external and role.monotonic_expiry > self._deadline:
            raise AwsSessionError("The issued AWS session exceeds the Vault window. Renew the Vault window.")
        result = self._output(role)
        self._roles[role_key] = role
        return result

    def _landing_session(self, identity, source, region, totp_key):
        if identity in self._landing:
            cached = self._landing[identity]
            if cached is not None and self._aws_remaining(cached) > _REFRESH_MARGIN:
                return cached
            self._landing[identity] = None
            raise AwsSessionError("AWS MFA credentials are expiring. Unlock the vault to start a new session.")

        client = self._client(source, region)
        serial = identity[1]
        now = self._wall_clock()
        until_next_step = _TOTP_PERIOD - now % _TOTP_PERIOD
        if until_next_step <= _TOTP_MARGIN:
            if self._remaining() <= until_next_step:
                raise AwsSessionError("AWS vault window ends before the next MFA code.")
            self._sleep(until_next_step)
            now = self._wall_clock()
        seconds = min(_MAX_IAM_TOKEN_DURATION, max(_MIN_STS_DURATION, math.ceil(self._remaining())))
        step = int(now // _TOTP_PERIOD)
        if step <= self._last_mfa_step.get(serial, -1) or _TOTP_PERIOD - now % _TOTP_PERIOD <= _TOTP_MARGIN:
            raise AwsSessionError("Wait for the next AWS MFA code before retrying.")
        digest = hmac.digest(totp_key, step.to_bytes(8, "big"), "sha1")
        offset = digest[-1] & 15
        code = (int.from_bytes(digest[offset:offset + 4], "big") & 0x7FFFFFFF) % 1_000_000
        # A failed request may still have consumed the code on the server.
        self._last_mfa_step[serial] = step
        landing = self._issue(
            "GetSessionToken", client.get_session_token, DurationSeconds=seconds,
            SerialNumber=serial, TokenCode=f"{code:06d}",
        )
        self._remaining()
        if self._aws_remaining(landing) <= _REFRESH_MARGIN:
            self._landing[identity] = None
            raise AwsSessionError("AWS STS returned credentials too close to expiration.")
        self._landing[identity] = landing
        return landing

    def _client(self, source, region):
        try:
            return self._sts_factory(
                aws_access_key_id=source["AccessKeyId"],
                aws_secret_access_key=source["SecretAccessKey"],
                aws_session_token=source.get("SessionToken"),
                region_name=region,
            )
        except Exception:
            pass
        raise AwsSessionError("Could not initialize AWS STS.")

    def _issue(self, operation, send, **params):
        try:
            response = send(**params)["Credentials"]
            expires = response["Expiration"]
            if not isinstance(expires, datetime) or expires.utcoffset() is None:
                raise ValueError
            expires_at = expires.timestamp()
            values = {key: response[key] for key in ("AccessKeyId", "SecretAccessKey", "SessionToken")}
            if not all(isinstance(value, str) and value.strip() for value in values.values()):
                raise ValueError
        except Exception:
            pass
        else:
            return _Temporary(values, expires_at, self._monotonic() + (expires_at - self._wall_clock()))
        raise AwsSessionError(f"AWS STS {operation} failed or returned invalid credentials.")

    def _aws_remaining(self, cached):
        return min(cached.expires_at - self._wall_clock(), cached.monotonic_expiry - self._monotonic())

    def _output(self, cached):
        now = self._wall_clock()
        remaining = self._remaining()
        aws_remaining = self._aws_remaining(cached)
        if aws_remaining <= _REFRESH_MARGIN:
            raise AwsSessionError("AWS STS returned credentials too close to expiration.")
        expiration = datetime.fromtimestamp(
            min(cached.expires_at, now + min(remaining, aws_remaining)), timezone.utc,
        )
        return {"Version": 1, **cached.credentials, "Expiration": expiration.isoformat()}
