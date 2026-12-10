"""Give an approved Codex child process its own AWS SDK configuration."""

import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
import tempfile

from . import cli_session, desktop, scope

TICKET = re.compile(r"[a-f0-9]{48}\Z")
CREDENTIAL_FIELDS = ("AccessKeyId", "SecretAccessKey", "SessionToken", "Expiration")


def request(op, **fields):
    from . import system_broker

    path = os.environ.get(cli_session.SOCKET_ENV)
    session = os.environ.get(cli_session.SESSION_ENV)
    if session or path == str(system_broker.ENDPOINT):
        if not session or path != str(system_broker.ENDPOINT):
            raise scope.Rejected("The system Codex Vault session is unavailable.")
        return system_broker.request(op, session=session, **fields)[0]
    return cli_session.request(path or desktop.endpoint(), op, **fields)[0]


def aws_environment(config, environment, region):
    env = cli_session.codex_environment()
    for key in list(env):
        if (key in {"AWS_SECURITY_TOKEN", "AWS_DEFAULT_PROFILE",
                    "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN", "AWS_ROLE_SESSION_NAME"}
                or key.startswith(("AWS_CONTAINER_", "AWS_ENDPOINT_URL", "AWS_CREDENTIAL_"))):
            env.pop(key)
    env.update(AWS_CONFIG_FILE=str(config), AWS_SHARED_CREDENTIALS_FILE=os.devnull,
               BOTO_CONFIG=os.devnull, AWS_PROFILE=environment, AWS_REGION=region,
               AWS_DEFAULT_REGION=region, AWS_EC2_METADATA_DISABLED="true",
               AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true")
    return env


def run(environment, command):
    environment = scope.checked_name(environment)
    if command[:1] == ["--"]:
        command = command[1:]
    if not command:
        raise scope.Rejected("Specify an AWS tool after --.")
    registration = request("aws-run-begin", environment=environment)
    ticket = registration.get("run")
    if not isinstance(ticket, str) or not TICKET.fullmatch(ticket):
        raise scope.Rejected("The Vault broker returned an invalid AWS command grant.")
    try:
        region = registration["region"]
        if not isinstance(region, str) or not scope.AWS_REGION.fullmatch(region):
            raise scope.Rejected("The Vault broker returned an invalid AWS region.")
        launcher = os.environ.get("CODEX_VAULT_COMMAND")
        helper = [launcher] if launcher else [sys.executable, "-m", "vault.cli"]
        credential_process = shlex.join([*helper, "aws-credential-process", "--run", ticket])
        with tempfile.TemporaryDirectory(prefix="cv-aws-", dir=scope.private_runtime()) as directory:
            config = Path(directory) / "config"
            fd = os.open(config, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(f"[profile {environment}]\nregion = {region}\ncredential_process = {credential_process}\n")
            status = subprocess.run(command, env=aws_environment(config, environment, region), check=False).returncode
        return status if status >= 0 else 128 - status
    finally:
        try:
            request("aws-run-end", run=ticket)
        except scope.Rejected:
            pass  # The broker also discards runs on lock or launcher exit.


def emit_credentials(ticket):
    if not stat.S_ISFIFO(os.fstat(sys.stdout.fileno()).st_mode):
        raise scope.Rejected("The Vault credential helper must be called by an AWS SDK over a pipe.")
    if not TICKET.fullmatch(ticket):
        raise scope.Rejected("Invalid Vault AWS command grant.")
    result = request("aws-run-credentials", run=ticket)
    if result.get("Version") != 1 or not all(isinstance(result.get(key), str) and result[key]
            for key in CREDENTIAL_FIELDS):
        raise scope.Rejected("The Vault broker did not return temporary AWS credentials.")
    print(json.dumps({"Version": 1, **{key: result[key] for key in CREDENTIAL_FIELDS}}, separators=(",", ":")))
    return 0
