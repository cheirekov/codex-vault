"""Install the pinned system broker and import the operator's CLI state."""

import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile
import time

from . import desktop, relay, scope, system_broker

UNIT = "codex-vault-broker.service"
SYSTEM_PATH = "/usr/sbin:/usr/bin:/run/current-system/sw/bin"
STATE_FILES = ("policy.json", "aws.json", "totp.json", "totp-state.json", "bw/data.json")

# Open the operator's files after dropping privilege, with size and type checks.
READ_FILE = """
import os, stat, sys
try:
    fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
except FileNotFoundError:
    sys.exit(3)
with os.fdopen(fd, 'rb') as stream:
    if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
        sys.exit(1)
    data = stream.read(64 * 1024 * 1024 + 1)
    if len(data) > 64 * 1024 * 1024:
        sys.exit(1)
    sys.stdout.buffer.write(data)
"""
READ_ROUTES = """
import json, sys
from vault.scope import aws_profiles
sys.stdout.write(json.dumps(aws_profiles(sys.argv[1])))
"""

INSTALL_RELAY = """
import json, sys
from pathlib import Path
from vault.totp import save
save(Path(sys.argv[1]), json.load(sys.stdin))
"""


def system_call(executable, *args):
    command = shutil.which(executable, path=SYSTEM_PATH)
    if command is None:
        raise scope.Rejected(f"{executable} is required to install the system Vault broker.")
    subprocess.run([command, *map(str, args)], check=True)


def read_as(operator, script, path, *, optional=False):
    result = subprocess.run([sys.executable, "-c", script, str(path)],
                            env={"PYTHONPATH": os.environ["PYTHONPATH"]},
                            user=operator.pw_uid, group=operator.pw_gid, extra_groups=[],
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
    if result.returncode == 0:
        return result.stdout
    if result.returncode == 3 and optional:
        return None
    raise scope.Rejected(f"Could not import {path.name}. Check the existing CLI setup.")


def owned_file(path, data, owner):
    with path.open("xb") as handle:
        handle.write(data)
        os.fchown(handle.fileno(), owner.pw_uid, owner.pw_gid)


def private_directory(path, owner):
    path.mkdir(mode=0o700, exist_ok=True)
    path.chmod(0o700)
    os.chown(path, owner.pw_uid, owner.pw_gid)


def import_state(operator, config, owner):
    root = system_broker.STATE
    private_directory(root, owner)
    if (root / "production").exists():
        return
    home = Path(operator.pw_dir)
    with tempfile.TemporaryDirectory(prefix=".codex-vault-import-", dir=root.parent) as temporary:
        stage = Path(temporary) / "production"
        private_directory(stage, owner)
        private_directory(stage / "bw", owner)
        for name in STATE_FILES:
            data = read_as(operator, READ_FILE, config / name, optional=name == "aws.json")
            if data is not None:
                owned_file(stage / name, data, owner)
        routes = read_as(operator, READ_ROUTES, home / ".aws/config")
        owned_file(stage / "profiles.json", routes, owner)
        ssh = stage / ".ssh"
        private_directory(ssh, owner)
        for name in ("known_hosts", "known_hosts2"):
            data = read_as(operator, READ_FILE, home / ".ssh" / name, optional=True)
            if data is not None:
                owned_file(ssh / name, data, owner)
        stage.rename(root / "production")


def write_unit(path, content):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        temporary = Path(handle.name)
        try:
            handle.write(content.encode())
            handle.flush()
            temporary.chmod(0o644)
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def link(path, target):
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    if path.is_symlink() and path.readlink() == target:
        return
    if path.exists() and not path.is_symlink():
        raise scope.Rejected(f"Cannot replace the existing file at {path}.")
    temporary = path.with_name(path.name + ".new")
    temporary.symlink_to(target)
    temporary.replace(path)


def install(args):
    if os.getuid() != 0:
        raise scope.Rejected("Run system-install from your administrator terminal using sudo.")
    try:
        operator = pwd.getpwnam(args.operator)
    except KeyError:
        raise scope.Rejected("The specified Linux operator account does not exist.") from None
    if operator.pw_uid < 1000:
        raise scope.Rejected("Select the regular Linux account that runs Codex CLI.")
    command = Path(os.environ["CODEX_VAULT_COMMAND"])
    package = command.parent.parent
    if package.parent != Path("/nix/store") or package.stat().st_uid != 0 or package.stat().st_mode & 0o022:
        raise scope.Rejected("Use the pinned package built in the root-owned Nix store.")
    config = args.config or Path(operator.pw_dir) / ".config/codex-vault/production"
    os.umask(0o077)
    system_call("systemd-sysusers", package / "share/sysusers.d/codex-vault-broker.conf")
    owner = pwd.getpwnam(system_broker.ACCOUNT)
    import_state(operator, config, owner)
    if args.relay_config is not None:
        content = read_as(operator, READ_FILE, args.relay_config)
        document = json.loads(content)
        if not isinstance(document, dict) or set(document) != {"origin", "token"} or not relay.TOKEN.fullmatch(document["token"]):
            raise scope.Rejected("Invalid mobile approval registration.")
        desktop.server_url(document["origin"])
        subprocess.run([sys.executable, "-c", INSTALL_RELAY, str(system_broker.STATE / "production/relay.json")],
                       env={"PYTHONPATH": os.environ["PYTHONPATH"]}, input=content, capture_output=True,
                       user=owner.pw_uid, group=owner.pw_gid, extra_groups=[], timeout=20, check=True)
    os.umask(0o022)
    unit_dir = Path("/usr/local/lib/systemd/system" if Path("/etc/NIXOS").exists()
                    else "/etc/systemd/system")
    unit_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    unit = (package / "share/systemd/system" / UNIT).read_text()
    link(Path("/nix/var/nix/gcroots/codex-vault-broker"), package)
    write_unit(unit_dir / UNIT, unit.replace("@operator@", str(operator.pw_uid)))
    link(unit_dir / "multi-user.target.wants" / UNIT, unit_dir / UNIT)
    link(Path(system_broker.COMMAND), package / "bin/codex-vault-system")
    system_call("systemctl", "daemon-reload")
    system_call("systemctl", "restart", UNIT)
    for _ in range(50):
        if system_broker.ENDPOINT.is_socket():
            return 0
        time.sleep(0.1)
    raise scope.Rejected("The system broker did not open its socket. Check the system service status.")
