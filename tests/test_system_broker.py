import os
from pathlib import Path
import socket
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from vault import cli_session, scope, system_broker


class SystemBrokerTests(unittest.TestCase):
    def test_wrong_kernel_uid_is_rejected_before_password_and_totp(self):
        terminal = SimpleNamespace(isatty=lambda: True)
        streams = SimpleNamespace(stdin=terminal, stdout=terminal, stderr=terminal)
        args = SimpleNamespace(system=True, session="cv-test", minutes=30)
        with (
            patch.object(cli_session, "sys", streams),
            patch.object(scope, "foreground_terminal", return_value=True),
            patch.object(cli_session.desktop, "process_owner", return_value=None),
            patch.dict(os.environ, clear=True),
            patch.object(system_broker, "trusted_uid", return_value=os.getuid() + 1),
            patch.object(socket.socket, "connect"),
            patch.object(scope, "peer_credentials", return_value=(99, os.getuid(), os.getgid())),
            patch.object(scope, "send") as send,
            patch.object(cli_session.desktop, "local_password") as prompt,
        ):
            with self.assertRaisesRegex(scope.Rejected, "untrusted"):
                cli_session.unlock(args)
            send.assert_not_called()
            prompt.assert_not_called()

    def test_unprotected_system_directory_is_rejected(self):
        account = SimpleNamespace(pw_uid=os.getuid() + 1)
        directory = SimpleNamespace(st_uid=account.pw_uid, st_mode=0o40777)
        endpoint = SimpleNamespace(st_uid=account.pw_uid, st_mode=0o140666)
        with (
            patch.object(system_broker.pwd, "getpwnam", return_value=account),
            patch.object(Path, "lstat", side_effect=[directory, endpoint]),
        ):
            with self.assertRaisesRegex(scope.Rejected, "untrusted"):
                system_broker.trusted_uid()
