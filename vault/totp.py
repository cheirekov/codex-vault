"""Password-sealed authenticator enrollment with per-host replay protection."""

import base64
import hmac
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote, urlencode

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from fido2.utils import websafe_decode, websafe_encode

from .scope import Rejected, private_lock

ATTEMPT_SECONDS = 300
MAX_FAILURES = 5
CODE = re.compile(r"[0-9]{6}\Z")
INVALID = "Vault password or authenticator code was not accepted."


def save(path, document):
    fd, name = tempfile.mkstemp(prefix=".vault-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(document, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def code_for(seed, step):
    digest = hmac.digest(seed, step.to_bytes(8, "big"), "sha1")
    offset = digest[-1] & 15
    value = (int.from_bytes(digest[offset:offset + 4], "big") & 0x7fffffff) % 1_000_000
    return f"{value:06d}"


def matching_step(seed, code, now):
    step = int(now // 30)
    if isinstance(code, str) and CODE.fullmatch(code):
        for candidate in (step, step - 1, step + 1):
            if candidate >= 0 and hmac.compare_digest(code_for(seed, candidate), code):
                return candidate
    raise Rejected(INVALID)


class Authenticator:
    def __init__(self, home, context):
        self.path = home / "totp.json"
        self.state = home / "totp-state.json"
        self.guard = home / ".totp.lock"
        self.aad = b"codex-vault/totp/v1\0" + context

    def available(self):
        return self.path.is_file()

    def cipher(self, password, salt):
        return AESGCM(Scrypt(salt=salt, length=32, n=2**16, r=8, p=1).derive(password))

    def protect(self, seed, password):
        salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
        sealed = self.cipher(password, salt).encrypt(nonce, seed, self.aad)
        return {"version": 1, "salt": websafe_encode(salt), "nonce": websafe_encode(nonce),
                "sealed": websafe_encode(sealed)}

    def verify(self, password, code):
        if (not isinstance(password, str) or not 0 < len(password) <= 1024
                or not isinstance(code, str) or not CODE.fullmatch(code)):
            raise Rejected(INVALID)
        password = password.encode()
        with private_lock(self.guard):
            now = time.time()
            state = json.loads(self.state.read_text(encoding="utf-8")) if self.state.exists() else {}
            recent = [stamp for stamp in state.get("failures", []) if stamp > now - ATTEMPT_SECONDS]
            if len(recent) >= MAX_FAILURES:
                raise Rejected("Too many authenticator attempts. Wait five minutes or use your security key.")
            state["failures"] = [*recent, now]
            save(self.state, state)
            try:
                record = json.loads(self.path.read_text(encoding="utf-8"))
                if record["version"] != 1:
                    raise ValueError
                cipher = self.cipher(password, websafe_decode(record["salt"]))
                seed = cipher.decrypt(websafe_decode(record["nonce"]),
                                      websafe_decode(record["sealed"]), self.aad)
                step = matching_step(seed, code, now)
            except (InvalidTag, OSError, TypeError, ValueError, KeyError):
                raise Rejected(INVALID) from None
            if step <= state.get("last_step", -1):
                raise Rejected("That code was already used. Wait for the next code.")
            save(self.state, {"last_step": step, "failures": []})
        return password

    def enroll(self, password, label):
        # This output is exclusively for the user's real terminal.
        if not all(stream.isatty() for stream in (sys.stdin, sys.stdout, sys.stderr)):
            raise Rejected("Enroll the authenticator from your own interactive terminal.")
        with private_lock(self.guard):
            if self.available():
                raise Rejected("A Codex Vault authenticator is already enrolled.")
            seed = secrets.token_bytes(20)
            encoded = base64.b32encode(seed).decode()
            label = f"{label} {secrets.token_hex(2)}"
            uri = "otpauth://totp/" + quote(f"Codex Vault:{label}", safe="") + "?" + urlencode({
                "secret": encoded, "issuer": "Codex Vault", "algorithm": "SHA1",
                "digits": 6, "period": 30,
            })
            print(f"Scan this QR and select account {label} in your authenticator.", flush=True)
            print("Keep the QR out of chat and recordings.", flush=True)
            result = subprocess.run(["qrencode", "-t", "UTF8", "-m", "2"], input=uri.encode(),
                                    stderr=subprocess.DEVNULL, check=False)
            if result.returncode:
                raise Rejected("Could not show the authenticator QR.")
            from .desktop import local_password
            print("Type the six digits and press Enter. The terminal hides what you type.", flush=True)
            for attempt in range(3):
                code = local_password("New authenticator code (hidden): ").decode()
                try:
                    step = matching_step(seed, code, time.time())
                    break
                except Rejected:
                    if attempt < 2:
                        print(f"Code did not match account {label}. Use its current code and try again.",
                              file=sys.stderr)
            else:
                raise Rejected("Registration stopped after three incorrect codes. Start again with a fresh QR code.")
            save(self.state, {"last_step": step, "failures": []})
            save(self.path, self.protect(seed, password))
        print("Codex Vault authenticator enrolled.")
