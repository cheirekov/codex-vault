"""Use a private HTTPS relay to carry one approval to its originating broker."""

import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import threading
from urllib import error, request

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fido2.utils import websafe_decode, websafe_encode

from .desktop_auth import APPROVAL_TTL, WINDOW_MINUTES
from .scope import Rejected, boot_time

TOKEN = re.compile(r"[A-Za-z0-9_-]{43}\Z")
JWE_ALGORITHM = {"alg": "RSA-OAEP-256", "enc": "A256GCM"}
MOBILE_UNAVAILABLE = "Mobile approval is unavailable. Use the local approval method or try again."


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def decode_approval(private, ticket, fingerprint, text):
    """Decrypt compact JWE as defined by RFC 7516 and 7518."""
    header, wrapped, nonce, ciphertext, tag = text.split(".")
    protected = {**JWE_ALGORITHM, "kid": fingerprint, "request": ticket}
    if json.loads(websafe_decode(header)) != protected:
        raise ValueError("Unexpected approval header")
    key = private.decrypt(websafe_decode(wrapped), padding.OAEP(
        mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    iv, auth_tag = websafe_decode(nonce), websafe_decode(tag)
    if len(key) != 32 or len(iv) != 12 or len(auth_tag) != 16:
        raise ValueError("Unexpected approval encryption parameters")
    payload = json.loads(AESGCM(key).decrypt(iv, websafe_decode(ciphertext) + auth_tag, header.encode()))
    if (type(payload.get("minutes")) is not int or payload["minutes"] not in WINDOW_MINUTES
            or not isinstance(payload.get("password"), str) or not 0 < len(payload["password"]) <= 1024
            or not isinstance(payload.get("code"), str) or not re.fullmatch(r"[0-9]{6}", payload["code"])):
        raise ValueError("Invalid approval")
    return payload


class BrokerRelay:
    def __init__(self, origin, token):
        self.origin, self.token = origin, token
        self.http = request.build_opener(NoRedirect())
        self.pending = {}
        self.guard = threading.Lock()

    @classmethod
    def load(cls, home):
        from .desktop import server_url

        path = Path(home) / "relay.json"
        try:
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise ValueError("Unsafe mobile approval configuration")
            document = json.loads(path.read_text())
            if not TOKEN.fullmatch(document["token"]):
                raise ValueError("Invalid mobile approval registration")
            return cls(server_url(document["origin"]), document["token"])
        except FileNotFoundError:
            return None
        except (OSError, ValueError, TypeError, KeyError):
            raise Rejected(MOBILE_UNAVAILABLE) from None

    def post(self, operation, **payload):
        message = request.Request(
            self.origin + "/v1/broker/" + operation,
            data=json.dumps(payload).encode(),
            headers={"Authorization": "Bearer " + self.token, "Content-Type": "application/json"},
        )
        try:
            with self.http.open(message, timeout=4) as response:
                output = response.read(16385)
            if len(output) > 16384:
                raise ValueError
            return json.loads(output)
        except (OSError, ValueError, error.URLError):
            raise Rejected(MOBILE_UNAVAILABLE) from None

    def offer(self, root, label, unlock):
        with self.guard:
            if pending := self.pending.get(root):
                if pending["deadline"] > boot_time() and not pending["cancelled"].is_set():
                    return pending["url"]
            if len(self.pending) >= 8 and root not in self.pending:
                raise Rejected("Too many pending mobile approvals.")
            private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            public = private.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            fingerprint = websafe_encode(hashlib.sha256(public).digest())
            ticket = secrets.token_urlsafe(32)
            deadline = boot_time() + APPROVAL_TTL
            self.post("create", ticket=ticket, key=websafe_encode(public), instance=label)
            pending = {"deadline": deadline, "cancelled": threading.Event(),
                       "url": f"{self.origin}/approve#{ticket}.{fingerprint}"}
            self.pending[root] = pending
            threading.Thread(target=self.complete, args=(root, ticket, fingerprint, private, pending, unlock),
                             daemon=True).start()
            return pending["url"]

    def cancel(self, root):
        with self.guard:
            if pending := self.pending.get(root):
                pending["cancelled"].set()

    def complete(self, root, ticket, fingerprint, private, pending, unlock):
        cancelled = pending["cancelled"]
        status = "expired"
        try:
            while not cancelled.wait(1.5) and boot_time() < pending["deadline"]:
                response = self.post("poll", ticket=ticket)
                if envelope := response.get("envelope"):
                    status = "failed"
                    payload = decode_approval(private, ticket, fingerprint, envelope)
                    if not cancelled.is_set() and boot_time() < pending["deadline"]:
                        unlock(payload, cancelled)
                        status = "approved"
                    break
                if response.get("status") != "pending":
                    break
        except Exception:
            # A failed approval gets a fixed status and never outputs its payload.
            status = "failed"
        finally:
            try:
                self.post("finish", ticket=ticket, status=status)
            except Rejected:
                pass
            with self.guard:
                if self.pending.get(root) is pending:
                    del self.pending[root]
