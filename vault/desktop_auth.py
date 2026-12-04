"""WebAuthn approval with an enrolled credential and a sealed password."""

from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
import json
import os
from pathlib import Path
import secrets
import ssl
import threading
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fido2.server import Fido2Server
from fido2.utils import websafe_decode, websafe_encode
from fido2.webauthn import (
    AttestedCredentialData, AuthenticatorAttachment, PublicKeyCredentialRpEntity,
    PublicKeyCredentialUserEntity, ResidentKeyRequirement, UserVerificationRequirement,
)

from .scope import Rejected, boot_time

PORT = 48655
HOST = f"localhost:{PORT}"
ORIGIN = f"http://{HOST}"
APPROVAL_TTL = 120
WINDOW_MINUTES = (30, 60, 90)
DEFAULT_MINUTES = 30
AAD = b"codex-vault/desktop/v1\0"


def encode_options(value):
    """Serialize FIDO options when the library exposes binary WebAuthn fields."""
    if isinstance(value, bytes):
        return websafe_encode(value)
    if isinstance(value, dict):
        return {key: encode_options(item) for key, item in value.items()}
    if isinstance(value, list):
        return [encode_options(item) for item in value]
    return value


class Approval:
    def __init__(self, path, *, origin=ORIGIN, shared=None,
                 enroll_password=None, context=b"", unlock: Callable | None = None, authenticator=None):
        self.path = path
        self.aad = AAD + context
        self.origin = origin
        address = urlsplit(origin)
        self.host = address.netloc
        self.mobile = address.scheme == "https"
        self.unlock = unlock
        self.authenticator = authenticator
        self.password = enroll_password
        self.lock = shared.lock if shared is not None else threading.Lock()
        self.requests = shared.requests if shared is not None else {}
        self.fido = Fido2Server(PublicKeyCredentialRpEntity(id=address.hostname, name="Codex Vault"),
                               verify_origin=lambda supplied: supplied == self.origin)
        self.ticket = secrets.token_urlsafe(32) if enroll_password is not None else None
        self.enroll_state = None
        self.enroll_until = boot_time() + 300
        self.enrolled = threading.Event()

    def request(self, instance):
        with self.lock:
            self.expire()
            active = {ticket: current for ticket, current in self.requests.items()
                      if "instance" in current}
            for ticket, current in active.items():
                if current["instance"] == instance:
                    return self.link(ticket)
            if len(active) >= 8:
                raise Rejected("Too many pending Vault approvals. Try again in two minutes.")
            if len(self.requests) >= 32:
                del self.requests[next(ticket for ticket in self.requests if ticket not in active)]
            ticket = secrets.token_urlsafe(24)
            self.requests[ticket] = {
                "instance": instance, "status": "pending", "until": boot_time() + APPROVAL_TTL,
                "cancelled": threading.Event(),
            }
            return self.link(ticket)

    def cancel(self, root):
        with self.lock:
            for ticket, current in list(self.requests.items()):
                if current.get("instance", {}).get("root") == root:
                    current["cancelled"].set()
                    del self.requests[ticket]

    def link(self, ticket):
        return f"{self.origin}/approve#{ticket}"

    def expire(self):
        now = boot_time()
        for ticket, current in list(self.requests.items()):
            if current["status"] != "processing" and current["until"] <= now:
                del self.requests[ticket]

    def record(self):
        # The file contains the public credential and an encrypted envelope.
        return json.loads(self.path.read_text(encoding="utf-8"))

    def assertion(self, credential, salt):
        options, state = self.fido.authenticate_begin(
            [credential], user_verification=UserVerificationRequirement.REQUIRED,
            extensions={"prf": {"eval": {"first": salt}}},
        )
        return encode_options(dict(options)), state

    def verify(self, state, credential, submission):
        self.fido.authenticate_complete(state, [credential], submission)
        output = submission["clientExtensionResults"]["prf"]["results"]["first"]
        key = websafe_decode(output)
        if len(key) != 32:
            raise Rejected("This key or browser did not provide WebAuthn PRF.")
        return AESGCM(key)

    def enroll(self, action, data):
        if not (self.ticket and boot_time() < self.enroll_until
                and secrets.compare_digest(data["ticket"], self.ticket)):
            raise Rejected("Enrollment expired. Start it again in the operator terminal.")
        if action == "/enroll/details":
            return {"mobile": self.mobile}
        if action == "/enroll/start":
            user = PublicKeyCredentialUserEntity(id=secrets.token_bytes(32), name="operator",
                                                 display_name="Codex Vault operator")
            options, state = self.fido.register_begin(
                user, user_verification=UserVerificationRequirement.REQUIRED,
                authenticator_attachment=(AuthenticatorAttachment.PLATFORM if self.mobile
                                          else AuthenticatorAttachment.CROSS_PLATFORM),
                resident_key_requirement=ResidentKeyRequirement.REQUIRED if self.mobile else None,
                extensions={"prf": {}},
            )
            self.enroll_state = ("register", state)
            return encode_options(dict(options))
        phase, state, *material = self.enroll_state or ("", None)
        self.enroll_state = None
        if action == "/enroll/register" and phase == "register":
            auth = self.fido.register_complete(state, data["credential"])
            credential = auth.credential_data
            if not credential:
                raise Rejected("No saved security key was returned.")
            return self.seal_options(credential)
        if action != "/enroll/finish" or phase != "seal":
            raise Rejected("Enrollment must start with security key registration.")
        credential, salt = material
        cipher = self.verify(state, credential, data["credential"])
        nonce = secrets.token_bytes(12)
        record = {"version": 1, "credential": websafe_encode(credential), "salt": salt,
                  "nonce": websafe_encode(nonce),
                  "sealed": websafe_encode(cipher.encrypt(nonce, self.password, self.aad))}
        self.path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            json.dump(record, file)
        self.ticket = None
        self.password = None
        self.enrolled.set()
        return {"ok": True}

    def seal_options(self, credential):
        salt = websafe_encode(secrets.token_bytes(32))
        options, state = self.assertion(credential, salt)
        self.enroll_state = ("seal", state, credential, salt)
        return options

    def handle(self, action, data):
        with self.lock:
            if action.startswith("/enroll/"):
                return self.enroll(action, data)
            self.expire()
            ticket = data["ticket"]
            pending = self.requests.get(ticket)
            if not pending or self.unlock is None:
                raise Rejected("Approval expired. Request a new one in Codex.")
            if action == "/approve/details":
                if pending["status"] != "pending":
                    return {"status": pending["status"]}
                return {"status": "pending", "instance": pending["instance"]["label"],
                        "minutes": DEFAULT_MINUTES, "choices": WINDOW_MINUTES, "mobile": self.mobile,
                        "security_key": self.path is not None,
                        "authenticator": bool(self.authenticator and self.authenticator.available())}
            if pending["status"] != "pending":
                raise Rejected("This approval has already been used.")
            if action in {"/approve/start", "/approve/totp"}:
                minutes = data.get("minutes", DEFAULT_MINUTES)
                if type(minutes) is not int or minutes not in WINDOW_MINUTES:
                    raise Rejected("Choose a supported Vault window.")
            if action == "/approve/start":
                if self.path is None:
                    raise Rejected("A security key is unavailable on this approval address.")
                record = self.record()
                if record["version"] != 1:
                    raise Rejected("Unsupported Vault enrollment.")
                credential = AttestedCredentialData(websafe_decode(record["credential"]))
                options, state = self.assertion(credential, record["salt"])
                pending["state"] = (self.origin, minutes, state)
                return options
            use_totp = action == "/approve/totp"
            if use_totp:
                if not self.authenticator or not self.authenticator.available():
                    raise Rejected("An authenticator has not been enrolled on this host.")
            else:
                challenge = pending.get("state")
                if action != "/approve/finish" or not challenge or challenge[0] != self.origin:
                    raise Rejected("Start a fresh approval from Codex.")
                _, minutes, state = challenge
            pending["status"] = "processing"
            pending.pop("state", None)
        # Consume the challenge before unlocking. Keep only a short-lived result for the browser.
        status = "failed"
        try:
            if use_totp:
                password = self.authenticator.verify(data.get("password"), data.get("code"))
            else:
                record = self.record()
                credential = AttestedCredentialData(websafe_decode(record["credential"]))
                cipher = self.verify(state, credential, data["credential"])
                password = cipher.decrypt(websafe_decode(record["nonce"]), websafe_decode(record["sealed"]), self.aad)
            self.unlock({**pending["instance"], "minutes": minutes, "cancelled": pending["cancelled"]}, password)
            status = "approved"
            return {"status": status}
        finally:
            with self.lock:
                if self.requests.get(ticket) is pending:
                    self.requests[ticket] = {"status": status, "until": boot_time() + APPROVAL_TTL}


class ApprovalServer(ThreadingHTTPServer):
    daemon_threads = True
    tls = None
    networks = ()

    def handle_error(self, request, client_address):
        pass

    def verify_request(self, request, client_address):
        return not self.networks or any(ip_address(client_address[0]) in network for network in self.networks)

    def process_request_thread(self, request, client_address):
        if self.tls is not None:
            try:
                request.settimeout(8)
                request = self.tls.wrap_socket(request, server_side=True)
            except OSError:
                self.shutdown_request(request)
                return
        super().process_request_thread(request, client_address)


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(8)
        super().setup()

    def log_message(self, format, *args):
        pass

    def reply(self, status, content, media):
        self.send_response(status)
        self.send_header("Content-Type", media)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                         "frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self):
        route = urlsplit(self.path).path
        resources = {"/approve": ("approval.html", "text/html; charset=utf-8"),
                     "/enroll": ("approval.html", "text/html; charset=utf-8"),
                     "/approval.js": ("approval.js", "text/javascript; charset=utf-8"),
                     "/approval.css": ("approval.css", "text/css; charset=utf-8")}
        if self.headers.get("Host") != self.server.approval.host or route not in resources:
            self.reply(404, b"Not found", "text/plain")
            return
        name, media = resources[route]
        self.reply(200, Path(__file__).with_name(name).read_bytes(), media)

    def do_POST(self):
        import binascii
        from cryptography.exceptions import InvalidTag
        try:
            approval = self.server.approval
            if (self.headers.get("Host") != approval.host or self.headers.get("Origin") != approval.origin
                    or self.headers.get_content_type() != "application/json"):
                raise Rejected("Open this page at the local Vault approval address.")
            count = int(self.headers.get("Content-Length", "0"))
            if not 0 < count <= 16384:
                raise ValueError
            body = json.loads(self.rfile.read(count))
            result = approval.handle(self.path, body)
            response = {"ok": True, "result": result}
            status = 200
        except Rejected as exc:
            response = {"ok": False, "error": str(exc)}
            status = 400
        except (ValueError, KeyError, TypeError, OSError, InvalidTag, binascii.Error):
            response = {"ok": False, "error": "The security key response could not be verified."}
            status = 400
        self.reply(status, json.dumps(response).encode(), "application/json")


def serve(approval, *, bind="127.0.0.1", networks=(), certificate=None, private_key=None, port=None):
    if port is not None and (approval.mobile or bind != "127.0.0.1"):
        raise ValueError("A custom port requires the loopback approval listener.")
    tls = None
    if approval.mobile:
        if not networks or not certificate or not private_key:
            raise ValueError("Mobile approval requires TLS and a network allowlist.")
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(certificate, private_key)
    listen_port = (urlsplit(approval.origin).port or 443) if port is None else port
    server = ApprovalServer((bind, listen_port), Handler)
    if port is not None:
        approval.host = f"localhost:{server.server_port}"
        approval.origin = f"http://{approval.host}"
    server.approval = approval
    server.tls = tls
    server.networks = networks
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
