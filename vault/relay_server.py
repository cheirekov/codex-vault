"""Store only short-lived encrypted mobile approval messages on the Vault host."""

from http import HTTPStatus
import hashlib
import json
from pathlib import Path
import re
import threading

from . import desktop_auth, relay, scope

MAX_BODY = 16384
LABEL = re.compile(r"[a-zA-Z0-9_. -]{1,80}\Z")
PUBLIC_KEY = re.compile(r"[a-zA-Z0-9_-]{390,400}\Z")
ENVELOPE = re.compile(r"[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+){4}\Z")


class Mailbox:
    def __init__(self, devices):
        self.devices = devices
        self.pending = {}
        self.guard = threading.Lock()

    def device(self, bearer):
        kind, _, token = bearer.partition(" ")
        if kind != "Bearer" or not relay.TOKEN.fullmatch(token):
            return None
        return self.devices.get(hashlib.sha256(token.encode()).hexdigest())

    def apply(self, who, route, body):
        ticket = body.get("ticket", "")
        if not isinstance(ticket, str) or not relay.TOKEN.fullmatch(ticket):
            return HTTPStatus.BAD_REQUEST, {"status": "invalid"}
        now = scope.boot_time()
        with self.guard:
            for key, entry in list(self.pending.items()):
                if entry["expires"] <= now:
                    del self.pending[key]
            if route == "create":
                return self.create(who, ticket, body, now)
            entry = self.pending.get(ticket)
            if not entry or (who is not None and who != entry["device"]):
                return HTTPStatus.NOT_FOUND, {"status": "expired"}
            current = entry["status"]
            if route == "details":
                return HTTPStatus.OK, {"status": current, "device": entry["device"],
                                       "instance": entry["instance"], "key": entry["key"]}
            if route == "approve" and current == "pending":
                envelope = body.get("envelope")
                if not isinstance(envelope, str) or not ENVELOPE.fullmatch(envelope):
                    return HTTPStatus.BAD_REQUEST, {"status": "invalid"}
                entry.update(status="queued", envelope=envelope)
                return HTTPStatus.OK, {"status": "queued"}
            if route == "poll":
                if current == "queued":
                    entry.update(status="processing", expires=now + desktop_auth.APPROVAL_TTL)
                    return HTTPStatus.OK, {"envelope": entry.pop("envelope")}
                return HTTPStatus.OK, {"status": current}
            if route == "finish" and body.get("status") in {"approved", "failed", "expired"}:
                if current == "processing" or body["status"] == "expired":
                    entry.update(status=body["status"], expires=now + desktop_auth.APPROVAL_TTL)
                    entry.pop("envelope", None)
                    return HTTPStatus.OK, {"status": entry["status"]}
            return HTTPStatus.CONFLICT, {"status": current}

    def create(self, who, ticket, body, now):
        instance, key = body.get("instance"), body.get("key")
        if (not isinstance(instance, str) or not LABEL.fullmatch(instance)
                or not isinstance(key, str) or not PUBLIC_KEY.fullmatch(key)):
            return HTTPStatus.BAD_REQUEST, {"status": "invalid"}
        if ticket in self.pending or len(self.pending) >= 256:
            return HTTPStatus.TOO_MANY_REQUESTS, {"status": "busy"}
        self.pending[ticket] = {"device": who, "instance": instance, "key": key, "status": "pending",
                                "expires": now + desktop_auth.APPROVAL_TTL}
        return HTTPStatus.CREATED, {"status": "pending"}


class Handler(desktop_auth.Handler):
    def do_GET(self):
        assets = {"/approve": ("relay.html", "text/html; charset=utf-8"),
                  "/relay.js": ("relay.js", "text/javascript; charset=utf-8"),
                  "/approval.css": ("approval.css", "text/css; charset=utf-8")}
        if self.path not in assets:
            self.reply(HTTPStatus.NOT_FOUND, b"Not found", "text/plain")
            return
        name, content_type = assets[self.path]
        self.reply(HTTPStatus.OK, Path(__file__).with_name(name).read_bytes(), content_type)

    def do_POST(self):
        broker_routes = {"create", "poll", "finish"}
        browser_routes = {"details", "approve"}
        _, _, group, route = (self.path.split("/") + ["", "", "", ""])[:4]
        who = None
        if group == "broker" and self.path == f"/v1/broker/{route}" and route in broker_routes:
            who = self.server.mailbox.device(self.headers.get("Authorization", ""))
            if who is None:
                self.reply(HTTPStatus.UNAUTHORIZED, b'{"status":"unauthorized"}', "application/json")
                return
        elif not (self.path == f"/v1/browser/{route}" and group == "browser" and route in browser_routes):
            self.reply(HTTPStatus.NOT_FOUND, b'{"status":"unknown"}', "application/json")
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if (self.headers.get("Content-Type") != "application/json" or not 0 < size <= MAX_BODY
                    or (who is None and self.headers.get("Origin") != self.server.origin)):
                raise ValueError
            body = json.loads(self.rfile.read(size))
            if not isinstance(body, dict):
                raise ValueError
            status, response = self.server.mailbox.apply(who, route, body)
        except (TypeError, ValueError, TimeoutError):
            status, response = HTTPStatus.BAD_REQUEST, {"status": "invalid"}
        self.reply(status, json.dumps(response).encode(), "application/json")


def serve(args):
    from .desktop import server_url

    devices = json.loads(args.devices.read_text())
    if (not isinstance(devices, dict) or not devices
            or len(set(devices.values())) != len(devices)
            or any(not re.fullmatch(r"[a-f0-9]{64}", digest) or not LABEL.fullmatch(label)
                   for digest, label in devices.items())):
        raise scope.Rejected("Invalid mobile approval device registry.")
    with desktop_auth.ApprovalServer(("127.0.0.1", args.port), Handler) as server:
        server.mailbox = Mailbox(devices)
        server.origin = server_url(args.origin)
        server.serve_forever()
