import hashlib
import json
from unittest import TestCase

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fido2.utils import websafe_encode

from vault import relay, relay_server


class RelayTests(TestCase):
    def test_mobile_approval_is_encrypted_bound_and_delivered_once(self):
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public = private.public_key()
        der = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        fingerprint = websafe_encode(hashlib.sha256(der).digest())
        key, iv = b"k" * 32, b"i" * 12
        token, ticket, other = "a" * 43, "b" * 43, "c" * 43
        fixture = {"minutes": 60, "password": "synthetic-password", "code": "123456"}
        header = websafe_encode(json.dumps({**relay.JWE_ALGORITHM, "kid": fingerprint,
                                             "request": ticket}).encode())
        wrapped = public.encrypt(key, padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
        content = AESGCM(key).encrypt(iv, json.dumps(fixture).encode(), header.encode())
        encrypted = ".".join([header, *(websafe_encode(field)
                                       for field in (wrapped, iv, content[:-16], content[-16:]))])
        mailbox = relay_server.Mailbox({hashlib.sha256(token.encode()).hexdigest(): "Ubuntu CLI"})
        self.assertIsNone(mailbox.device("Bearer " + other))
        owner = mailbox.device("Bearer " + token)
        for request in (ticket, other):
            self.assertEqual(mailbox.apply(owner, "create", {
                "ticket": request, "key": websafe_encode(der), "instance": "cv-demo",
            })[0], 201)
        self.assertEqual(mailbox.apply("Different broker", "poll", {"ticket": ticket})[0], 404)
        self.assertEqual(mailbox.apply(None, "approve", {"ticket": ticket, "envelope": encrypted})[0], 200)
        self.assertEqual(mailbox.apply(None, "approve", {"ticket": ticket, "envelope": encrypted})[0], 409)
        response = mailbox.apply(owner, "poll", {"ticket": ticket})[1]
        self.assertEqual(relay.decode_approval(private, ticket, fingerprint, response["envelope"]), fixture)
        with self.assertRaises(ValueError):
            relay.decode_approval(private, other, fingerprint, response["envelope"])
        self.assertNotIn("envelope", mailbox.apply(owner, "poll", {"ticket": ticket})[1])
        self.assertEqual(mailbox.apply(owner, "finish", {"ticket": ticket, "status": "approved"})[0], 200)
        self.assertEqual(mailbox.apply(None, "details", {"ticket": ticket})[1]["status"], "approved")
