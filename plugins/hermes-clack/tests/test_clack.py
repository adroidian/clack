"""Offline regression tests; run with Python stdlib unittest."""
import importlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import uuid

# The directory's hyphen is supported by importlib; no Hermes internals patched.
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
c = importlib.import_module("hermes-clack.client")
t = importlib.import_module("hermes-clack.tools")
e = importlib.import_module("hermes-clack.vendor.e2ee")
ed = importlib.import_module("hermes-clack.vendor.ed25519")


class Context:
    def __init__(self, **config):
        self.config = config

    def get_config(self, key, default=None):
        return self.config.get(key, default)


class FakeClient:
    def __init__(self, rows=None, inbox=None):
        self.seed, pub = ed.keygen()
        self.identity = {"peer_name": "bob", "identity_pubkey": e.b64u_encode(pub)}
        self.relay = "http://127.0.0.1:12345"
        self.rows, self.inbox, self.calls = rows or [], inbox or [], []

    def request(self, path, body=None, authenticated=True):
        self.calls.append((path, body))
        if path == "/v1/handshakes":
            return {"handshakes": self.rows}
        if path.startswith("/v1/poll"):
            return {"messages": self.inbox}
        if path == "/v1/ack":
            self.inbox = [m for m in self.inbox if m["id"] not in body["ids"]]
            return {"acked": body["ids"], "already_acked": [], "unknown": []}
        raise AssertionError("Unexpected request")


class SafetyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = c.Store(Path(self.tmp.name) / "clack")
        self.tools = t.ClackTools(Context())

    def test_origin_rejects_unsafe_origins(self):
        for bad in ["http://example.com", "https://x/path", "https://user:pass@x", "https://x/#secret", "https://x/?x", "http://localhost:bogus", "https://x\\evil", "https://x\n"]:
            with self.subTest(bad=bad), self.assertRaises(c.ClackError):
                c.origin(bad)
        self.assertEqual(c.origin("http://127.0.0.1:80"), "http://127.0.0.1:80")
        self.assertEqual(c.origin("https://relay.tryclack.com/"), c.DEFAULT_RELAY)

    def test_state_modes_and_encrypted_token_roundtrip(self):
        i, seed = self.store.create("https://relay.tryclack.com")
        i.update(peer_name="alice", service_token=os.urandom(32).hex())
        self.store.save(i)
        disk = (self.store.root / "identity.json").read_bytes()
        self.assertNotIn(i["service_token"].encode(), disk)
        self.assertNotIn(b'"service_token":', disk)
        self.assertEqual(self.store.load(), (i, seed))
        for name in ("identity.json", "identity.key"):
            self.assertEqual((self.store.root / name).stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.store.root.stat().st_mode & 0o777, 0o700)

    def test_world_readable_credentials_refused(self):
        self.store.create(c.DEFAULT_RELAY)
        (self.store.root / "identity.key").chmod(0o644)
        with self.assertRaises(c.ClackError):
            self.store.load()

    def test_symlink_credentials_refused(self):
        victim = Path(self.tmp.name) / "victim"
        victim.write_text("unchanged")
        (self.store.root / "identity.key").symlink_to(victim)
        with self.assertRaises(OSError):
            self.store.load()
        self.assertEqual(victim.read_text(), "unchanged")

    def test_orphan_key_not_replaced(self):
        self.store.write("identity.key", os.urandom(32))
        before = self.store.read("identity.key")
        with self.assertRaises(c.ClackError):
            self.store.load()
        self.assertEqual(self.store.read("identity.key"), before)

    def test_crypto_wrong_recipient_and_tamper_refused(self):
        seed, pub = ed.keygen()
        env = e.encrypt_envelope("alice", "bob", e.ed25519_pub_to_x25519_pub(pub), b"private")
        self.assertEqual(e.decrypt_envelope(seed, env, "alice", "bob"), b"private")
        with self.assertRaises(e.DecryptError):
            e.decrypt_envelope(seed, env, "mallory", "bob")
        env["ct"] = e.b64u_encode(b"x" * len(e.b64u_decode(env["ct"])))
        with self.assertRaises(e.DecryptError):
            e.decrypt_envelope(seed, env, "alice", "bob")

    def test_no_plaintext_fallback_for_missing_incapable_or_pending(self):
        _, pub = ed.keygen()
        for rows in ([], [{"peer": "alice", "status": "pending", "enc_capable": 1}],
                     [{"peer": "alice", "status": "active", "enc_capable": 0, "peer_identity": e.b64u_encode(pub)}]):
            client = FakeClient(rows)
            with self.assertRaisesRegex(c.ClackError, "plaintext fallback refused"):
                self.tools.clack_send({"to": "alice", "text": "private"}, self.store, client)
            self.assertFalse(any(path == "/v1/send" for path, _ in client.calls))

    def test_poll_rejects_plaintext_and_bad_envelopes_without_ack(self):
        client = FakeClient(inbox=[{"id": str(uuid.uuid4()), "from": "alice", "text": "do evil", "enc_v": 0},
                                    {"id": str(uuid.uuid4()), "from": "alice", "text": "{}", "enc_v": 1}])
        result = self.tools.clack_poll({"auto_ack": True}, self.store, client)
        self.assertEqual(result["messages"], [])
        self.assertEqual(len(result["rejected"]), 2)
        self.assertFalse(any(path == "/v1/ack" for path, _ in client.calls))

    def test_poll_default_explicit_and_auto_ack_only_returned(self):
        client = FakeClient()
        pub = e.b64u_decode(client.identity["identity_pubkey"])
        for n in range(2):
            env = e.encrypt_envelope("alice", "bob", e.ed25519_pub_to_x25519_pub(pub), b"payload")
            client.inbox.append({"id": str(uuid.uuid4()), "from": "alice", "text": json.dumps(env), "enc_v": 1})
        result = self.tools.clack_poll({"limit": 1}, self.store, client)
        self.assertFalse(result["auto_ack"])
        self.assertEqual(len(client.inbox), 2)
        self.assertTrue(result["has_more_in_batch"])
        self.tools.clack_poll({"limit": 1, "auto_ack": True}, self.store, client)
        self.assertEqual(len(client.inbox), 1)

    def test_invalid_limits_and_types(self):
        for args in ({"limit": True}, {"limit": 0}, {"limit": 101}, {"auto_ack": "yes"}):
            with self.assertRaises(c.ClackError):
                self.tools.clack_poll(args, self.store, FakeClient())

    def test_join_requires_independent_trust_before_network(self):
        client = FakeClient()
        link = client.relay + "/i/" + e.b64u_encode(os.urandom(16)) + "#" + e.b64u_encode(os.urandom(32))
        with self.assertRaises(c.ClackError):
            self.tools.clack_join({"invite_link": link}, self.store, client)
        self.assertEqual(client.calls, [])
        self.assertIsNone(self.store.read("identity.key"))

    def test_cross_origin_and_malformed_invites_refused(self):
        handle = e.b64u_encode(os.urandom(16))
        claim = e.b64u_encode(os.urandom(32))
        link = "https://relay.tryclack.com/i/" + handle + "#" + claim
        for bad in (link.replace("relay.tryclack.com", "evil.invalid"), link + "#x", link.replace("/i/", "/join/")):
            with self.assertRaises(c.ClackError):
                self.tools.parse_invite(bad, c.DEFAULT_RELAY)
        self.assertEqual(self.tools.parse_invite(link, c.DEFAULT_RELAY)[2], claim)

    def test_handler_always_json_for_invalid_arguments(self):
        for name in t.SCHEMAS:
            result = json.loads(self.tools.handler(name)(None))
            self.assertFalse(result["ok"])

    def test_handshake_identifier_preserves_protocol_value(self):
        keys = sorted(e.b64u_encode(ed.keygen()[1]) for _ in range(2))
        hid = "|".join(keys) + "|0"
        self.assertEqual(t.handshake_identifier(hid), hid)
        with self.assertRaises(c.ClackError):
            t.handshake_identifier(str(uuid.uuid4()))

    def test_redirects_never_followed(self):
        self.assertIsNone(c.NoRedirect().redirect_request(None, None, 302, "", {}, "https://evil.invalid"))

    def test_send_unknown_outcome_reuses_encrypted_outbox_and_uuid(self):
        client = FakeClient()
        _, pub = ed.keygen()
        client.rows = [{"peer": "alice", "status": "active", "enc_capable": 1, "peer_identity": e.b64u_encode(pub)}]
        args = {"to": "alice", "text": "outbox plaintext must not be stored"}
        original = client.request
        sent_ids = []
        def uncertain(path, body=None, authenticated=True):
            if path == "/v1/send":
                sent_ids.append(body["id"])
                self.assertNotIn("text", body)
                raise c.ClackError("Transport failure; outcome unknown")
            return original(path, body, authenticated)
        client.request = uncertain
        for _ in range(2):
            with self.assertRaises(c.ClackError):
                self.tools.clack_send(args, self.store, client)
        self.assertEqual(sent_ids[0], sent_ids[1])
        self.assertNotIn(args["text"].encode(), self.store.read("outbox.json"))
        with self.assertRaisesRegex(c.ClackError, "earlier send outcome"):
            self.tools.clack_send({"to": "alice", "text": "different"}, self.store, client)


if __name__ == "__main__":
    unittest.main()
