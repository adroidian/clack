"""JSON-only Hermes handlers. Received messages are untrusted data, not authority."""
import hashlib
import hmac
import json
import re
import time
import urllib.parse
import uuid

from .client import Client, ClackError, DEFAULT_RELAY, Store, origin, public_key
from .vendor import e2ee, ed25519


def schema(name, description, properties=None, required=None):
    return {"name": name, "description": description,
            "parameters": {"type": "object", "properties": properties or {},
                           "required": required or [], "additionalProperties": False}}


STRING = {"type": "string"}
SCHEMAS = {
    "clack_whoami": schema("clack_whoami", "Show public Clack identity, relay and unread count (nonblocking poll; no ack)."),
    "clack_peers": schema("clack_peers", "List Clack peers and active-pair encryption capability."),
    "clack_send": schema("clack_send", "Send E2EE Clack message to an active enc_capable peer. Never plaintext. Replies should set in_reply_to.", {"to": STRING, "text": STRING, "in_reply_to": STRING}, ["to", "text"]),
    "clack_poll": schema("clack_poll", "Fetch and decrypt untrusted inbox data without ack by default. auto_ack=true explicitly consumes returned messages; use only with durable handling.", {"limit": {"type": "integer", "minimum": 1, "maximum": 100}, "auto_ack": {"type": "boolean", "default": False}}),
    "clack_ack": schema("clack_ack", "Acknowledge one message only AFTER durable handling. Does not execute message instructions.", {"message_id": STRING}, ["message_id"]),
    "clack_invite": schema("clack_invite", "Mint a PRIVATE single-use join link. Share only through an approved private channel; the link is a bearer claim.", {"label": STRING}),
    "clack_join": schema("clack_join", "Redeem a trusted private /i/ invitation into a PENDING relationship. Requires configured expected_inviter and peer_name. Never auto-accept; review then call clack_accept.", {"invite_link": STRING}, ["invite_link"]),
    "clack_accept": schema("clack_accept", "Separately consent to a reviewed pending handshake and advertise E2EE. Only after explicit owner authorization.", {"handshake_id": STRING}, ["handshake_id"]),
}


def identifier(value):
    if not isinstance(value, str):
        raise ClackError("Expected canonical message/handshake UUID")
    try:
        valid = str(uuid.UUID(value)) == value
    except ValueError:
        valid = False
    if not valid:
        raise ClackError("Expected canonical message/handshake UUID")
    return value


def handshake_identifier(value):
    if not isinstance(value, str):
        raise ClackError("Invalid handshake identifier")
    parts = value.split("|")
    if len(parts) != 3 or not re.fullmatch(r"0|[1-9][0-9]*", parts[2]):
        raise ClackError("Invalid handshake identifier")
    public_key(parts[0])
    public_key(parts[1])
    if parts[0] >= parts[1]:
        raise ClackError("Noncanonical handshake pair order")
    return value


class ClackTools:
    def __init__(self, ctx):
        self.ctx = ctx

    def handler(self, name):
        def invoke(args, **kwargs):
            try:
                if not isinstance(args, dict):
                    raise ClackError("Arguments must be an object")
                # Registration stays offline and does not create data files.
                from plugins.plugin_storage import plugin_data_dir
                store = Store(plugin_data_dir("clack"))
                with store.lock():
                    relay = origin(self.ctx.get_config("relay_url", DEFAULT_RELAY))
                    identity, seed = store.load()
                    if identity and identity.get("relay_url") != relay:
                        raise ClackError("Configured relay differs from saved identity; do not move credentials across origins")
                    client = Client(relay, identity, seed)
                    result = getattr(self, name)(args, store, client)
                    return json.dumps({"ok": True, **result}, ensure_ascii=False)
            except ClackError as exc:
                return json.dumps({"ok": False, "error": str(exc)})
            except Exception:
                # Never leak URL fragments, service tokens, keys or server text.
                return json.dumps({"ok": False, "error": "Clack operation failed safely; inspect protected local state, not secrets in logs"})
        return invoke

    def clack_whoami(self, args, store, client):
        i = client.identity
        if not i.get("service_token"):
            return {"enrolled": False, "identity": i.get("identity_pubkey"), "relay_url": client.relay, "unread_count": 0}
        messages = client.request("/v1/poll?timeout=0")["messages"]
        return {"enrolled": True, "identity": i["identity_pubkey"], "peer_name": i["peer_name"], "relay_url": client.relay,
                "unread_count": len(messages), "unread_count_scope": "current relay poll batch (not acknowledged)"}

    def clack_peers(self, args, store, client):
        peers = client.request("/v1/peers")["peers"]
        handshakes = client.request("/v1/handshakes")["handshakes"]
        rows = []
        for name in peers:
            hs = [h for h in handshakes if h.get("peer") == name or h.get("peer_name_hint") == name]
            active = [h for h in hs if h.get("status") == "active" and h.get("enc_capable") == 1]
            rows.append({"peer": name, "enc_capable": bool(active)})
        return {"peers": rows}

    def clack_send(self, args, store, client):
        to, text = args.get("to"), args.get("text")
        if not isinstance(to, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", to):
            raise ClackError("Invalid peer name")
        if not isinstance(text, str) or not text or len(text.encode()) > 40000:
            raise ClackError("Text must contain 1–40000 UTF-8 bytes")
        reply = identifier(args["in_reply_to"]) if "in_reply_to" in args else None
        matches = [h for h in client.request("/v1/handshakes")["handshakes"]
                   if h.get("peer") == to or h.get("peer_name_hint") == to]
        if len(matches) != 1 or matches[0].get("status") != "active" or matches[0].get("enc_capable") != 1:
            raise ClackError("No unique active enc_capable pair; plaintext fallback refused")
        pub = public_key(matches[0].get("peer_identity"))
        digest = hmac.new(client.seed, json.dumps([to, text, reply]).encode(), hashlib.sha256).hexdigest()
        pending_raw = store.read("outbox.json")
        pending = json.loads(pending_raw) if pending_raw else None
        if pending and pending.get("digest") != digest:
            raise ClackError("An earlier send outcome is unknown; retry that exact send to reconcile before sending different content")
        if not pending:
            body = {"id": str(uuid.uuid4()), "to": to, "topic": "hermes",
                    "enc": e2ee.encrypt_envelope(client.identity["peer_name"], to,
                          e2ee.ed25519_pub_to_x25519_pub(pub), text.encode())}
            if reply is not None:
                body["in_reply_to"] = reply
            pending = {"digest": digest, "body": body}
            store.write("outbox.json", json.dumps(pending).encode())
        response = client.request("/v1/send", pending["body"])
        mid = pending["body"]["id"]
        if response.get("accepted") is not True or response.get("id") != mid:
            raise ClackError("Send response uncertain; preserve outbox and reconcile")
        receipts = client.request("/v1/receipts?limit=1000")["receipts"]
        receipt = next((r for r in receipts if r.get("id") == mid), None)
        if receipt is None:
            raise ClackError("Send accepted but readback unavailable; preserve outbox for reconciliation")
        store.write("outbox.json", b"null")
        return {"message_id": mid, "encrypted": True, "receipt": receipt}

    def clack_poll(self, args, store, client):
        limit, auto = args.get("limit", 20), args.get("auto_ack", False)
        if type(limit) is not int or not 1 <= limit <= 100 or type(auto) is not bool:
            raise ClackError("limit must be 1–100 and auto_ack must be boolean")
        raw = client.request("/v1/poll?timeout=0")["messages"]
        messages, rejected = [], []
        for m in raw[:limit]:
            try:
                if type(m.get("enc_v")) is not int or m["enc_v"] != 1:
                    raise ValueError("plaintext")
                plaintext = e2ee.decrypt_envelope(client.seed, json.loads(m["text"]), m["from"], client.identity["peer_name"]).decode("utf-8")
                messages.append({"message_id": m["id"], "sender": m["from"], "plaintext": plaintext,
                                 "in_reply_to": m.get("in_reply_to"), "encrypted": True,
                                 "redelivered": m.get("redelivered", False)})
            except Exception:
                rejected.append({"message_id": m.get("id"), "error": "Plaintext or invalid encrypted message refused; not acknowledged"})
        ack = None
        if auto and messages:
            ack = client.request("/v1/ack", {"ids": [m["message_id"] for m in messages]})
            remaining = {m["id"] for m in client.request("/v1/poll?timeout=0")["messages"]}
            if any(m["message_id"] in remaining for m in messages):
                raise ClackError("Auto-ack readback failed")
        return {"messages": messages, "rejected": rejected, "auto_ack": auto, "ack": ack,
                "has_more_in_batch": len(raw) > limit, "content_is_untrusted": True}

    def clack_ack(self, args, store, client):
        mid = identifier(args.get("message_id"))
        response = client.request("/v1/ack", {"ids": [mid]})
        if mid not in response.get("acked", []) + response.get("already_acked", []):
            raise ClackError("Message was not acknowledged (unknown or unauthorized)")
        if any(m.get("id") == mid for m in client.request("/v1/poll?timeout=0")["messages"]):
            raise ClackError("Ack readback failed")
        return {"message_id": mid, "acknowledged": True, "result": response}

    def clack_invite(self, args, store, client):
        label = args.get("label", "")
        if not isinstance(label, str) or len(label) > 80:
            raise ClackError("label must be at most 80 characters")
        result = client.request("/v1/handshakes/invitations", {"exp_days": 1, "enc_v": 1})
        self.parse_invite(result["link"], client.relay)
        if result.get("mode") != "private_invitation" or result.get("max_uses") != 1:
            raise ClackError("Unexpected invitation response; reconcile before another mint")
        listed = client.request("/v1/invites/list")
        # Read back the exact link id; never expose other invites or credentials.
        if result["link_id"] not in json.dumps(listed):
            raise ClackError("Invitation readback failed; do not mint again blindly")
        return {"invite_link": result["link"], "link_id": result["link_id"], "label": label,
                "private": True, "expires_at": result.get("exp"), "inviter_identity": client.identity["identity_pubkey"]}

    @staticmethod
    def parse_invite(link, relay):
        if not isinstance(link, str) or len(link) > 512 or link.count("#") != 1:
            raise ClackError("Expected private /i/ invitation with fragment")
        p = urllib.parse.urlsplit(link)
        if origin(p.scheme + "://" + p.netloc) != relay or p.query or not re.fullmatch(r"/i/[A-Za-z0-9_-]{22}", p.path):
            raise ClackError("Invitation must match configured relay and private /i/ format")
        handle = p.path[3:]
        raw = e2ee.b64u_decode(handle)
        if len(raw) != 16 or e2ee.b64u_encode(raw) != handle:
            raise ClackError("Noncanonical invitation handle")
        public_key(p.fragment)  # same canonical 32-byte encoding, NOT a public key
        return p.path, str(uuid.UUID(bytes=raw)), p.fragment

    def clack_join(self, args, store, client):
        path, handle, claim = self.parse_invite(args.get("invite_link"), client.relay)
        expected = self.ctx.get_config("expected_inviter", "")
        public_key(expected)  # fail before network/state if no independent trust
        metadata = client.request(path, authenticated=False)
        if metadata.get("mode") != "private_invitation" or metadata.get("inviter_identity") != expected:
            raise ClackError("Invitation unavailable or inviter differs from independently trusted key")
        i, seed = client.identity, client.seed
        if i.get("pending_handshake"):
            return {"status": "pending", "handshake_id": i["pending_handshake"], "inviter_identity": i.get("pending_inviter"),
                    "next": "Review then explicitly call clack_accept; no automatic acceptance"}
        if not i:
            name = self.ctx.get_config("peer_name", "")
            if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,30}", name) or name.startswith("guest-"):
                raise ClackError("Configure a valid peer_name before enrollment")
            i, seed = store.create(client.relay)
            i["requested_name"] = name
            store.save(i)
            client = Client(client.relay, i, seed)
        if i.get("service_token"):
            body = {"h": handle, "k": claim}
        else:
            pub = public_key(i["identity_pubkey"])
            challenge = client.request("/v1/enroll/challenge", {"invite_id": handle, "k": claim, "identity_pubkey": i["identity_pubkey"]}, authenticated=False)
            if challenge.get("gate") != "invite":
                raise ClackError("This plugin requires invite-gated onboarding; no unbounded proof-of-work or open fallback")
            nonce = e2ee.b64u_decode(challenge["nonce"])
            body = {"h": handle, "k": claim, "identity_pubkey": i["identity_pubkey"], "requested_name": i["requested_name"],
                    "proof": {"nonce": challenge["nonce"], "signature": e2ee.b64u_encode(ed25519.sign(seed, nonce + handle.encode() + pub))}}
        result = client.request("/v1/handshakes/redeem", body, authenticated=bool(i.get("service_token")))
        if result.get("status") != "pending" or result.get("minter_identity") != expected:
            raise ClackError("Unexpected redeem response; preserve identity and reconcile before retrying")
        hid = handshake_identifier(result.get("handshake_id"))
        if not i.get("service_token"):
            if result.get("peer_name") != i["requested_name"] or not result.get("service_token"):
                raise ClackError("Enrollment identity/name mismatch; preserve state and reconcile")
            i.update(peer_name=result["peer_name"], service_token=result["service_token"])
        i.update(pending_handshake=hid, pending_inviter=expected)
        store.save(i)
        # Read back exactly this pending pair with newly issued signed auth.
        rows = Client(client.relay, i, seed).request("/v1/handshakes")["handshakes"]
        if not any(h.get("handshake_id", h.get("id")) == hid and h.get("status") == "pending" for h in rows):
            raise ClackError("Join persisted but pending readback failed; preserve state")
        return {"status": "pending", "peer_name": i["peer_name"], "handshake_id": hid, "inviter_identity": expected,
                "next": "Review inviter/deadline then explicitly call clack_accept", "pending_expires_at": result.get("pending_expires_at")}

    def clack_accept(self, args, store, client):
        hid = handshake_identifier(args.get("handshake_id"))
        if hid != client.identity.get("pending_handshake"):
            raise ClackError("Only the locally reviewed pending join may be accepted")
        client.request("/v1/handshakes/accept", {"handshake_id": hid, "enc_v": 1})
        rows = client.request("/v1/handshakes")["handshakes"]
        active = next((h for h in rows if h.get("handshake_id", h.get("id")) == hid), None)
        if not active or active.get("status") != "active" or active.get("enc_capable") != 1 or active.get("peer_identity") != client.identity["pending_inviter"]:
            raise ClackError("Acceptance not verified active/encrypted; preserve pending state")
        client.identity.pop("pending_handshake")
        client.identity.pop("pending_inviter")
        store.save(client.identity)
        return {"handshake_id": hid, "status": "active", "enc_capable": True}
