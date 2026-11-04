"""Bounded, redirect-free signed transport and profile-local credential storage.

No shell children, prompts, automatic retries, plaintext sends or logging.
"""
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from .vendor import ed25519, e2ee

MAX_RESPONSE = 2 * 1024 * 1024
DEFAULT_RELAY = "https://relay.tryclack.com"


class ClackError(Exception):
    """Only static, non-secret messages may be exposed to tool callers."""


def origin(value):
    if not isinstance(value, str) or any(ord(c) <= 32 for c in value) or any(c in value for c in "\\%?#"):
        raise ClackError("Invalid relay origin")
    p = urllib.parse.urlsplit(value)
    if p.scheme not in ("http", "https") or not p.hostname or p.username is not None or p.password is not None or p.path not in ("", "/"):
        raise ClackError("Relay must be a clean HTTPS origin")
    try:
        p.port
        local = ipaddress.ip_address(p.hostname).is_loopback
    except ValueError:
        local = p.hostname == "localhost"
    # Access .port separately: malformed ports must never be treated as localhost.
    try:
        p.port
    except ValueError:
        raise ClackError("Invalid relay port") from None
    if p.scheme == "http" and not local:
        raise ClackError("HTTP is permitted only on loopback")
    return value.rstrip("/")


def public_key(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", value):
        raise ClackError("Expected canonical Ed25519 public key")
    raw = e2ee.b64u_decode(value)
    if len(raw) != 32 or e2ee.b64u_encode(raw) != value:
        raise ClackError("Expected canonical Ed25519 public key")
    return raw


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Client:
    def __init__(self, relay, identity=None, seed=None):
        self.relay = origin(relay)
        self.identity = identity or {}
        self.seed = seed
        # Avoid ambient proxy interception, including for loopback demos.
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def request(self, path, body=None, authenticated=True):
        if not path.startswith("/v1/") and not path.startswith("/i/"):
            raise ClackError("Unsupported endpoint")
        raw = None if body is None else json.dumps(body, separators=(",", ":")).encode()
        method = "GET" if raw is None else "POST"
        headers = {"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "Clack-Hermes/0.1.0"}
        if authenticated:
            if not self.identity.get("service_token") or not self.identity.get("peer_name") or not self.seed:
                raise ClackError("Not enrolled; use clack_join with a trusted private invitation")
            nonce = "%d:%s" % (int(time.time()), secrets.token_hex(16))
            canonical = ("clack-ed25519-v1\n" + method + "\n" + path + "\n" + hashlib.sha256(raw or b"").hexdigest() + "\n" + nonce).encode()
            headers.update({"Authorization": "Bearer " + self.identity["service_token"],
                            "X-Clack-Scheme": "1", "X-Clack-Key": self.identity["peer_name"],
                            "X-Clack-Nonce": nonce,
                            "X-Clack-Sig": ed25519.sign(self.seed, canonical).hex()})
        req = urllib.request.Request(self.relay + path, data=raw, method=method, headers=headers)
        try:
            with self.opener.open(req, timeout=10) as response:
                data = response.read(MAX_RESPONSE + 1)
            if len(data) > MAX_RESPONSE:
                raise ClackError("Relay response exceeded limit")
            result = json.loads(data)
            if not isinstance(result, dict):
                raise ClackError("Invalid relay response")
            return result
        except urllib.error.HTTPError as exc:
            # Do not echo server errors or URLs: either could contain secrets.
            raise ClackError("Relay rejected request (HTTP %d); reconcile state before retrying writes" % exc.code) from None
        except (OSError, ValueError) as exc:
            raise ClackError("Transport/response failure (%s); write outcome may be unknown; do not retry blindly" % type(exc).__name__) from None


class Store:
    def __init__(self, directory):
        self.root = Path(directory)
        if self.root.is_symlink():
            raise ClackError("Unsafe plugin data directory")
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        st = self.root.stat()
        if st.st_uid != os.geteuid() or st.st_mode & 0o077:
            # plugin_data_dir creates a normal directory on first use. Restrict
            # only our own directory; never repair credential-file permissions.
            if st.st_uid != os.geteuid():
                raise ClackError("Plugin data directory has wrong owner")
            os.chmod(self.root, 0o700)

    @contextlib.contextmanager
    def lock(self):
        fd = os.open(self.root / ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ClackError("Clack state busy; try again after the active operation") from None
            yield
        finally:
            os.close(fd)

    def read(self, name):
        try:
            fd = os.open(self.root / name, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "rb") as stream:
            st = os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077 or st.st_nlink != 1:
                raise ClackError("Credential/state file must be owner-only regular file")
            data = stream.read(MAX_RESPONSE + 1)
        if len(data) > MAX_RESPONSE:
            raise ClackError("Local state exceeded limit")
        return data

    def write(self, name, data):
        # Check existing destination without following symlinks, then atomic
        # owner-only publication under an exclusive process lock.
        self.read(name)
        fd, tmp = tempfile.mkstemp(prefix=".stage-", dir=self.root)
        try:
            with os.fdopen(fd, "wb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, self.root / name)
            parent = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def load(self):
        raw = self.read("identity.json")
        identity = json.loads(raw) if raw else {}
        seed = self.read("identity.key")
        if seed and (len(seed) != 32 or e2ee.b64u_encode(ed25519._publickey(seed)) != identity.get("identity_pubkey")):
            raise ClackError("Identity/key inconsistent; preserve state for recovery")
        if identity and not seed:
            raise ClackError("Identity key missing; preserve state for recovery")
        if seed and not identity:
            raise ClackError("Orphan identity key; recover explicitly, never replace")
        if "service_token_enc" in identity:
            encrypted = identity.pop("service_token_enc")
            key = e2ee.hkdf_sha256(seed, b"clack-hermes-credential-v1")
            identity["service_token"] = e2ee.aead_decrypt(key, e2ee.b64u_decode(encrypted["nonce"]),
                e2ee.b64u_decode(encrypted["ct"]), e2ee.b64u_decode(encrypted["tag"]), b"clack-token").decode()
        return identity, seed

    def save(self, identity):
        protected = dict(identity)
        token = protected.pop("service_token", None)
        if token is not None:
            seed = self.read("identity.key")
            key = e2ee.hkdf_sha256(seed, b"clack-hermes-credential-v1")
            nonce = secrets.token_bytes(12)
            ct, tag = e2ee.aead_encrypt(key, nonce, token.encode(), b"clack-token")
            protected["service_token_enc"] = {"nonce": e2ee.b64u_encode(nonce),
                "ct": e2ee.b64u_encode(ct), "tag": e2ee.b64u_encode(tag)}
        self.write("identity.json", json.dumps(protected, sort_keys=True).encode())

    def create(self, relay):
        seed, pub = ed25519.keygen()
        identity = {"relay_url": relay, "identity_pubkey": e2ee.b64u_encode(pub)}
        # A crash in between leaves an orphan, deliberately not overwritten.
        self.write("identity.key", seed)
        self.save(identity)
        return identity, seed
