"""Attack reproductions: oversized inbox, poisoned prefix, lost replies and relay impostors."""
import ast
import base64
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sqlite3
import os
import socket
import subprocess
import sys
import time
import urllib.request
import http.client
import threading
import unittest
import urllib.error
import urllib.parse
from unittest.mock import patch
import uuid

import test_clack as base
c, t, e, ed = base.c, base.t, base.e, base.ed
ROOT = Path(__file__).resolve().parents[3]


class PagedClient(base.FakeClient):
    def request(self, path, body=None, authenticated=True):
        if path.startswith('/v1/poll'):
            self.calls.append((path, body))
            qs = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)
            size = int(qs.get('limit', ['10'])[0])
            after = json.loads(qs['after'][0]) if 'after' in qs else None
            rows = sorted(self.inbox, key=lambda m: (m['sent_at'], m['id']))
            if after:
                rows = [m for m in rows if [m['sent_at'], m['id']] > after]
            rows = rows[:size]
            return {'messages': rows, 'pagination': 'created_at_id_v1',
                    'next_cursor': [rows[-1]['sent_at'], rows[-1]['id']] if rows else after}
        return super().request(path, body, authenticated)


def mail(client, text=b'valid', timestamp=1000):
    pub = e.b64u_decode(client.identity['identity_pubkey'])
    env = e.encrypt_envelope('alice', 'bob', e.ed25519_pub_to_x25519_pub(pub), text)
    return {'id': str(uuid.uuid4()), 'from': 'alice', 'text': json.dumps(env),
            'enc_v': 1, 'sent_at': timestamp}


class RegressionTests(unittest.TestCase):
    setUp = base.SafetyTests.setUp

    def test_f1_large_legal_inbox_is_downloaded_in_bounded_pages(self):
        client = PagedClient()
        # Reuse ciphertext to keep this a transport-size attack, not a crypto benchmark.
        template = mail(client, b'x' * 40000)
        client.inbox = [dict(template, id=str(uuid.uuid4()), sent_at=n) for n in range(40)]
        self.assertGreater(len(json.dumps({'messages': client.inbox}).encode()), c.MAX_RESPONSE)
        original = client.request
        def capped(path, body=None, authenticated=True):
            result = original(path, body, authenticated)
            self.assertLessEqual(len(json.dumps(result).encode()), c.MAX_RESPONSE)
            return result
        client.request = capped
        result = self.tools.clack_poll({'limit': 40, 'auto_ack': True}, self.store, client)
        self.assertEqual(len(result['messages']), 40)
        self.assertEqual(client.inbox, [])
        self.assertEqual(result['messages'][0]['plaintext'], 'x' * 40000)

    def test_f1_poison_prefix_quarantined_durably_never_autoacked(self):
        client = PagedClient()
        poison = [{'id': str(uuid.uuid4()), 'text': '{}', 'from': 'alice',
                   'enc_v': 1, 'sent_at': n} for n in range(100)]
        good = mail(client, timestamp=101)
        client.inbox = poison + [good]
        result = self.tools.clack_poll({'auto_ack': True}, self.store, client)
        self.assertEqual([m['message_id'] for m in result['messages']], [good['id']])
        self.assertEqual(len(client.inbox), 100)
        for row in poison:
            dead = json.loads(self.store.read('dead-' + row['id'] + '.json'))
            self.assertEqual(dead['message_id'], row['id'])
            self.assertIn('not acknowledged', dead['reason'])
        # New instance/process uses the durable cursor, not an in-memory skip set.
        client.calls.clear()
        self.assertEqual(t.ClackTools(base.Context()).clack_poll({}, c.Store(self.store.root), client)['rejected'], [])
        self.assertIn('&after=', client.calls[0][0])

    def test_f1_scan_budget_resumes_across_polls(self):
        client = PagedClient()
        client.inbox = [{'id': str(uuid.uuid4()), 'enc_v': 0, 'sent_at': n} for n in range(205)]
        good = mail(client, timestamp=206)
        client.inbox.append(good)
        first = self.tools.clack_poll({}, self.store, client)
        self.assertEqual(len(first['rejected']), 200)
        second = self.tools.clack_poll({}, self.store, client)
        self.assertEqual(second['messages'][0]['message_id'], good['id'])

    def test_f1_legacy_relay_filters_poison_before_limit(self):
        client = base.FakeClient()
        client.inbox = [{'id': str(uuid.uuid4()), 'enc_v': 0} for _ in range(100)] + [mail(client)]
        result = self.tools.clack_poll({'limit': 1}, self.store, client)
        self.assertEqual(len(result['messages']), 1)
        self.assertEqual(len(result['rejected']), 100)

    def test_f3_ack_readback_failure_returns_journaled_plaintext(self):
        client = base.FakeClient()
        row = mail(client)
        client.inbox = [row]
        original = client.request
        def fails_after_ack(path, body=None, authenticated=True):
            if path == '/v1/ack':
                saved = json.loads(self.store.read('delivered-' + row['id'] + '.json'))
                self.assertEqual(saved['plaintext'], 'valid')
            elif path.startswith('/v1/poll') and not client.inbox:
                raise c.ClackError('Transport failure')
            return original(path, body, authenticated)
        client.request = fails_after_ack
        result = self.tools.clack_poll({'auto_ack': True}, self.store, client)
        self.assertEqual(result['messages'][0]['plaintext'], 'valid')
        self.assertIn('uncertain', result['warning'])
        self.assertEqual(client.inbox, [])
        self.assertEqual((self.store.root / ('delivered-' + row['id'] + '.json')).stat().st_mode & 0o777, 0o600)

    def test_f3_lost_autoack_readback_response_still_returns_local_result(self):
        client = base.FakeClient()
        row = mail(client)
        client.inbox = [row]
        original = client.request
        def lost_readback(path, body=None, authenticated=True):
            if path.startswith('/v1/poll') and not client.inbox:
                raise c.ClackError('Readback connection dropped after ack committed')
            return original(path, body, authenticated)
        client.request = lost_readback
        result = self.tools.clack_poll({'auto_ack': True}, self.store, client)
        self.assertEqual(client.inbox, [])
        self.assertEqual(result['messages'][0]['plaintext'], 'valid')
        self.assertTrue(result['warning'])

    def test_demo_uses_public_cli_context_seams_not_private_core_imports(self):
        worker = ROOT / 'plugins/hermes-clack/demo/worker.py'
        tree = ast.parse(worker.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                self.assertNotIn(node.module, ('hermes_cli.plugins', 'tools.registry'))
        registrations, dispatched = [], []
        class PublicContext:
            def register_cli_command(inner, **kwargs):
                registrations.append(kwargs)
            def dispatch_tool(inner, name, args):
                dispatched.append((name, args))
                return json.dumps({'ok': True})
        namespace = {}
        exec(compile(tree, str(worker), 'exec'), namespace)
        namespace['register'](PublicContext())
        with patch('sys.stdin', io.StringIO('{"tool":"clack_reconcile","args":{"action":"status"}}')), patch('sys.stdout', new_callable=io.StringIO) as output:
            registrations[0]['handler_fn'](None)
        self.assertEqual(json.loads(output.getvalue()), {'ok': True})
        self.assertEqual(dispatched, [('clack_reconcile', {'action': 'status'})])

    def test_f3_journal_failure_prevents_ack(self):
        client = base.FakeClient()
        client.inbox = [mail(client)]
        with patch.object(self.store, 'write', side_effect=OSError('disk full')):
            with self.assertRaises(OSError):
                self.tools.clack_poll({'auto_ack': True}, self.store, client)
        self.assertFalse(any(path == '/v1/ack' for path, _ in client.calls))

    def pending(self):
        client = base.FakeClient(rows=[{'peer': 'alice', 'status': 'revoked'}])
        body = {'id': str(uuid.uuid4()), 'to': 'alice', 'enc': {'ct': 'already encrypted'}}
        pending = {'body': body, 'digest': 'unknown'}
        self.store.write('outbox.json', json.dumps(pending).encode())
        return client, pending

    def test_f2_revoked_pair_reconciles_before_handshake_gate(self):
        client, pending = self.pending()
        body = pending['body']
        args = {'to': 'alice', 'text': 'same request'}
        import hmac
        pending['digest'] = hmac.new(client.seed, json.dumps(['alice', args['text'], None]).encode(), hashlib.sha256).hexdigest()
        self.store.write('outbox.json', json.dumps(pending).encode())
        def dedup(path, payload=None, authenticated=True):
            client.calls.append((path, payload))
            if path == '/v1/send':
                self.assertEqual(payload, body)
                return {'accepted': True, 'id': body['id']}
            if path.startswith('/v1/receipts'):
                return {'receipts': [{'id': body['id'], 'state': 'queued'}]}
            self.fail('Handshake gate reached before dedup')
        client.request = dedup
        self.assertEqual(self.tools.clack_send(args, self.store, client)['message_id'], body['id'])
        self.assertIsNone(json.loads(self.store.read('outbox.json')))

    def test_f2_definitive_4xx_releases_with_receipt_uncertain_5xx_preserves(self):
        for status in (400, 403, 409, 429, 500):
            with self.subTest(status=status):
                client, pending = self.pending()
                client.request = lambda *a, **kw: (_ for _ in ()).throw(c.RelayRejected(status, send_rejection=True))
                with self.assertRaises(c.RelayRejected):
                    self.tools.clack_reconcile({'action': 'retry'}, self.store, client)
                remains = json.loads(self.store.read('outbox.json'))
                self.assertEqual(remains is not None, status == 500)
                if status < 500:
                    receipt = json.loads(self.store.read('send-' + pending['body']['id'] + '.json'))
                    self.assertEqual(receipt['http_status'], status)

    def test_f2_challenge_rejection_does_not_discard_unsent_outbox(self):
        client, pending = self.pending()
        client.request = lambda *a, **kw: (_ for _ in ()).throw(c.RelayRejected(429))
        with self.assertRaises(c.RelayRejected):
            self.tools.clack_reconcile({'action': 'retry'}, self.store, client)
        self.assertEqual(json.loads(self.store.read('outbox.json')), pending)

    def test_f2_explicit_release_unblocks_other_peer_without_network(self):
        client, pending = self.pending()
        status = self.tools.clack_reconcile({}, self.store, client)
        self.assertTrue(status['pending'])
        self.assertNotIn('body', status)
        released = self.tools.clack_reconcile({'action': 'release'}, self.store, client)
        self.assertTrue(released['delivery_may_have_occurred'])
        self.assertEqual(client.calls, [])
        self.assertFalse(self.tools.clack_reconcile({}, self.store, client)['pending'])
        # A different peer can now enter the normal gate (rather than the outbox block).
        with self.assertRaisesRegex(c.ClackError, 'plaintext fallback refused'):
            self.tools.clack_send({'to': 'charlie', 'text': 'new'}, self.store, client)

    def test_f5_nonobject_rows_are_isolated(self):
        client = base.FakeClient(inbox=[None, 'untrusted', []])
        client.inbox.append(mail(client))
        result = self.tools.clack_poll({'auto_ack': False}, self.store, client)
        self.assertEqual(len(result['rejected']), 3)
        self.assertEqual(len(result['messages']), 1)

    def test_f5_invitation_substring_is_not_exact_record(self):
        client = base.FakeClient()
        handle = e.b64u_encode(bytes(range(16)))
        link_id = str(uuid.UUID(bytes=bytes(range(16))))
        minted = {'link': client.relay + '/i/' + handle + '#' + e.b64u_encode(bytes(range(32))),
                  'link_id': link_id, 'mode': 'private_invitation', 'max_uses': 1}
        for listed in ({'invites': [{'invite_id': 'prefix' + link_id, 'status': 'active', 'max_uses': 1}]},
                       {'invites': [], 'unrelated': link_id},
                       {'invites': [{'invite_id': link_id, 'status': 'active', 'max_uses': 1, 'exp': 123}]},
                       {'invites': [{'invite_id': link_id, 'status': 'revoked', 'max_uses': 1}]}):
            client.request = lambda path, body=None: listed if path.endswith('/list') else minted
            with self.assertRaisesRegex(c.ClackError, 'Invitation readback failed'):
                self.tools.clack_invite({}, self.store, client)
        exact = {'invites': [{'invite_id': link_id, 'status': 'active', 'max_uses': 1}]}
        client.request = lambda path, body=None: exact if path.endswith('/list') else minted
        self.assertEqual(self.tools.clack_invite({}, self.store, client)['link_id'], link_id)
        wrong_record = dict(minted, link_id=str(uuid.uuid4()))
        client.request = lambda path, body=None: exact if path.endswith('/list') else wrong_record
        with self.assertRaisesRegex(c.ClackError, 'link and record ID differ'):
            self.tools.clack_invite({}, self.store, client)

    def test_f5_skill_does_not_claim_hard_deadline(self):
        skill = (ROOT / 'plugins/hermes-clack/skills/clack-messaging/SKILL.md').read_text()
        self.assertIn('socket timeout', skill)
        self.assertIn('not a hard', skill)


class RelayPaginationTests(unittest.TestCase):
    def test_f1_actual_relay_query_defaults_bounded_and_cursor_after_deleted_row(self):
        # Execute the actual relay helper without importing its startup side effects.
        tree = ast.parse((ROOT / 'relay.py').read_text())
        function = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'fetch_pending')
        db = sqlite3.connect(':memory:')
        self.addCleanup(db.close)
        db.execute('CREATE TABLE messages(id TEXT PRIMARY KEY, sender, recipient, topic, text, in_reply_to, created_at, expires_at, collected_at, fetch_count, enc_v, acked_at)')
        for n in range(140):
            db.execute('INSERT INTO messages VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
                       (str(uuid.UUID(int=n+1)), 'alice', 'bob', 'hermes', 'x'*54000, None, n // 2, 9999, None, 0, 1, None))
        env = {'conn': db, 'db_lock': threading.Lock()}
        exec(compile(ast.Module(body=[function], type_ignores=[]), '<relay helper>', 'exec'), env)
        fetch = env['fetch_pending']
        self.assertEqual(len(fetch('bob', 0)), 140)
        self.assertGreater(len(json.dumps(fetch('bob', 0))), c.MAX_RESPONSE)
        first = fetch('bob', 0, limit=10)
        self.assertEqual(len(first), 10)
        cursor = [first[-1]['sent_at'], first[-1]['id']]
        db.execute('DELETE FROM messages WHERE id=?', (cursor[1],))
        second = fetch('bob', 0, limit=10, after=cursor)
        self.assertEqual(len(second), 10)
        self.assertTrue(all([m['sent_at'], m['id']] > cursor for m in second))
        self.assertEqual(fetch('other', 0, limit=10), [])


class RelayIdentityTests(unittest.TestCase):
    setUp = base.SafetyTests.setUp

    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('clack_test_init', ROOT / 'docker/init-config.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        cls.key = module.gen_rsa_key()
        cls.pub = {k: cls.key[k] for k in ('n', 'e')}

    def transport(self, mutation=None, failure=None):
        calls = []
        key = self.key
        class Opener:
            def open(inner, req, timeout):
                calls.append(req)
                if '/v1/identity?' not in req.full_url:
                    return io.BytesIO(b'{"ok":true}')
                self.assertIsNone(req.get_header('Authorization'))
                self.assertIsNone(req.data)
                if failure:
                    raise failure
                nonce = urllib.parse.parse_qs(urllib.parse.urlsplit(req.full_url).query)['nonce'][0]
                digest = bytes.fromhex('3031300d060960864801650304020105000420') + hashlib.sha256(bytes.fromhex(nonce)).digest()
                em = b'\x00\x01' + b'\xff' * (256-len(digest)-3) + b'\x00' + digest
                sig = pow(int.from_bytes(em, 'big'), int(key['d'], 16), int(key['n'], 16)).to_bytes(256, 'big')
                proof = {'nonce': nonce, 'algorithm': 'rsassa-pkcs1-v1_5-sha256',
                         'public_key': dict(self.pub), 'signature': base64.b64encode(sig).decode()}
                if mutation:
                    mutation(proof)
                return io.BytesIO(json.dumps(proof).encode())
        identity, seed = self.store.create(c.DEFAULT_RELAY)
        identity.update(peer_name='bob', service_token='disposable-' + uuid.uuid4().hex)
        client = c.Client(c.DEFAULT_RELAY, identity, seed, store=self.store, relay_pubkey=self.pub)
        client.opener = Opener()
        return client, calls

    def test_f4_fresh_challenge_each_request_and_durable_owner_only_pin(self):
        client, calls = self.transport()
        for _ in range(2):
            client.request('/v1/send', {'private': 'body'})
        self.assertEqual(len(calls), 4)
        self.assertNotEqual(calls[0].full_url, calls[2].full_url)
        self.assertIsNotNone(calls[1].get_header('Authorization'))
        pin = self.store.root / 'relay-pin.json'
        self.assertEqual(pin.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(pin.read_text())['public_key'], c.rsa_public_key(self.pub))
        client.relay_pubkey = None
        client.request('/v1/send', {'private': 'body'})  # stored pin works after restart/config omission

    def test_f4_replay_algorithm_bad_signature_and_key_mismatch_block_sensitive_io(self):
        mutations = [lambda p: p.update(nonce='00'*32), lambda p: p.update(algorithm='none'),
                     lambda p: p.update(signature=base64.b64encode(bytes(256)).decode()),
                     lambda p: p['public_key'].update(n=format(int(self.pub['n'],16)^2, 'x'))]
        for mutation in mutations:
            client, calls = self.transport(mutation=mutation)
            with self.assertRaises(c.ClackError):
                client.request('/v1/handshakes/redeem', {'k': 'secret', 'proof': 'secret'}, authenticated=False)
            self.assertEqual(len(calls), 1)
            self.assertIsNone(self.store.read('relay-pin.json'))

    def test_f4_unavailable_redirect_or_unprovisioned_identity_fails_closed(self):
        for error in (OSError('offline'), urllib.error.HTTPError('hidden', 503, '', {}, None),
                      urllib.error.HTTPError('hidden', 302, '', {}, None)):
            client, calls = self.transport(failure=error)
            with self.assertRaises(c.ClackError):
                client.request('/v1/enroll', {'proof': 'secret'}, authenticated=False)
            self.assertEqual(len(calls), 1)
        client, calls = self.transport()
        client.relay_pubkey = None
        with self.assertRaisesRegex(c.ClackError, 'Provision independently'):
            client.request('/v1/send', {'private': 'body'})
        self.assertEqual(calls, [])

    def test_f3_incomplete_http_read_is_a_safe_transport_error(self):
        client, calls = self.transport(failure=http.client.IncompleteRead(b'partial'))
        with self.assertRaisesRegex(c.ClackError, 'Transport/response failure'):
            client.request('/v1/poll?timeout=0&limit=10')
        self.assertEqual(len(calls), 1)

    def test_f4_saved_pin_mismatch_is_not_silently_replaced(self):
        client, calls = self.transport()
        client.request('/v1/send', {})
        before = self.store.read('relay-pin.json')
        client.relay_pubkey = dict(self.pub, n=format(int(self.pub['n'], 16)^2, 'x'))
        with self.assertRaisesRegex(c.ClackError, 'differs from durable pin'):
            client.request('/v1/send', {})
        self.assertEqual(self.store.read('relay-pin.json'), before)
        self.assertEqual(len(calls), 2)


class LiveRelayRegressionTests(unittest.TestCase):
    setUp = base.SafetyTests.setUp

    def test_f1_live_endpoint_bounds_download_quarantines_prefix_and_preserves_legacy(self):
        home = Path(self.tmp.name) / 'relay'
        home.mkdir()
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        url = 'http://127.0.0.1:' + str(port)
        env = dict(os.environ, CLACK_RELAY_BASE=str(home), CLACK_PORT=str(port),
                   CLACK_BIND='127.0.0.1', CLACK_BASE_URL=url)
        subprocess.run([sys.executable, str(ROOT / 'docker/init-config.py'), str(home / 'relay-config.json')],
                       env=env, check=True, capture_output=True, timeout=120)
        config = json.loads((home / 'relay-config.json').read_text())
        identity, seed = self.store.create(url)
        token = uuid.uuid4().hex + uuid.uuid4().hex
        identity.update(peer_name='bob', service_token=token)
        config.update(peers={'bob': token}, identity_pubkeys={'bob': identity['identity_pubkey']})
        (home / 'relay-config.json').write_text(json.dumps(config))
        server = subprocess.Popen([sys.executable, str(ROOT / 'relay.py')], env=env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(lambda: server.wait(timeout=10))
        self.addCleanup(server.terminate)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        deadline = time.monotonic() + 15
        while True:
            try:
                with opener.open(url + '/health', timeout=1) as response:
                    self.assertTrue(json.load(response)['ok'])
                break
            except OSError:
                if server.poll() is not None or time.monotonic() > deadline:
                    self.fail('Disposable relay failed readiness')
                time.sleep(0.05)
        pub = {k: config['identity_key'][k] for k in ('n', 'e')}
        client = c.Client(url, identity, seed, store=self.store, relay_pubkey=pub)
        template = mail(client, b'x' * 40000)
        timestamp = time.time()
        with sqlite3.connect(home / 'relay.db') as db:
            for n in range(140):
                db.execute('INSERT INTO messages(id,sender,recipient,topic,text,created_at,expires_at,enc_v) VALUES(?,?,?,?,?,?,?,?)',
                           (str(uuid.UUID(int=n+1)), 'alice', 'bob', 'hermes',
                            '{}' if n < 100 else template['text'], timestamp + n/1000, timestamp + 3600, 1))
        # Original unlimited behavior is still present, and reproduces >2MiB DoS.
        with self.assertRaisesRegex(c.ClackError, 'exceeded limit'):
            client.request('/v1/poll?timeout=0')
        for query in ('limit=0', 'limit=21', 'limit=abc', 'limit=10&after=oops', 'after=%5B0%2C%22x%22%5D',
                      'limit=10&after=' + urllib.parse.quote(json.dumps([10**400, 'x']))):
            with self.assertRaises(c.RelayRejected) as caught:
                client.request('/v1/poll?timeout=0&' + query)
            self.assertEqual(caught.exception.status, 400)
        page = client.request('/v1/poll?timeout=0&limit=10')
        self.assertEqual(page['pagination'], 'created_at_id_v1')
        self.assertEqual(len(page['messages']), 10)
        # Actual signed HTTP query, actual crypto and fsynced protected journal.
        result = self.tools.clack_poll({'limit': 40, 'auto_ack': True}, self.store, client)
        self.assertEqual(len(result['messages']), 40)
        self.assertEqual(len(result['rejected']), 100)
        self.assertIsNone(result['warning'])
        with sqlite3.connect(home / 'relay.db') as db:
            self.assertEqual(db.execute('SELECT count(*) FROM messages WHERE acked_at IS NULL').fetchone()[0], 100)
            self.assertEqual(db.execute('SELECT count(*) FROM messages WHERE acked_at IS NOT NULL').fetchone()[0], 40)


if __name__ == '__main__':
    unittest.main()
