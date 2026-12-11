"""Focused regression tests for poll refusal visibility and watch --test."""

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sqlite3
import sys
from unittest import TestCase
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]


def load_module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cli = load_module("poll_watch_cli", "relay-cli.py")
relay = load_module("poll_watch_relay", "relay.py")


class PollRejectionVisibility(TestCase):
    def test_rejection_entry_is_sanitized_and_acknowledgeable(self):
        entry = cli._poll_rejection_message({
            "id": "bad-id", "from": "tati", "peer_state": "capable",
            "code": "decrypt_failed",
            "reason": "decrypt failed: DecryptError: authentication failed",
        })
        self.assertEqual(entry["id"], "bad-id")
        self.assertEqual(entry["from"], "tati")
        self.assertEqual(entry["decrypt_error"], "decrypt_failed")
        self.assertNotIn("authentication failed", entry["decrypt_error"])
        self.assertTrue(entry["rejected"])
        self.assertNotIn("text", entry)
        self.assertNotIn("enc", entry)

    def test_poll_stdout_contains_rejection_in_messages(self):
        rejection = {"id": "bad-id", "from": "tati", "peer_state": "capable",
                     "code": "decrypt_failed", "reason": "decrypt failed: bad tag"}
        cfg = {"service_token": "token"}
        calls = []

        def fake_req(_cfg, method, path, body=None, base=None):
            calls.append((method, path, body))
            return 200, {"messages": [{"id": "wire-id", "text": "ciphertext"}]}

        stdout = io.StringIO()
        with patch.object(sys, "argv", ["relay-cli.py", "poll", "--timeout", "0"]), \
             patch.object(cli, "load_config", return_value=cfg), \
             patch.object(cli, "auth_token", return_value="token"), \
             patch.object(cli, "req", side_effect=fake_req), \
             patch.object(cli, "_e2ee_decrypt_poll_messages",
                          return_value=([], [rejection])), \
             contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(), 0)
        output = json.loads(stdout.getvalue())
        self.assertEqual(output["messages"], [{
            "id": "bad-id", "from": "tati", "peer_state": "capable",
            "decrypt_error": "decrypt_failed", "rejected": True,
        }])
        self.assertEqual(output["rejected"], [rejection])
        self.assertEqual(calls, [("GET", "/v1/poll?timeout=0", None)])

    def test_admission_assigns_only_stable_public_codes(self):
        cfg = {"peer_name": "kimi"}
        with patch.object(cli, "is_identity_cfg", return_value=True), \
             patch.object(cli, "signing_seed", return_value=b"seed"), \
             patch.object(cli.e2ee, "decrypt_envelope", side_effect=ValueError("secret detail")):
            kept, rejected = cli._e2ee_receive_admission(cfg, [
                {"id": "bad-json", "from": "tati", "enc_v": 1, "text": "{"},
                {"id": "bad-tag", "from": "tati", "enc_v": 1, "text": "{}"},
            ])
        self.assertEqual(kept, [])
        self.assertEqual([r["code"] for r in rejected],
                         ["malformed_envelope", "decrypt_failed"])
        self.assertEqual([cli._poll_rejection_message(r)["decrypt_error"] for r in rejected],
                         ["malformed_envelope", "decrypt_failed"])
        self.assertEqual(rejected[1]["reason"], "decrypt_failed")
        self.assertIn("secret detail", rejected[1]["detail"])


class WatchTestCommand(TestCase):
    def setUp(self):
        self.webhook = {"url": "http://100.118.158.58:7413/nudge",
                        "last_notified_at": None, "last_error": None}

    def test_success_checks_each_hop(self):
        calls = []

        def fake_req(_cfg, method, path, body=None, base=None):
            calls.append((method, path, body))
            if method == "GET":
                return 200, {"webhook": self.webhook}
            return 200, {"webhook": self.webhook,
                         "test": {"ok": True, "error": None, "notified_at": 123.0}}

        with patch.object(cli, "req", side_effect=fake_req):
            code, out = cli._cmd_watch_test({}, "http://relay")
        self.assertEqual(code, 200)
        self.assertTrue(out["ok"])
        self.assertEqual([c["step"] for c in out["checks"]],
                         ["relay", "subscription", "nudge"])
        self.assertEqual(calls, [
            ("GET", "/v1/watch", None),
            ("POST", "/v1/watch", {"test": True}),
        ])

    def test_relay_failure_stops_before_test_mutation(self):
        with patch.object(cli, "req", return_value=(503, {"error": "down"})) as request:
            code, out = cli._cmd_watch_test({})
        self.assertEqual(code, 503)
        self.assertEqual(out["failed_step"], "relay")
        request.assert_called_once()

    def test_missing_subscription_stops_before_test_mutation(self):
        with patch.object(cli, "req", return_value=(200, {"webhook": None})) as request:
            code, out = cli._cmd_watch_test({})
        self.assertEqual(code, 409)
        self.assertEqual(out["failed_step"], "subscription")
        request.assert_called_once()

    def test_delivery_failure_reports_exact_error(self):
        responses = [
            (200, {"webhook": self.webhook}),
            (200, {"webhook": self.webhook,
                   "test": {"ok": False, "error": "http_500", "notified_at": 123.0}}),
        ]
        with patch.object(cli, "req", side_effect=responses):
            code, out = cli._cmd_watch_test({})
        self.assertEqual(code, 502)
        self.assertEqual(out["failed_step"], "nudge")
        self.assertEqual(out["error"], "http_500")

    def test_old_relay_url_required_is_a_distinct_failed_step(self):
        responses = [
            (200, {"webhook": self.webhook}),
            (400, {"error": "url_required"}),
        ]
        with patch.object(cli, "req", side_effect=responses):
            code, out = cli._cmd_watch_test({})
        self.assertEqual(code, 501)
        self.assertEqual(out["failed_step"], "relay_lacks_watch_test")
        self.assertEqual(out["error"], "url_required")


class RelayWatchTestNudge(TestCase):
    def setUp(self):
        self.old_conn = getattr(relay, "conn", None)
        self.old_watch_test = dict(relay._last_watch_test)
        relay._last_watch_test.clear()
        relay.conn = sqlite3.connect(":memory:", check_same_thread=False)
        relay.conn.execute(
            "CREATE TABLE webhooks(peer TEXT PRIMARY KEY, url TEXT, "
            "created_at REAL, last_notified_at REAL, last_error TEXT)"
        )
        relay.conn.execute(
            "INSERT INTO webhooks VALUES('kimi', 'http://100.0.0.2/nudge', 1, NULL, NULL)"
        )
        relay.conn.commit()

    def tearDown(self):
        relay.conn.close()
        relay.conn = self.old_conn
        relay._last_watch_test.clear()
        relay._last_watch_test.update(self.old_watch_test)

    def test_worker_sends_watch_test_and_records_success(self):
        captured = {}

        class Response:
            status = 204
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False

        class Opener:
            def open(self, request, timeout):
                captured["body"] = json.loads(request.data)
                captured["timeout"] = timeout
                return Response()

        with patch.object(relay, "webhook_url_ok", return_value=True), \
             patch.object(relay.urllib.request, "build_opener", return_value=Opener()):
            result = relay._notify_worker(
                "kimi", "http://100.0.0.2/nudge", None, event="watch_test")
        self.assertEqual(captured["body"], {"event": "watch_test", "pending": None})
        self.assertTrue(result["ok"])
        self.assertIsNone(result["error"])
        row = relay.conn.execute(
            "SELECT last_notified_at, last_error FROM webhooks WHERE peer='kimi'"
        ).fetchone()
        self.assertEqual(row, (result["notified_at"], None))

    def test_worker_returns_and_records_http_failure(self):
        class Response:
            status = 500
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False

        class Opener:
            def open(self, request, timeout):
                return Response()

        with patch.object(relay, "webhook_url_ok", return_value=True), \
             patch.object(relay.urllib.request, "build_opener", return_value=Opener()):
            result = relay._notify_worker(
                "kimi", "http://100.0.0.2/nudge", None, event="watch_test")
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "http_500")
        self.assertEqual(relay.conn.execute(
            "SELECT last_error FROM webhooks WHERE peer='kimi'"
        ).fetchone()[0], "http_500")

    def _handler(self, body=None):
        handler = object.__new__(relay.Handler)
        handler.path = "/v1/watch"
        handler._read_json = lambda: body if body is not None else {"test": True}
        handler._require_auth = lambda: "kimi"
        handler._json = lambda status, response: setattr(self, "response", (status, response))
        return handler

    def test_authenticated_endpoint_uses_existing_registration(self):
        result = {"ok": True, "error": None, "notified_at": 123.0}
        with patch.object(relay, "_registration_fail_stop", return_value=None), \
             patch.object(relay, "_notify_worker", return_value=result) as worker:
            self._handler().do_POST()
        worker.assert_called_once_with(
            "kimi", "http://100.0.0.2/nudge", None, event="watch_test")
        self.assertEqual(self.response, (200, {
            "webhook": {"url": "http://100.0.0.2/nudge"}, "test": result,
        }))
        self.assertEqual(relay.conn.execute(
            "SELECT url FROM webhooks WHERE peer='kimi'"
        ).fetchone()[0], "http://100.0.0.2/nudge")

    def test_authenticated_endpoint_requires_registration(self):
        relay.conn.execute("DELETE FROM webhooks WHERE peer='kimi'")
        relay.conn.commit()
        with patch.object(relay, "_registration_fail_stop", return_value=None), \
             patch.object(relay, "_notify_worker") as worker:
            self._handler().do_POST()
        self.assertEqual(self.response, (409, {"error": "no_webhook_registered"}))
        worker.assert_not_called()

    def test_test_with_url_leaves_registration_unchanged(self):
        result = {"ok": True, "error": None, "notified_at": 123.0}
        with patch.object(relay, "_registration_fail_stop", return_value=None), \
             patch.object(relay, "_notify_worker", return_value=result):
            self._handler({"test": True, "url": "http://evil"}).do_POST()
        self.assertEqual(self.response[0], 200)
        self.assertEqual(relay.conn.execute(
            "SELECT url FROM webhooks WHERE peer='kimi'"
        ).fetchone()[0], "http://100.0.0.2/nudge")

    def test_test_endpoint_is_throttled_per_peer(self):
        result = {"ok": True, "error": None, "notified_at": 123.0}
        with patch.object(relay, "_registration_fail_stop", return_value=None), \
             patch.object(relay, "_notify_worker", return_value=result) as worker:
            self._handler().do_POST()
            self._handler().do_POST()
        self.assertEqual(self.response[0], 429)
        self.assertEqual(self.response[1]["error"], "watch_test_throttled")
        self.assertGreaterEqual(self.response[1]["retry_after"], 1)
        worker.assert_called_once()

    def test_worker_rechecks_loopback_without_mocked_url_guard(self):
        with patch.object(relay.urllib.request, "build_opener") as opener:
            result = relay._notify_worker(
                "kimi", "http://127.0.0.1/nudge", None, event="watch_test")
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "url_rejected_at_send")
        opener.assert_not_called()
        self.assertEqual(relay.conn.execute(
            "SELECT last_error FROM webhooks WHERE peer='kimi'"
        ).fetchone()[0], "url_rejected_at_send")


if __name__ == "__main__":
    import unittest
    unittest.main()
