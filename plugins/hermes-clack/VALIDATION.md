# Validation evidence — adversarial fixes

Branch: `hermes-plugin`; fixes based on `b66e7bd1783e116dc0fac649f788014a094ce7c5`.
No push, public relay mutation, live-profile mutation or dependency installation.

## What was attacked and repaired

- **F1 — oversized inbox and poison-prefix starvation.** Forty legal 40,000-byte
  messages produce an envelope response above the client's 2 MiB cap. One hundred
  undecryptable messages previously concealed later valid mail indefinitely.
  `relay.py` now offers additive `limit=1..20` and URL-encoded JSON `after`
  parameters on `/v1/poll`. Default requests retain the old unpaginated shape.
  Bounded responses advertise `pagination=created_at_id_v1` and `next_cursor`;
  ordering is `(created_at,id)` and a deleted/acked cursor row is not required.
  The plugin requests at most ten rows per page, scans at most twenty pages per
  invocation, fsyncs per-ID dead letters/reasons and a rejected-prefix cursor,
  and never auto-acks rejected mail. A later invocation resumes after a scan
  budget is exhausted. Small legacy responses are filtered locally; oversized
  legacy inboxes require a relay upgrade, not an unsafe response-cap bypass.
- **F2 — permanently blocking uncertain-send outbox.** A saved ciphertext/UUID
  now reconciles before the current active-handshake gate, so dedup can succeed
  even after revocation. Definitive `/v1/send` 4xx responses durably record a
  rejection receipt before clearing the slot. Transport/5xx/missing receipt
  responses retain the same UUID. A 4xx from the identity challenge does NOT
  discard an unsent outbox. `clack_reconcile` exposes status, explicit retry and
  explicit release. Release records that delivery may already have happened;
  the intentionally single outbox can then admit another peer. No automatic
  UUID replacement or plaintext fallback was introduced.
- **F3 — auto-ack plaintext loss on readback failure.** Successfully decrypted
  returned messages are fsynced atomically as owner-only `delivered-UUID.json`
  before any ack request. A journal write failure prevents ack. Ack/readback
  uncertainty returns the local plaintext and warning, not a bare error.
  Partial HTTP reads are translated into safe transport errors as well.
- **F4 — missing relay identity pinning.** Every sensitive request, including
  tokenless enrollment/redeem, first makes a credential-free fresh 32-byte nonce
  challenge. RSA-2048 PKCS#1 v1.5/SHA-256, exact nonce, algorithm and expected
  public key are verified. First contact requires independently provisioned
  `relay_pubkey`; no silent TOFU, stored-token bypass or unavailable-identity
  downgrade exists. The origin-bound pin is atomically saved mode 0600.
  Replay, bad signature, wrong algorithm, mismatch, redirect and unavailability
  all prevent transmission of the sensitive request. TLS remains primary
  destination authentication; nonce proofs are proxyable.
- **F5 — exact invitation and row isolation.** Invitation readback checks the
  exact active `invite_id`, max uses and expiry, and the URL's decoded ID must
  match the minted ID. Substrings and unrelated JSON fields are not evidence.
  Null/string/list inbox rows are rejected individually. The bundled skill now
  states the real 10-second socket timeout and explicitly disclaims a hard
  whole-tool deadline against slow-drip responses.
- **Catalog rule 9 — demo private imports.** Removed direct `PluginManager` and
  private tool-registry imports from `demo/worker.py`. A disposable demo-driver
  plugin registers a CLI command through public `ctx.register_cli_command` and
  dispatches through public `ctx.dispatch_tool`; the parent invokes the public
  `python -m hermes_cli.main clack-demo-turn` CLI. The demo no longer claims to
  inspect skill discovery through private internals; runtime/skill registration
  is covered by Doctor. A regression checks public-seam registration/dispatch.

## Red phase against the original implementation

Loaded original handlers directly from `git show b66e7bd:plugins/hermes-clack/tools.py`
in memory, without changing the checkout. Six selected new regressions all
failed against the old implementation: bounded inbox, poison prefix, revoked
pair retry, journal-before-ack, non-object inbox rows and invitation substring.
A seventh regression reproduced an ack that committed followed by a dropped
readback: the original handler raised and lost the returned plaintext.

A separate original-transport probe loaded `b66e7bd`'s client in memory: its
first request transmitted a bearer header and body without any identity
challenge. Current transport tests instead observe the credential-free nonce
request first and no sensitive request at all when verification fails.

## Green phase

Command from repository root:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s plugins/hermes-clack/tests -v
```

**38 tests passed: all original 16 plus 22 new regressions.**

The new live-relay test launches the actual unmodified-startup relay with a
throwaway configuration and RSA identity, inserts 100 bad envelopes followed
by 40 legal encrypted 40 KB messages, and uses real signed HTTP requests. It
first reproduces the unlimited-response cap error, verifies malformed
pagination returns 400, then successfully decrypts/journals/acks all 40 valid
messages while all 100 rejections remain unacked. Helper-level tests also cover
stable cursor continuation after deletion, recipient isolation and default
unpaginated retrieval. All test network traffic is loopback only.

Additional checks (exit 0):

```bash
python3 -m compileall -q plugins/hermes-clack relay.py
bash -n plugins/hermes-clack/demo/run_demo.sh
git diff --check
cmp e2ee.py plugins/hermes-clack/vendor/e2ee.py
cmp ed25519.py plugins/hermes-clack/vendor/ed25519.py
```

Vendored crypto remains byte-identical to repository-root copies.

## Real public-seam demo

`bash plugins/hermes-clack/demo/run_demo.sh` exits **0** with:

```text
Relay: healthy, loopback-only, require_encrypted=true
Profiles: agent-a and agent-b; native dispatch via public CLI/PluginContext
Relay identity: fresh-nonce RSA proof before requests; independent pins persisted mode 0600
Onboarding: both joined; pending reviewed, separately accepted; enc_capable=true
Safety: send before active encryption refused (no plaintext fallback)
A send: encrypted=true; receipt=queued
Relay storage: enc_v=1; ciphertext envelope; plaintext absent
B poll: sender=agent-a; plaintext=Encrypted hello from Hermes agent A to agent B.; auto_ack=false
B re-poll: same message_id; redelivered=true (not implicitly acked)
B ack: durable handled-id saved; acknowledged=true; inbox empty
A receipt JSON: {"acked_at": 1793831315.4922605, "collected_at": 1793831251.7908206, "fetch_count": 3, "id": "17f984bb-c0c0-442f-bc75-83f66f585648", "state": "acked"}
B -> A reply: decrypted; in_reply_to preserved; explicitly acked
Credentials: per-profile keys/config mode 0600; tokens encrypted at rest; no secrets printed
PASS: two-profile native Hermes encrypted roundtrip with real relay receipts
```

The demo provisions pins directly from the disposable relay operator's local
configuration, not untrusted endpoint discovery. Both profiles' saved pins are
asserted mode 0600 and equal the actual operator key. It deliberately waits 61
seconds once to honor the relay's unchanged 30 identity challenges/IP/minute
limit; production clients fail closed on that rate limit rather than skipping
verification. This is deterministic public-CLI/native-tool execution, not an
LLM conversation. No model/provider credentials are used.

## Runtime and catalog limitations

The supplied Hermes 0.21.0 canary at
`/home/aaron/labs/hermes-canary/hermes-v2026.8.31-29112bef0992/hermes-agent-29112bef099274229cadff79cdff7bf7b99c4b77`
is importable by this shell. Current Doctor command:

```bash
python3 -m hermes_cli.main plugins doctor /home/aaron/labs/clack-public/plugins/hermes-clack --ci
```

Actual output:

```text
Plugin Doctor: /home/aaron/labs/clack-public/plugins/hermes-clack
  manifest: clack 0.1.0 (standalone)
  OK: runtime discovery, manifest parsing, import, and registration passed
  registrations: 9 tool(s), 0 hook(s)
```

The installed `~/.local/bin/hermes` was previously verified as 0.19.0 without
Doctor/Validate; the supplied canary has Doctor, not the current catalog
Validate CLI. The parent reports separate real catalog validation; it is not
represented here as a fresh run of that validator. The old scanner evidence
from before these fixes is not a current-code scanner certification. Re-run
current catalog/scanner checks on the final commit before publication.

The single outbox, owner-managed plaintext delivery-journal retention, legacy
relay upgrade requirement for oversized inboxes, socket-timeout limitation,
Linux file semantics, and independent first-contact relay-key provisioning are
intentional and documented. No protocol change beyond additive polling
parameters/response metadata was needed. Only `relay.py` and the additive
`CLIENT_CONTRACT.md` section changed outside this plugin directory.
