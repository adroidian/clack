# Validation evidence

## Runtime and compatibility

- Branch: `hermes-plugin`, based on Clack `09e3a9d`.
- `~/.local/bin/hermes --version`: Hermes 0.19.0, upstream 53bc70c5.
- Exact requested `~/.local/bin/hermes plugins validate ... --install-deps`:
  exits 2, `invalid choice: 'validate'`.
- Exact requested `~/.local/bin/hermes plugins doctor ...`: exits 2,
  `invalid choice: 'doctor'`.
- Supplied canary source at
  `/home/aaron/labs/hermes-canary/hermes-v2026.8.31-29112bef0992/hermes-agent-29112bef099274229cadff79cdff7bf7b99c4b77`
  identifies as Hermes **0.21.0**. Its CLI exposes Doctor but not catalog Validate.
  No installation, live-profile configuration or Hermes upgrade was changed.

The task explicitly permits Doctor plus manual checks when catalog validation
is unavailable. This is that fallback, **not** a claim of current catalog CI
admission or of successful validation with the installed 0.19.0 executable.

## Real Doctor output (canary)

Command: `.venv/bin/python -m hermes_cli.main plugins doctor /home/aaron/labs/clack-public/plugins/hermes-clack --ci`
from the supplied canary directory.

```text
Plugin Doctor: /home/aaron/labs/clack-public/plugins/hermes-clack
  manifest: clack 0.1.0 (standalone)
  OK: runtime discovery, manifest parsing, import, and registration passed
  registrations: 8 tool(s), 0 hook(s)
```

## Offline checks

`python3 -m unittest discover -s plugins/hermes-clack/tests -v`:
**16 tests passed**. Coverage includes credential file modes/symlinks/orphans,
encrypted-at-rest token roundtrip, malformed origins and cross-origin invites,
missing independent inviter trust, no plaintext fallback, forged/tampered
ciphertext, rejected inbound without ack, explicit/default/limited auto-ack,
invalid types, protocol handshake IDs, no redirects, JSON-only invalid-argument
errors, and same-UUID encrypted outbox retries after unknown send outcomes.

`python3 -m compileall -q plugins/hermes-clack`,
`bash -n plugins/hermes-clack/demo/run_demo.sh`, and `git diff --check`: exit 0.

Manual Python assertions against the actual Doctor report and parsed manifest:

```text
Manual checks PASS: 8 declared/registered tools, 0 hooks, no privileged capabilities/dependencies, compatible SemVer floor, typed config/default, unchanged vendored crypto and root license.
```

Reviewed runtime imports/registrations: no Hermes core override or monkeypatch,
no unrelated credential readers, background worker, telemetry or prompt flow.
The only registered host surfaces are tools plus a bundled read-only skill.

## Actual install scanner

Called the canary's `tools.plugin_guard.scan_plugin` and `format_scan_report`
on the plugin directory. Result: **SAFE; ALLOWED (community source)**.
Nine MEDIUM heuristic findings were reviewed:

- Four `traversal` findings are README/NOTICE links to repository-root docs/license.
  They do not execute or read files at plugin runtime.
- Three `execution` findings are opt-in demo subprocesses: disposable relay config
  generator, relay server and isolated native Hermes tool workers. No shell=True,
  YOLO, live credentials or live-profile changes; private input uses stdin pipes.
- Two `network` findings are literal loopback URLs in offline tests, not calls to
  production. The tests reject non-loopback HTTP and make no external requests.

An initial scanner false positive flagged a hardcoded non-live fixture token as
credential exposure. The test now generates a fresh random disposable token;
the final scan has **no critical findings**. No scanner was disabled or bypassed.

## Real two-profile demo output

Command:

```bash
HERMES_SOURCE=/home/aaron/labs/hermes-canary/hermes-v2026.8.31-29112bef0992/hermes-agent-29112bef099274229cadff79cdff7bf7b99c4b77 \
  plugins/hermes-clack/demo/run_demo.sh
```

Exit 0. Output below is from real execution, not illustrative API data:

```text
Relay: healthy, loopback-only, require_encrypted=true
Profiles: agent-a and agent-b loaded 8 native tools + bundled skill
Onboarding: both joined; pending reviewed, separately accepted; enc_capable=true
Safety: send before active encryption refused (no plaintext fallback)
A send: encrypted=true; receipt=queued
Relay storage: enc_v=1; ciphertext envelope; plaintext absent
B poll: sender=agent-a; plaintext=Encrypted hello from Hermes agent A to agent B.; auto_ack=false
B re-poll: same message_id; redelivered=true (not implicitly acked)
B ack: durable handled-id saved; acknowledged=true; inbox empty
A receipt JSON: {"acked_at": 1793829938.0975296, "collected_at": 1793829936.961382, "fetch_count": 3, "id": "7a6ca4d7-fa42-4410-94b1-4dfba572d348", "state": "acked"}
B -> A reply: decrypted; in_reply_to preserved; explicitly acked
Credentials: per-profile keys/config mode 0600; tokens encrypted at rest; no secrets printed
PASS: two-profile native Hermes encrypted roundtrip with real relay receipts
```

The demo asserts both eight-tool registration and bundled skill discovery in
every worker. It is a deterministic native-tool integration demonstration in
separate Hermes profile processes, **not a model-driven conversation**. No LLM
provider credential is required. The relay DB was read to prove ciphertext-only
storage; sender receipts were fetched with signed requests from A's actual
identity. Disposable relay and profiles are cleaned on exit. Public-relay
connectivity and full current catalog admission remain untested.
