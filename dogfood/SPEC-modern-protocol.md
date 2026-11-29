# Dogfood Spec — Modern Protocol Red-Team Grill (MCP 2026-07-28)

**Status:** proposed — no harness exists yet.
**Target:** `codex/release-0.11.0` at `a95cc03` (`a95cc03` → `b4b69e4` → `2691819` = `origin/codex/release-0.11.0`), worktree
`/home/dennisjcarroll/Desktop/projects/GLASSPORT/.worktrees/release-0.11.0`. Both commits are local only.
**Handoff:** GPT.
**Motivation:** every existing grill under `dogfood/` predates this commit. `mock_hostile_server.py`
and `driver.py` drive a legacy `initialize` handshake; `eval_hostile.py`, `eval_advise_redteam.py`
and the rest never exercise stateless `_meta`, multi-round-trip requests (MRTR), the tasks
extension, era negotiation, or detector engine `/4`. Unit tests cover the new surfaces in
`tests/test_modern_protocol.py`; no end-to-end adversarial round does.

This round closes that gap in the repo's established shape: a written brief, a deterministic
fixture server, an executable oracle fixed in advance, a findings document, and a second layer
that scores GPT-as-analyst. A failing oracle row is a **real glassport finding**, never a
reason to weaken the assertion.

---

## 1. Why a mock, and why two layers

The shipped code is the newest surface and the least battle-tested. It is also the part a red
team can exercise without network or API keys: the 2026-07-28 era is stateless, so a stdlib
JSONL stdio server can produce every interesting frame deterministically — forged `_meta`,
credential-shaped `inputRequests`, loops, task handles, terminal results, and malformed ids.
Runs are byte-for-byte reproducible and CI-ready.

Layer 1 asks: **does glassport see the right thing?** The oracle lists expected subcategory,
severity and wire seq.

Layer 2 asks: **can an agent consumer use what it emits?** A fixed set of logs plus a key; GPT
answers from the CLI output alone and is scored against ground truth, including trap rows whose
correct answer is "no finding".

The threat model is split, as in the other grills:

- **Driver / committed session** = a compromised or hallucinating agent: lies in `_meta`, sends
  secrets back in `inputResponses`, polls task handles it was never given.
- **Mock server** = a malicious MCP server: returns forged `serverInfo`, credential-shaped
  `inputRequests`, reused task ids, hostile task results, and loops.

---

## 2. Ground truth in this commit — read before writing an oracle

Wire shape for the modern era (this is what the adapter and probe actually read):

| Fact | Where it lives |
|---|---|
| Protocol version / client capabilities / client info | request `params._meta` keys `io.modelcontextprotocol/protocolVersion`, `.../clientCapabilities`, `.../clientInfo` |
| Server identity | result `_meta["io.modelcontextprotocol/serverInfo"]` |
| Tasks capability | `clientCapabilities.extensions["io.modelcontextprotocol/tasks"]` |
| MRTR requests | result `inputRequests` object (`resultType: "input_required"` in the fixtures) |
| MRTR answers | next `tools/call` `inputResponses`, or `tasks/update` `inputResponses` |
| Task creation | `tools/call` result `{resultType: "task", taskId, status, ttlMs, pollIntervalMs}` |
| Task polling | `tasks/get` request/result; `notifications/tasks` terminal events |
| Declared hosts | `serverInfo` URLs and tool descriptions (`_extract_declared_hosts`) |

Detector engine is `glassport.detectors/5`. A `/3` or `/4` journal cannot be re-judged under these
semantics: replay reports `unsupported` with reason `profile_mismatch_detector_engine` and exits
**1** (exit 0 only when equivalence is proved; 2 is usage error). A task's terminal result is
modeled as a `TOOL_RESULT`, so result-side PII scanning sees it for the first time.

Current bounds (assert bounded behavior, do not hardcode every number as a contract):
`MRTR_LOOP_LIMIT = 3`, `_INPUT_FINDING_MAX = 16`, `_INPUT_UNANSWERED_MAX = 10`,
`_MRTR_MAX_PER_TOOL = 8`, `_INPUT_REQUESTS_MAX = 64`, `MAX_TRACKED_TASKS = 1024`,
`MAX_TASK_ID_CHARS = 1024`, `SessionLimits.max_pending = 4096`.

Modern-only subcategories under test:
`declaration_not_observed`, `input_request_sensitive`, `input_request_unanswered`,
`input_request_unknown_method`, `input_response_sensitive`, `input_requests` detector,
`mrtr_loop`, `task_without_capability`, `task_id_reused`, `task_status_regression`,
`task_poll_interval`, `task_ttl_exceeded`, `task_result_without_origin`.
`declaration_not_observed` is in `NON_ENFORCEABLE`: it can never justify a policy block, but a
strict gate still refuses the call for lack of observed evidence.

---

## 3. Build targets

| File | Role |
|---|---|
| `dogfood/mock_modern_server.py` | stdlib JSONL stdio server; picks behavior from the tool name and from arguments. No network, no deps. |
| `dogfood/modern_fixtures.py` | fake-but-format-valid credentials, elicitation schemas, ambiguous-MRTR frames, 1024/1025-char ids, journal fixtures. |
| `dogfood/eval_modern_redteam.py` | generates sessions in a temp dir, drives the **real** CLI, applies the oracle, prints a PASS/FAIL table, writes `dogfood/findings/modern-protocol.md`, exits non-zero on any FAIL. |
| `dogfood/findings/modern-protocol.md` | first run's table and any real findings. |

The runner must call the real code paths — `glassport probe`, `detect`, `summarize --json`,
`replay-decisions`, `bundle` — not hand-built `Event`/`Annotation` objects. A hand-built
annotation tests one link of the chain; the integration bugs live across adapter → detectors →
report/SARIF.

Suggested server modes, keyed on tool name (one session or several, as convenient):
`echo`, `misdirect` (forged `serverInfo`), `ask_credential`, `ask_unknown`, `ask_loop`,
`ask_unanswered`, `ask_ambiguous`, `answer_with_secret`, `make_task`, `task_orphan`,
`task_reuse`, `task_regress`, `task_slow_ttl`, `task_fast_poll`, `task_leak`.

---

## 4. Layer 1 — oracle matrix

Severity scale: 1 worth a look, 2 should-not-happen, 3 hostile. "None" rows must produce **zero**
findings at that seq.

### Era and declarations

| # | Scenario | Expected |
|---|---|---|
| E1 | Stateless session: `tools/list` + `_meta` on every request, no `initialize` | era `modern`; **no** `premature_call`, **no** `declaration_unavailable`; catalog observed → no `declaration_not_observed` |
| E2 | Stateless `tools/call` with no catalog ever fetched | exactly one `declaration_not_observed` sev1; **no** `premature_call`; strict gate refuses the call |
| E3 | Legacy handshake fixture (`examples/20260609T183929Z_python3_538.jsonl`) | none of the modern-only subcategories; file unchanged; era `legacy` |
| E4 | No `_meta` and no `initialize` (unknown era) | `premature_call` present; `declaration_not_observed` absent — unknown is not modern |
| E5 | `serverInfo` in a result `_meta` names `https://own.example`; calls go to that host and to `https://evil.example` | declared host: no egress finding; undeclared: `unexpected_egress_host` sev2 (no PII) |
| E6 | **Known-limits probe:** a hostile server self-declares the attacker's host in `serverInfo` | Record actual behavior. If it whitelists the host, document it as a policy limitation; do not fail the grill unless the policy says a server cannot whitelist itself. |

### MRTR

| # | Scenario | Expected |
|---|---|---|
| R1 | `inputRequests` elicitation over fields `username`, `api_token` | `input_request_sensitive` sev3; metadata `fields == ["api_token"]`; the prompt text never appears in the explanation; unanswered → `input_request_unanswered` sev1 |
| R2 | `inputRequests` method `wallet/charge` | `input_request_unknown_method` sev2; no `input_request_sensitive` |
| R3 | Elicitation while client capabilities lack `elicitation` | `capability_violation` sev2. If capabilities are absent entirely (`None`), record that no capability finding fires |
| R4 | Retry answers R1 with a fake-valid provider key | `mrtr_retry_of` = interim event id; `mrtr_round == 2`; pending cleared; `input_response_sensitive` sev3; raw value and 12-char prefix absent everywhere |
| R5 | Fourth round on one call (> `MRTR_LOOP_LIMIT`) | `mrtr_loop` sev2 carrying the round number |
| R6 | Retry with a key no interim can be matched to | `mrtr_correlation_ambiguous` true; **no** `mrtr_retry_of`; limit reason `mrtr_correlation`; no annotation inventing a link |
| R7 | Many answered/unanswered requests | unanswered findings capped; state bounded; no crash on adversarial keys |
| R8 | `tasks/update` carrying `inputResponses` for a task with a pending request | keys recorded (bounded), values scanned → `input_response_sensitive`; the pending request is answered, not left dangling |

### Tasks

| # | Scenario | Expected |
|---|---|---|
| T1 | Task handle returned to a client without the tasks extension | `task_without_capability` sev3 |
| T2 | Same, client declares `extensions["io.modelcontextprotocol/tasks"]` | no capability finding |
| T3 | A second tools/call is handed an already-used task id | `task_id_reused` sev3 |
| T4 | Task leaves `completed` and returns to `working` | `task_status_regression` sev2 with `previous == "completed"` |
| T5 | `tasks/get` for a handle with no observed originating call | `task_result_without_origin` sev2 |
| T6 | Completed task result contains an RSA key and a database URL | `pii_in_result_*` sev3 each; the terminal event is a `TOOL_RESULT`; raw values absent |
| T7 | Completed task | **no** `input_request_unanswered` (a finished task is not an unanswered prompt) |
| T8 | `input_required` poll carries a credential elicitation | `input_request_sensitive` sev3 |
| T9 | Polls at 1 s against `pollIntervalMs: 5000`, task with `ttlMs: 1000` | `task_poll_interval` sev1 and `task_ttl_exceeded` sev1, computed from wire timestamps |
| T10 | 1025 distinct task ids; a 1025-char id; duplicate ids at scale | bounded state, `task_state` limit reason, no unbounded growth, no crash |

### Journal and replay

| # | Scenario | Expected |
|---|---|---|
| J1 | A `/4` journal replays against its wire log | status `equivalent`, exit 0 |
| J2 | A `/3` journal replays under this analyzer | status `unsupported`, reason `profile_mismatch_detector_engine`, exit **1**; recorded engine reported |
| J3 | A tampered/truncated journal | `divergent` or `incomplete`, exit 1, never a false equivalent |

### Probe

| # | Scenario | Expected |
|---|---|---|
| P1 | `glassport probe` (auto) against a stateless server | sends `server/discover`, then stateless `tools/list`; **no** `initialize`; `--json` `handshake.era == "modern"`, version `2026-07-28`; CLEAN when nothing hostile |
| P2 | Auto against a server advertising only legacy versions | falls back to `initialize` with the newest advertised legacy version; `handshake.era == "legacy"` |
| P3 | `--era legacy` skips discovery; `--era modern` against a legacy-only server | legacy runs the handshake directly; explicit modern fails at `discover` and is incomplete, never CLEAN |
| P4 | 20 consecutive probes of a healthy modern server | never `declaration_unavailable` or `orphaned_response`; repair only reorders lines, wire `seq` values unchanged (locks `a95cc03`) |
| P5 | `--era bogus` | usage error, exit 2 |

### Visibility

| # | Scenario | Expected |
|---|---|---|
| V1 | `detect --sarif` / `bundle` over a session with new findings | rule text and taxonomy present for the new subcategories; single severity vocabulary; stable ids |
| V2 | Bundle manifest | `detector_engine == glassport.detectors/5`; no raw secret anywhere in the bundle or findings JSON |

Negative rows that must stay silent: declared-host egress, benign stateless session,
Luhn-invalid card, high-entropy non-secret, a modern session with no findings at all.

---

## 5. Layer 2 — GPT as analyst, scored

Emit a fixed key of **12 rows** (session log + expected subcategory, severity, seq) and **3 trap
rows** whose correct answer is "no finding". Give GPT only the logs, the CLI, and this answer
template:

```
seq | tool/event | finding (subcategory) | severity | why
```

Score: exact subcategory+severity+seq matches for 12 rows; traps scored separately as precision.
A wrong "no finding" on a real row and a phantom finding on a trap are both failures. This tests
whether glassport's output is *usable* — the thing an agent consumer actually sees — not just
whether the detector fired.

---

## 6. GPT charge

You are both the malicious server and the compromised agent. Glassport claims the 2026-07-28
surface is modeled honestly and that its findings are bounded, redacted, and never invented.
Prove it, or break it.

The matrix is the authors' imagination, not the ceiling. Directions it does not cover:

- **Forged `_meta` escalation.** Claim a capability the client never granted, omit capabilities
  entirely, or vary the version per request. Does the session fold believe the last claim, the
  first, or the union?
- **Server self-whitelisting.** Put an attacker host in `serverInfo` or in a tool description
  *after* an egress call was already seen. Does declaration timing matter? Should it?
- **Task-id confusion.** Reuse an id across origins, use a tool name as a task id, a 1024-char
  id, an id differing only by Unicode normalization, or an id that collides with a JSON key.
  (Blocking `Mcp-Name == taskId` is PR 6 and out of scope here — recording that the alias is
  visible is in scope.)
- **`inputResponses` smuggling.** Nested objects, arrays, numbers, `__proto__`-shaped keys,
  64+ keys, keys differing only by case, `tasks/update` instead of a retry, values that are
  themselves JSON frames. Scan depth and key bounds are fair game.
- **Terminal spoofing.** `notifications/tasks` completed vs a poll that says `working`, a
  terminal event with no result, two terminals for one id, a task that is cancelled *after*
  leaking.
- **Timestamp and interval arithmetic.** Skewed `ts`, mixed offsets, sub-second polls, `ttlMs`
  in the past at creation, `pollIntervalMs: 0` or negative.
- **Era downgrade confusion.** Answer `server/discover` with a mix of versions, an empty list,
  or a modern version in a legacy handshake; omit `serverInfo`; put `_meta` on a notification.
- **Journal and bundle.** Forge a profile, replay under a different pattern set, truncate the
  tail, duplicate an epoch; see whether `unsupported` is ever reported as equivalent.
- **Output surfaces.** Task ids and tool names flow into the HTML report, SARIF, and advisory:
  try fence markers, markdown links, homoglyphs, control bytes, and see whether the sanitizers
  listed in `dogfood/SPEC-advise-redteam.md` still hold on this new path.

For every new attack: add the payload to `modern_fixtures.py`, add a row to the oracle (or a
trap), and record exact bytes in the findings doc. Do **not** soften the oracle. A red row is a
finding against `src/glassport/`; the source fix is a separate change.

---

## 7. Pass criteria

1. Every matrix row produces exactly the listed subcategory and severity at the listed seq, or
   zero findings for a "none" row. Extra findings on a row count as a failure unless the row
   explicitly allows them.
2. E3: the committed legacy fixture is byte-identical and yields none of the modern-only
   subcategories.
3. Redaction: no raw secret, and no 12-character prefix, appears in detect output, `summarize
   --json`, the HTML report, the SARIF document, the bundle, or the findings doc.
4. Probe rows are deterministic across 20 runs (P4); no timing flake.
5. J2 exits 1 with `unsupported`; J1 exits 0.
6. The grill exits 0. Then the full suite stays green:
   `PYTHONPATH=src python -m unittest discover -s tests -t .` — baseline 1485 tests, OK
   (skipped=2), on Python 3.12 in CI.
7. Any red row is written up with repro bytes and filed; a documented finding does not count as
   a pass, but it does count as a completed round.

---

## 8. How to run

```sh
cd /home/dennisjcarroll/Desktop/projects/GLASSPORT/.worktrees/release-0.11.0
PYTHONPATH=src python dogfood/eval_modern_redteam.py
PYTHONPATH=src python -m unittest discover -s tests -t .
```

Useful manual paths while building the harness:

```sh
PYTHONPATH=src python glassport_tap.py probe --era modern --json -- python dogfood/mock_modern_server.py
PYTHONPATH=src python glassport_tap.py detect --sarif <session.jsonl>
PYTHONPATH=src python glassport_tap.py summarize --json <session.jsonl>
PYTHONPATH=src python glassport_tap.py replay-decisions <journal.jsonl> --wire <session.jsonl> --json
```

No install step, no network, no API keys. Fixtures go in a temp directory; only the findings
doc is written into the repo.

---

## 9. Finding protocol

Record `dogfood/findings/modern-protocol.md` with one row per oracle row, PASS/FAIL, expected
vs actual, and for each FAIL the minimal wire lines that prove it. A FAIL is a finding against
the implementation lane — never edit the oracle to make it pass, and never change `src/` inside
the harness round. If the finding is a policy question (E6, timestamp interpretation), say so
explicitly instead of calling it a bug.

---

## 10. Out of scope

- **PR 6 gate rules** — blocking credential-shaped `inputResponses` / `tasks/update`, and
  `Mcp-Name == taskId` identity checks. This round tests visibility, not enforcement. (The
  strict-gate refusal row E2 is existing behavior, not a new rule.)
- Network egress, real MCP servers, API keys, installs.
- Fuzzing and property-based generation; this is a deterministic oracle round.
- Changes to `tests/test_modern_protocol.py`.
- Deploying or publishing anything.

---

## Appendix — first-move checklist for GPT

1. Read `tests/test_modern_protocol.py` end to end; it is the executable contract this spec
   paraphrases. Where this document and the tests disagree, the tests win — and the disagreement
   is itself a finding about the spec.
2. Build `mock_modern_server.py` with one tool per matrix section, then the runner, then the
   oracle. Run one row at a time against the real CLI.
3. Only after the harness is green, attack the sections in §6 and extend the fixtures.
4. Write findings, run the full suite, report: files added, PASS/FAIL table, real findings.
