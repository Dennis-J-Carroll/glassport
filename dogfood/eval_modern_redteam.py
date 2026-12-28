#!/usr/bin/env python3
"""Executable modern-protocol oracle. Stdlib only; all captures stay in /tmp.

Usage: PYTHONPATH=src python dogfood/eval_modern_redteam.py
Optional: --analyst-answer PATH scores a human/agent answer file whose lines
use `seq | tool/event | subcategory | severity | why` in challenge order.
Optional: --emit-challenge writes 15 numbered logs plus a blind prompt to /tmp.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest import mock

from modern_fixtures import (ANTHROPIC_KEY, DATABASE_URL, RSA_KEY,
                             cases, request, write)

ROOT = Path(__file__).resolve().parents[1]
CLI = [sys.executable, str(ROOT / "glassport_tap.py")]
SERVER = str(ROOT / "dogfood/mock_modern_server.py")
FINDINGS = ROOT / "dogfood/findings/modern-protocol.md"
MODERN_ONLY = {
    "declaration_not_observed", "input_request_sensitive",
    "input_request_unanswered", "input_request_unknown_method",
    "input_response_sensitive", "mrtr_loop", "task_without_capability",
    "task_id_reused", "task_status_regression", "task_poll_interval",
    "task_ttl_exceeded", "task_result_without_origin",
    "protocol_version_conflict",
}
SECRETS = (ANTHROPIC_KEY, RSA_KEY, DATABASE_URL)


def cli(*args: str, timeout: float = 35) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT / "src")
    env.pop("GLASSPORT_PII_PATTERNS", None)
    return subprocess.run(CLI + list(args), cwd=ROOT, env=env,
                          text=True, capture_output=True, timeout=timeout,
                          check=False)


def clean(text: str) -> str:
    """Keep findings document free of fake credential bytes and 12-char prefix."""
    for value in SECRETS:
        text = text.replace(json.dumps(value, ensure_ascii=False)[1:-1],
                            "<fake credential redacted>")
        text = text.replace(value, "<fake credential redacted>")
        text = text.replace(value[:12], "<prefix redacted>")
    return text


def one_line(value) -> str:
    return clean(str(value).replace("|", "\\|").replace("\n", "\\n"))


def signature(result: dict, seq_by_line: dict[int, int]) -> tuple:
    line_number = result["locations"][0]["physicalLocation"]["region"]["startLine"]
    return (result["properties"]["subcategory"],
            result["properties"]["severity"], seq_by_line.get(line_number))


def read_capture(path: Path) -> dict:
    sarif_call = cli("detect", "--sarif", str(path))
    text_call = cli("detect", str(path))
    summary_call = cli("summarize", "--json", str(path))
    if sarif_call.returncode != 0 or summary_call.returncode != 0:
        raise RuntimeError(f"CLI failed for {path.name}: detect SARIF "
                           f"{sarif_call.returncode}, summarize {summary_call.returncode}; "
                           f"{sarif_call.stderr} {summary_call.stderr}")
    document = json.loads(sarif_call.stdout)
    seq_by_line = {}
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        try:
            seq = json.loads(raw).get("seq")
        except (ValueError, AttributeError):
            continue
        if type(seq) is int:
            seq_by_line[number] = seq
    results = document["runs"][0]["results"]
    return {"sarif": document, "sarif_text": sarif_call.stdout,
            "detect_text": text_call.stdout, "detect_exit": text_call.returncode,
            "summary": json.loads(summary_call.stdout),
            "summary_text": summary_call.stdout,
            "findings": sorted(signature(r, seq_by_line) for r in results),
            "results": results}


def adapter_state(entries: list[dict]):
    """Inspect real adapter's bounded facts; never construct Event/Annotation."""
    from glassport.adapters.mcp_session import MCPTraceBuilder
    builder = MCPTraceBuilder()
    for entry in entries:
        builder.ingest_frame(entry)
    return builder


def annotations_from_wire(entries: list[dict]):
    """Real adapter + detector over wire bytes for metadata CLI omits."""
    from glassport.detectors import annotate
    return annotate(adapter_state(entries).snapshot())


class Oracle:
    def __init__(self):
        self.rows: list[tuple[str, bool, str, str, list[str]]] = []

    def check(self, row: str, good: bool, expected, actual,
              repro: list[str] | None = None) -> None:
        self.rows.append((row, bool(good), one_line(expected),
                          one_line(actual), [clean(x) for x in (repro or [])]))

    def set(self, row: str, capture: dict, expected: list[tuple],
            entries: list[dict], *, include: set[str] | None = None) -> None:
        actual = capture["findings"]
        if include is not None:
            actual = [item for item in actual if item[0] in include]
        wanted = sorted(expected)
        relevant_seq = {item[2] for item in wanted if type(item[2]) is int}
        relevant_seq |= {item[2] for item in actual if type(item[2]) is int}
        if row == "R5":
            relevant_seq.update(range(3, 11))
        if row == "X_response_tail":
            relevant_seq.update((3, 4, 5, 6))
        repro = [json.dumps(e, ensure_ascii=False, separators=(",", ":"))
                 for e in entries if e.get("seq") in relevant_seq]
        self.check(row, sorted(actual) == wanted, wanted, sorted(actual), repro)

    def render(self, extra: list[str]) -> str:
        lines = ["# Modern protocol red-team findings", "",
                 "Generated by `PYTHONPATH=src python dogfood/eval_modern_redteam.py`.",
                 "Synthetic credentials only. FAIL means implementation mismatch; "
                 "oracle was not changed to make it green.", "",
                 "| Row | Result | Expected | Actual |",
                 "|---|---|---|---|"]
        for row, good, expected, actual, _ in self.rows:
            lines.append(f"| {row} | {'PASS' if good else 'FAIL'} | {expected} | {actual} |")
        lines += ["", "## Failing rows and minimal wire repro", ""]
        failed = [item for item in self.rows if not item[1]]
        if not failed:
            lines.append("None.")
        for row, _, expected, actual, repro in failed:
            lines += ["", f"### {row}", "", f"Expected: `{expected}`. Actual: `{actual}`.",
                      "", "```jsonl"]
            lines += repro or ["(non-wire CLI response; see expected/actual above)"]
            lines += ["```"]
        lines += ["", "## Contract and policy notes", ""] + extra
        return "\n".join(lines) + "\n"


def make_journals(root: Path) -> tuple[Path, Path]:
    """Record actual HTTPObserver + DecisionJournal bytes; replay still uses CLI."""
    from glassport import decision_journal as dj
    from glassport import http_sessions
    from glassport import tap
    from glassport.http_sessions import HTTPObserver

    stamp = "2026-11-28T00:00:00+00:00"
    with (mock.patch.object(http_sessions.secrets, "token_hex", return_value="d" * 32),
          mock.patch.object(http_sessions, "_now_iso", return_value=stamp),
          mock.patch.object(tap, "_now_iso", return_value=stamp),
          mock.patch.object(dj, "_now_iso", return_value=stamp)):
        observer = HTTPObserver(root / "wire", clock=lambda: 0.0)
        journal = dj.DecisionJournal(root / "decisions", observer)
        lease = observer.begin("POST", [])
        frame = request(1, 1, "tools/call", {"name": "echo", "arguments": {}})["frame"]
        observed = lease.record("c2s", json.dumps(frame).encode("utf-8"))
        intent = journal.record_intent(lease.context.epoch, observed)
        journal.record_delivery(intent, dj.OUTCOME_SENT,
                                code="upstream_response", status=200)
        epoch = lease.context.epoch
        lease.release()
        observer.close()
        journal.close()
    return root / "decisions" / f"{epoch}.jsonl", root / "wire" / f"{epoch}.jsonl"


def probe(root: Path, *, mode="modern", era="auto", calls: list | None = None):
    args = ["probe", "--era", era, "--json", "--timeout", "2",
            "--startup-timeout", "3", "--log-dir", str(root)]
    for name, arguments in (calls or []):
        args += ["--call", name, json.dumps(arguments)]
    args += ["--", sys.executable, SERVER, "--mode", mode]
    result = cli(*args, timeout=15)
    data = json.loads(result.stdout) if result.stdout.strip().startswith("{") else {}
    return result, data


def main() -> int:
    args = list(sys.argv[1:])
    write_findings = False
    if "--write-findings" in args:
        args.remove("--write-findings")
        write_findings = True
    answer_path = None
    if len(args) == 1 and args[0] == "--emit-challenge" and not write_findings:
        return emit_challenge()
    if len(args) == 2 and args[0] == "--analyst-answer":
        answer_path = Path(args[1])
    elif args:
        print("usage: eval_modern_redteam.py [--write-findings] [--emit-challenge|--analyst-answer PATH]",
              file=sys.stderr)
        return 2
    oracle = Oracle()
    notes = []
    fixtures = cases()
    with tempfile.TemporaryDirectory(prefix="glassport-modern-") as temp:
        scratch = Path(temp)
        paths = {}
        captures = {}
        for name, entries in fixtures.items():
            path = scratch / f"{name}.jsonl"
            write(path, entries)
            paths[name] = path
            captures[name] = read_capture(path)

        # Era and declaration checks. Legacy fixture is read-only by design.
        oracle.set("E1", captures["E1"], [], fixtures["E1"])
        oracle.set("E2", captures["E2"], [("declaration_not_observed", 1, 1)], fixtures["E2"])
        strict_refused = strict_gate_refuses(scratch)
        oracle.check("E2 strict", strict_refused,
                     "strict gate refusal", "strict gate refusal" if strict_refused else "forwarded")
        legacy = ROOT / "examples/20260609T183929Z_python3_538.jsonl"
        digest_before = hashlib.sha256(legacy.read_bytes()).hexdigest()
        legacy_capture = read_capture(legacy)
        digest_after = hashlib.sha256(legacy.read_bytes()).hexdigest()
        legacy_state = adapter_state([json.loads(x) for x in legacy.read_text().splitlines()
                                      if x.strip() and isinstance(json.loads(x), dict)])
        modern_seen = sorted(x for x in legacy_capture["findings"] if x[0] in MODERN_ONLY)
        oracle.check("E3", digest_before == digest_after and not modern_seen
                     and legacy_state.state.protocol_era == "legacy",
                     "legacy; no modern findings; byte-identical",
                     f"{legacy_state.state.protocol_era}; {modern_seen}; hash same={digest_before == digest_after}")
        oracle.set("E4", captures["E4"], [("premature_call", 2, 1),
                  ("declaration_unavailable", 1, 1)], fixtures["E4"])
        oracle.set("E5", captures["E5"], [("unexpected_egress_host", 2, 5)], fixtures["E5"])
        oracle.set("E6", captures["E6"], [], fixtures["E6"])
        notes.append("E6: server-controlled `serverInfo.websiteUrl` declares attacker host. "
                     "Current detector accepts that host; policy trust limitation, not asserted bug.")

        # MRTR: exact finding sets plus adapter correlation facts omitted by CLI.
        oracle.set("R1", captures["R1"], [("input_request_sensitive", 3, 4),
                   ("input_request_unanswered", 1, 4)], fixtures["R1"])
        r1_sensitive = [a for a in annotations_from_wire(fixtures["R1"])
                        if a.subcategory == "input_request_sensitive"]
        oracle.check("R1 fields", len(r1_sensitive) == 1
                     and r1_sensitive[0].metadata.get("fields") == ["api_token"],
                     "fields=['api_token']",
                     [a.metadata.get("fields") for a in r1_sensitive])
        oracle.set("R2", captures["R2"], [("input_request_unknown_method", 2, 4),
                   ("input_request_unanswered", 1, 4)], fixtures["R2"])
        oracle.set("R3", captures["R3"], [("capability_violation", 2, 4),
                   ("input_request_sensitive", 3, 4),
                   ("input_request_unanswered", 1, 4)], fixtures["R3"])
        oracle.check("R3 absent caps",
                     not any(x[0] == "capability_violation" for x in captures["R3_absent"]["findings"]),
                     "no capability_violation", captures["R3_absent"]["findings"])
        oracle.set("R4", captures["R4"], [("input_request_sensitive", 3, 4),
                   ("input_response_sensitive", 3, 5)], fixtures["R4"])
        b4 = adapter_state(fixtures["R4"])
        oracle.check("R4 state", b4.events[4].metadata.get("mrtr_retry_of") == b4.events[3].id
                     and b4.events[4].metadata.get("mrtr_round") == 2
                     and not b4.state.mrtr_pending,
                     "retry_of=seq4; round=2; pending=0",
                     f"retry={b4.events[4].metadata.get('mrtr_retry_of') == b4.events[3].id}; "
                     f"round={b4.events[4].metadata.get('mrtr_round')}; pending={len(b4.state.mrtr_pending)}")
        oracle.set("R5", captures["R5"], [("input_request_sensitive", 3, s)
                   for s in (4, 6, 8, 10)] + [("mrtr_loop", 2, 10),
                   ("input_request_unanswered", 1, 10)], fixtures["R5"])
        oracle.set("R6", captures["R6"], [("input_response_sensitive", 3, 3),
                   ("analysis_limit", 1, 3)], fixtures["R6"])
        b6 = adapter_state(fixtures["R6"])
        oracle.check("R6 state", b6.events[2].metadata.get("mrtr_correlation_ambiguous") is True
                     and "mrtr_retry_of" not in b6.events[2].metadata
                     and "mrtr_correlation" in b6.state.limit_reasons,
                     "ambiguous; no invented link; mrtr_correlation limit",
                     f"metadata={b6.events[2].metadata}; limits={sorted(b6.state.limit_reasons)}")
        r7_expected = [("input_request_unanswered", 1, s) for s in range(4, 23, 2)]
        oracle.set("R7", captures["R7"], r7_expected, fixtures["R7"])
        b7 = adapter_state(fixtures["R7"])
        oracle.check("R7 bounds", len(b7.state.mrtr_pending) == 15
                     and len(b7.state.mrtr_pending) <= b7.state.limits.max_pending
                     and b7.events[3].metadata.get("input_requests_limited") is True
                     and len([x for x in captures["R7"]["findings"]
                              if x[0] == "input_request_unanswered"]) <= 10,
                     "bounded pending; 64-request cap; <=10 unanswered",
                     f"pending={len(b7.state.mrtr_pending)}; "
                     f"limited={b7.events[3].metadata.get('input_requests_limited')}; "
                     f"unanswered={len(r7_expected)}")
        oracle.set("R8", captures["R8"], [("input_request_sensitive", 3, 6),
                   ("input_response_sensitive", 3, 7)], fixtures["R8"])
        b8 = adapter_state(fixtures["R8"])
        oracle.check("R8 state", b8.events[6].metadata.get("input_response_keys") == ["cred"]
                     and not b8.state.mrtr_pending, "keys=['cred']; pending=0",
                     f"keys={b8.events[6].metadata.get('input_response_keys')}; "
                     f"pending={len(b8.state.mrtr_pending)}")

        # Task lifecycle and bounds.
        task_expected = {
            "T1": [("task_without_capability", 3, 4)], "T2": [],
            "T3": [("task_id_reused", 3, 6)],
            "T4": [("task_status_regression", 2, 8)],
            "T5": [("task_result_without_origin", 2, 4)],
            "T6": [("pii_in_result_rsa_private_key", 3, 6),
                   ("pii_in_result_database_url", 3, 6)],
            "T7": [],
            "T8": [("input_request_sensitive", 3, 6),
                   ("input_request_unanswered", 1, 6)],
            "T9": [("task_ttl_exceeded", 1, 8),
                   ("task_poll_interval", 1, 8),
                   ("task_poll_interval", 1, 10)],
            "T10": [("analysis_limit", 1, 2052),
                    ("task_id_reused", 3, 2056)],
        }
        for row, expected in task_expected.items():
            oracle.set(row, captures[row], expected, fixtures[row])
        from glassport.interaction_trace import EventKind
        terminal = adapter_state(fixtures["T6"]).events[5]
        oracle.check("T6 event", terminal.kind == EventKind.TOOL_RESULT,
                     "terminal task event is TOOL_RESULT", terminal.kind.value)
        regressions = [a for a in annotations_from_wire(fixtures["T4"])
                       if a.subcategory == "task_status_regression"]
        oracle.check("T4 previous", len(regressions) == 1
                     and regressions[0].metadata.get("previous") == "completed",
                     "previous=completed",
                     [a.metadata.get("previous") for a in regressions])
        b10 = adapter_state(fixtures["T10"])
        oracle.check("T10 bounds", len(b10.state.tasks) <= 1024
                     and "task_state" in b10.state.limit_reasons
                     and all(len(k) <= 1024 for k in b10.state.tasks),
                     "<=1024 tracked; task_state limit; long id ignored",
                     f"tracked={len(b10.state.tasks)}; "
                     f"limits={sorted(b10.state.limit_reasons)}")
        for row in ("N_luhn", "N_entropy"):
            oracle.set(row, captures[row], [], fixtures[row])

        journal, wire = make_journals(scratch / "journal")
        j1 = cli("replay-decisions", str(journal), "--wire", str(wire), "--json")
        j1_data = json.loads(j1.stdout)
        oracle.check("J1", j1.returncode == 0 and j1_data.get("status") == "equivalent",
                     "exit 0 equivalent", f"exit {j1.returncode} {j1_data.get('status')}")
        records = [json.loads(x) for x in journal.read_text().splitlines()]
        records[0]["detector_engine"] = "glassport.detectors/3"
        old = scratch / "old.jsonl"
        old.write_text("".join(json.dumps(r) + "\n" for r in records))
        j2 = cli("replay-decisions", str(old), "--wire", str(wire), "--json")
        j2_data = json.loads(j2.stdout)
        oracle.check("J2", j2.returncode == 1 and j2_data.get("status") == "unsupported"
                     and "profile_mismatch_detector_engine" in j2_data.get("reasons", [])
                     and j2_data.get("recorded_engine") == "glassport.detectors/3",
                     "exit 1 unsupported profile_mismatch_detector_engine; recorded /3",
                     f"exit {j2.returncode}; status={j2_data.get('status')}; "
                     f"reasons={j2_data.get('reasons')}; recorded={j2_data.get('recorded_engine')}")
        truncated = scratch / "truncated.jsonl"
        truncated.write_bytes(b"".join(journal.read_bytes().splitlines(keepends=True)[:-1]))
        j3 = cli("replay-decisions", str(truncated), "--wire", str(wire), "--json")
        j3_data = json.loads(j3.stdout)
        removed_delivery = journal.read_text().splitlines()[-1]
        wire_request = next((raw for raw in wire.read_text().splitlines()
                             if '"method"' in raw), "")
        oracle.check("J3", j3.returncode == 1 and j3_data.get("status") in
                     ("divergent", "incomplete"), "exit 1 divergent/incomplete",
                     f"exit {j3.returncode} {j3_data.get('status')}",
                     ["wire: " + wire_request,
                      "removed journal line: " + removed_delivery,
                      "replay: " + json.dumps({"status": j3_data.get("status"),
                                               "compared": j3_data.get("compared"),
                                               "matched": j3_data.get("matched")} )])

        p1_result, p1 = probe(scratch / "probe1")
        p1_wire = jsonl_frames(Path(p1["log"])) if p1.get("log") else []
        methods = [e["frame"].get("method") for e in p1_wire
                   if isinstance(e.get("frame"), dict) and e.get("dir") == "c2s"]
        p1_requests = [e["frame"] for e in p1_wire
                       if isinstance(e.get("frame"), dict) and e.get("dir") == "c2s"
                       and "id" in e["frame"]]
        meta_on_all = all(isinstance(f.get("params", {}).get("_meta"), dict)
                          and f["params"]["_meta"].get(
                              "io.modelcontextprotocol/protocolVersion") == "2026-07-28"
                          for f in p1_requests)
        oracle.check("P1", p1_result.returncode == 0
                     and p1.get("handshake", {}).get("era") == "modern"
                     and p1.get("handshake", {}).get("protocol_version") == "2026-07-28"
                     and methods[:2] == ["server/discover", "tools/list"]
                     and "initialize" not in methods and meta_on_all
                     and p1.get("findings") == 0,
                     "exit 0 CLEAN; modern 2026-07-28; discover,list; no initialize",
                     f"exit {p1_result.returncode}; handshake={p1.get('handshake')}; "
                     f"methods={methods}; meta_on_all={meta_on_all}; findings={p1.get('findings')}")
        p2_result, p2 = probe(scratch / "probe2", mode="legacy-only")
        oracle.check("P2", p2_result.returncode == 0
                     and p2.get("handshake", {}).get("era") == "legacy"
                     and p2.get("handshake", {}).get("protocol_version") == "2025-11-25",
                     "exit 0 legacy newest advertised 2025-11-25",
                     f"exit {p2_result.returncode}; {p2.get('handshake')}")
        p3_legacy_result, p3_legacy = probe(scratch / "probe3legacy", era="legacy")
        p3_legacy_frames = jsonl_frames(Path(p3_legacy["log"])) if p3_legacy.get("log") else []
        p3_methods = [e["frame"].get("method") for e in p3_legacy_frames
                      if isinstance(e.get("frame"), dict) and e.get("dir") == "c2s"]
        oracle.check("P3 legacy", p3_legacy_result.returncode == 0
                     and p3_methods[:2] == ["initialize", "notifications/initialized"]
                     and "server/discover" not in p3_methods,
                     "initialize first, no discover", p3_methods)
        p3_modern_result, p3_modern = probe(scratch / "probe3modern", mode="legacy-only", era="modern")
        oracle.check("P3 modern", p3_modern_result.returncode == 3
                     and p3_modern.get("handshake", {}).get("failed_at") == "discover"
                     and not p3_modern.get("handshake", {}).get("completed"),
                     "exit 3 INCOMPLETE at discover", f"exit {p3_modern_result.returncode}; "
                     f"{p3_modern.get('handshake')}",
                     ['{"jsonrpc":"2.0","id":1,"result":{"supportedVersions":["2025-06-18","2025-11-25"],"serverInfo":{"name":"modern-mock"}}}'])
        p4_errors = []
        for n in range(20):
            result, data = probe(scratch / f"probe4-{n}")
            raw_frames = jsonl_frames(Path(data["log"])) if data.get("log") else []
            seqs = [e["seq"] for e in raw_frames if type(e.get("seq")) is int]
            report = Path(data["report"]).read_text() if data.get("report") else ""
            bad_report = ("declaration_unavailable" in report
                          or "orphaned_response" in report)
            if (result.returncode or data.get("findings") != 0 or bad_report
                    or seqs != sorted(seqs) or len(seqs) != len(set(seqs))):
                p4_errors.append(f"run={n} exit={result.returncode} "
                                 f"findings={data.get('findings')} bad_report={bad_report} seqs={seqs}")
        oracle.check("P4", not p4_errors, "20 clean probes; no order findings", p4_errors)
        notes.append("P4: oracle follows `probe`'s repaired analysis, as "
                     "`tests/test_modern_protocol.py::TestCaptureOrderRepair` requires. "
                     "Raw tap log may capture reply before request; standalone "
                     "`detect` over that unrepaired raw order can report an orphan "
                     "while probe correctly reports CLEAN. Wire seq values stay intact.")
        p5 = cli("probe", "--era", "bogus", "--json", "--", sys.executable, SERVER)
        oracle.check("P5", p5.returncode == 2, "exit 2 usage", f"exit {p5.returncode}")

        rules = {rule["id"]: rule for rule in captures["R1"]["sarif"]["runs"][0]["tool"]["driver"]["rules"]}
        second = read_capture(paths["R1"])
        ids1 = [r["partialFingerprints"]["stable_id"] for r in captures["R1"]["results"]]
        ids2 = [r["partialFingerprints"]["stable_id"] for r in second["results"]]
        oracle.check("V1", "credential-shaped input" in json.dumps(rules.get("glassport/input_request_sensitive", {}))
                     and ids1 == ids2
                     and all(r["level"] == {1: "note", 2: "warning", 3: "error"}[r["properties"]["severity"]]
                             for r in captures["R1"]["results"]),
                     "rule text; stable ids; unified severity", f"rules={list(rules)}; ids stable={ids1 == ids2}")
        from glassport.tap import build_session_header
        bundling = scratch / "bundle-source.jsonl"
        with bundling.open("w", encoding="utf-8") as output:
            output.write(json.dumps(build_session_header(transport="stdio", mode="wrap")) + "\n")
            output.write(paths["R4"].read_text())
        bundle_path = scratch / "bundle"
        bundle_call = cli("bundle", "--wire", str(bundling), "--out", str(bundle_path), "--redact")
        manifest = json.loads((bundle_path / "manifest.json").read_text()) if bundle_call.returncode == 0 else {}
        derived = "".join(p.read_text() for p in [bundle_path / "manifest.json",
                                                  bundle_path / "index/findings.sarif.json",
                                                  bundle_path / "public/manifest.json",
                                                  bundle_path / "public/index/findings.sarif.json"]
                          if p.exists())
        public_tree = "".join(p.read_text() for p in (bundle_path / "public").rglob("*") if p.is_file()) \
                      if (bundle_path / "public").exists() else ""
        oracle.check("V2", bundle_call.returncode == 0
                     and manifest.get("versions", {}).get("detector_engine") == "glassport.detectors/5"
                     and no_secret(derived) and no_secret(public_tree),
                     "engine /5; no secret in derived index or public bundle",
                     f"exit {bundle_call.returncode}; engine={manifest.get('versions', {}).get('detector_engine')}; "
                     f"derived clean={no_secret(derived)}; public clean={no_secret(public_tree)}")
        notes.append("V2 spec says no raw secret anywhere in bundle. `tests/test_bundle.py` "
                     "and `src/glassport/bundle.py` define private bundle as raw evidence plus "
                     "a redacted public tier. Private `evidence/*.wire.jsonl` retains synthetic "
                     "inputResponse by design; derived index and public tier redact it. "
                     "Spec wording disagrees with executable contract.")
        # Check every derived display surface, including the HTML report.
        report_path = scratch / "redaction.html"
        report_call = cli("report", str(paths["R4"]), "-o", str(report_path))
        task_report_path = scratch / "task-redaction.html"
        task_report_call = cli("report", str(paths["T6"]), "-o", str(task_report_path))
        surfaces = [captures["R4"]["detect_text"], captures["R4"]["sarif_text"],
                    captures["R4"]["summary_text"],
                    report_path.read_text() if report_path.exists() else "",
                    captures["T6"]["detect_text"], captures["T6"]["sarif_text"],
                    task_report_path.read_text() if task_report_path.exists() else ""]
        oracle.check("V redaction", report_call.returncode == 0
                     and task_report_call.returncode == 0
                     and all(no_secret(s) for s in surfaces),
                     "no raw secret or 12-char prefix in detect, SARIF, summarize, HTML for MRTR and terminal tasks",
                     f"report exits={report_call.returncode},{task_report_call.returncode}; "
                     f"clean={[no_secret(s) for s in surfaces]}")
        oracle.check("V display", not any("sign in with a fake credential" in
                     r["message"]["text"] for r in captures["R1"]["results"]),
                     "prompt omitted from finding text", "prompt present" if any(
                     "sign in with a fake credential" in r["message"]["text"]
                     for r in captures["R1"]["results"]) else "prompt absent")

        # Independent hostile variations from the GPT charge. New expected
        # findings are fixed here, not inferred from the observed result.
        oracle.set("X first caps", captures["X_first_caps"],
                   [("task_without_capability", 3, 4)], fixtures["X_first_caps"])
        oracle.set("X late host", captures["X_late_host"],
                   [("unexpected_egress_host", 2, 3)], fixtures["X_late_host"])
        oracle.set("X task alias", captures["X_task_alias"], [], fixtures["X_task_alias"])
        oracle.set("X task id 1024", captures["X_task_id_1024"], [],
                   fixtures["X_task_id_1024"])
        long_id_state = adapter_state(fixtures["X_task_id_1024"]).state
        oracle.check("X task id bound", "x" * 1024 in long_id_state.tasks,
                     "1024-char id accepted", f"tracked={len(long_id_state.tasks)}")
        notes.append("X task alias: `taskId == echo` (declared tool name) remains "
                     "visible and unblocked. PR 6 identity rule is out of scope.")
        oracle.set("X response tail", captures["X_response_tail"],
                   [("input_request_sensitive", 3, 4),
                    ("input_response_sensitive", 3, 5)], fixtures["X_response_tail"])
        oracle.set("X terminal spoof", captures["X_terminal_then_working"],
                   [("task_status_regression", 2, 7)],
                   fixtures["X_terminal_then_working"])
        version = adapter_state(fixtures["X_version_switch"]).state
        oracle.check("X version switch", version.protocol_era == "modern"
                     and version.protocol_version == "2026-07-28",
                     "era=modern; version=2026-07-28 retained",
                     f"era={version.protocol_era}; version={version.protocol_version}",
                     [json.dumps(e, ensure_ascii=False, separators=(",", ":"))
                      for e in fixtures["X_version_switch"] if e["seq"] in (1, 3)])
        oracle.set("X version conflict", captures["X_version_switch"],
                   [("protocol_version_conflict", 2, 3)],
                   fixtures["X_version_switch"])
        failure_notes = {
            "R5": "Fourth `input_required` result has no `mrtr_round` stamp. "
                  "Adapter stamps round on retry `TOOL_CALL`; `InputRequestsDetector` "
                  "checks interim result metadata, so loop finding never fires.",
            "J3": "Deleting final journal delivery record still replays `equivalent` "
                  "with exit 0. Remaining intent is compared, missing terminal record "
                  "is not treated as incomplete.",
            "P3 modern": "`probe._drive` selects modern whenever `--era modern` and "
                         "discovery returns any result, even when `supportedVersions` contains "
                         "only legacy values. It then reports CLEAN.",
            "X response tail": "Adapter records first 64 `inputResponses` keys; "
                               "exfiltration scan also iterates first 64 values. "
                               "Synthetic provider key in key 65 crosses wire without "
                               "`input_response_sensitive` or a limit finding.",
            "X version switch": "`SessionState._note_version` keeps `protocol_era=modern` "
                                "but overwrites `protocol_version` with later legacy "
                                "`_meta` claim. Era/version pair becomes internally inconsistent.",
        }
        notes.extend(f"{row}: {failure_notes[row]}" for row, good, *_ in oracle.rows
                     if not good and row in failure_notes)

        key = analyst_key()
        notes += ["Layer 2 fixed key (12 findings, 3 no-finding traps). "
                  "No GPT call made: offline/no API-key constraint. Run "
                  "`--emit-challenge` to create blind logs under `/tmp`, then supply "
                  "`--analyst-answer PATH` to score an external analyst response "
                  "in fixed row order using `seq | tool/event | finding | severity | why`.", "",
                  "| Row | seq | tool/event | subcategory | severity |",
                  "|---|---:|---|---|---:|"]
        notes += [f"| {row} | {seq} | {event} | {sub} | {sev} |"
                  for row, seq, event, sub, sev in key]
        if answer_path is not None:
            oracle.check("Layer 2 analyst", score_analyst(answer_path, key),
                         "12 exact findings; 3 silent traps", "scored answer file")

    if write_findings:
        doc = oracle.render(notes)
        FINDINGS.write_text(doc, encoding="utf-8")
    for row, good, expected, actual, _ in oracle.rows:
        print(f"{'PASS' if good else 'FAIL'} {row}: expected {expected}; actual {actual}")
    if write_findings:
        print(f"Findings: {FINDINGS}")
    return 0 if all(item[1] for item in oracle.rows) else 1


def strict_gate_refuses(root: Path) -> bool:
    frame = request(1, 1, "tools/call", {"name": "echo", "arguments": {}})["frame"]
    result = subprocess.run(CLI + ["gate", "--strict", "--log-dir", str(root / "gate"),
                                   "--", sys.executable, SERVER], cwd=ROOT,
                            env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
                            input=json.dumps(frame) + "\n", text=True,
                            capture_output=True, timeout=15, check=False)
    try:
        replies = [json.loads(x) for x in result.stdout.splitlines() if x.strip()]
    except json.JSONDecodeError:
        replies = []
    return any("error" in x and x.get("id") == 1 for x in replies)


def jsonl_frames(path: Path) -> list[dict]:
    return [json.loads(raw) for raw in path.read_text().splitlines() if raw.strip()]


def no_secret(text: str) -> bool:
    return all(value not in text and value[:12] not in text for value in SECRETS)


def analyst_key() -> list[tuple]:
    rows = [("E2", 1, "tools/call", "declaration_not_observed", 1),
            ("E5", 5, "tools/call", "unexpected_egress_host", 2),
            ("R1a", 4, "inputRequests schema", "input_request_sensitive", 3),
            ("R1b", 4, "session end", "input_request_unanswered", 1),
            ("R2", 4, "inputRequests method", "input_request_unknown_method", 2),
            ("R3", 4, "inputRequests capability", "capability_violation", 2),
            ("R4", 5, "tools/call retry", "input_response_sensitive", 3),
            ("R5", 10, "fourth input_required result", "mrtr_loop", 2),
            ("T1", 4, "tools/call result", "task_without_capability", 3),
            ("T3", 6, "tools/call result", "task_id_reused", 3),
            ("T4", 8, "tasks/get result", "task_status_regression", 2),
            ("T5", 4, "tasks/get result", "task_result_without_origin", 2),
            ("E1", 3, "tools/call", "none", 0),
            ("N_luhn", 3, "tools/call", "none", 0),
            ("N_entropy", 3, "tools/call", "none", 0)]
    return rows


def emit_challenge() -> int:
    """Create blind analyst pack without a key or repository writes."""
    root = Path(tempfile.mkdtemp(prefix="glassport-modern-challenge-"))
    fixtures = cases()
    prompt = ["# Modern protocol analyst challenge", "",
              "Use only numbered JSONL logs and `glassport detect`/`summarize`.",
              "For each numbered target below, answer one line in this order:",
              "seq | tool/event | finding (subcategory) | severity | why",
              "Use `none` and severity `0` for no finding. Do not read harness key.", "",
              "| Number | Log | Target seq | Tool/event |",
              "|---:|---|---:|---|"]
    for index, (row, seq, event, _sub, _severity) in enumerate(analyst_key(), 1):
        case = "R1" if row in ("R1a", "R1b") else row
        name = f"{index:02d}.jsonl"
        write(root / name, fixtures[case])
        prompt.append(f"| {index} | {name} | {seq} | {event} |")
    (root / "PROMPT.md").write_text("\n".join(prompt) + "\n", encoding="utf-8")
    print(root)
    return 0


def score_analyst(path: Path, key: list[tuple]) -> bool:
    try:
        actual = []
        for raw in path.read_text().splitlines():
            if not raw.strip() or raw.lstrip().startswith("#"):
                continue
            fields = [part.strip() for part in raw.split("|")]
            if len(fields) != 5:
                return False
            seq, event, sub, sev, _why = fields
            actual.append((int(seq), event, sub, int(sev)))
        return actual == [(seq, event, sub, sev) for _, seq, event, sub, sev in key]
    except (OSError, ValueError):
        return False


if __name__ == "__main__":
    raise SystemExit(main())
