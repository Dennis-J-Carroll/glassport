#!/usr/bin/env python3
"""CLI entry point and subcommand dispatch for Glassport.

Separates command-line parsing, usage text, and subcommand routing from the
stdio relay and gating primitives in :mod:`glassport.tap`. All CLI symbols are
re-exported from :mod:`glassport.tap` for backwards compatibility with existing
callers, scripts, and tests.
"""
from __future__ import annotations

import difflib
import json
import re
import shutil
import sys
from pathlib import Path
from typing import Any


# ─────────────────────────────────────────────────────────────────
# Summarize mode — M2. Declared vs called vs delta, computed on an
# InteractionTrace via adapters/mcp_session.py so this CLI and the
# Understanding Layer read the wire through one code path.
# ─────────────────────────────────────────────────────────────────
def summarize(log_path: Path, as_json: bool = False, as_sarif: bool = False) -> int:
    """
    Render the declared/called/fabricated delta for one session log.

    The log is first lifted into an InteractionTrace by the
    from_mcp_session adapter; everything printed here is derived from
    the trace, never from the raw JSONL. Tap mode stays standalone —
    only summarize requires the Understanding Layer modules.

    With as_json the same facts are emitted as one JSON object, so an
    agent can shell out to `glassport summarize --json` and parse the
    result instead of scraping the human rendering.
    """
    from glassport.adapters.mcp_session import from_mcp_session_file
    from glassport.detectors import context_violations
    from glassport.interaction_trace import PartKind

    trace = from_mcp_session_file(log_path)

    # doctrine: assert only what the wire proves — a summary of a
    # tail-only ingest must say the head was never analyzed
    partial = bool(trace.metadata.get("tail_only"))
    if partial:
        print("WARN: log ingested tail-only — file exceeded the tail cap; "
              "the head was NOT analyzed and these counts are partial",
              file=sys.stderr)

    # one event per parsed frame; raw wire lines carry the unparsed flag
    frames = sum(1 for e in trace.events if not e.metadata.get("unparsed"))
    if frames == 0:
        print("WARN: zero MCP frames observed — nothing crossed the wire "
              "(server may not have started or completed a handshake)",
              file=sys.stderr)

    if as_sarif:
        from glassport.detectors import annotate
        from glassport.sarif import render_session_sarif
        annotate(trace)            # mutates trace.annotations in place
        # full path (not base+name): _seq_to_line must read the real file
        # for line numbers; a repo-relative path already resolves in the Security tab
        print(render_session_sarif(trace, str(log_path)))
        return 0

    seq_of = {e.id: e.metadata.get("seq", -1) for e in trace.events}
    declared = trace.declared_tools()
    called = [(seq_of[eid], name) for eid, name in trace.called_tools()]
    fabricated = [(seq_of[eid], name)
                  for eid, name in trace.fabricated_tool_calls()]
    unused = sorted(declared - {n for _, n in called})

    # Two distinct failure modes, kept apart: a JSON-RPC *protocol* error
    # (the `error` member — malformed/unknown method) versus a valid
    # tools/call *result* carrying isError=true (the tool ran, the
    # operation failed). Conflating them inflates the protocol-error count
    # with ordinary denied-access / validation results.
    errors: list[tuple[int, str]] = []          # protocol errors (seq, message)
    tool_errors: list[tuple[int, str]] = []     # isError results (seq, message)
    for e in trace.events:
        for p in e.parts:
            if p.kind == PartKind.ERROR:
                errors.append((e.metadata.get("seq", -1),
                               str(e.metadata.get("error_message", p.content))))
            elif p.kind == PartKind.TOOL_RESULT and p.content.get("is_error"):
                out = p.content.get("output")
                msg = out.get("message", str(out)) if isinstance(out, dict) \
                    else str(out)
                tool_errors.append((e.metadata.get("seq", -1), msg))

    violations = sorted(context_violations(trace),
                        key=lambda a: (a.metadata.get("seq") or 0))

    completeness = ("partial_tail_only" if partial
                    else ("no_frames" if frames == 0 else "complete"))

    if as_json:
        print(json.dumps({
            "session": log_path.name,
            "completeness": completeness,
            "frames_parsed": frames,
            "declared_tools": sorted(declared),
            "declaration_known": trace.declared_surface() is not None,
            "called_tools": [n for _, n in called],
            "unused_declared": unused,
            "fabricated_calls": [{"seq": s, "tool": n}
                                 for s, n in fabricated],
            "protocol_errors": [{"seq": s, "message": m}
                                for s, m in errors],
            "tool_errors": [{"seq": s, "message": m}
                            for s, m in tool_errors],
            "context_violations": [
                {"severity": a.severity, "subcategory": a.subcategory,
                 "seq": a.metadata.get("seq"), "explanation": a.explanation}
                for a in violations],
        }, indent=2, ensure_ascii=False))
        return 0

    print(f"session: {log_path.name}")
    if partial:
        print("completeness:     PARTIAL (tail-only — head not analyzed)")
    print(f"frames parsed:    {frames}")
    if frames == 0:
        print("status:           NO TRAFFIC (0 MCP frames observed — "
              "server behavior not verified)")
    surface_label = ("— (unknown: no usable tools/list seen)"
                     if trace.declared_surface() is None else "— (explicitly empty)")
    print(f"declared tools:   {sorted(declared) or surface_label}")
    print(f"called tools:     {[n for _, n in called] or '—'}")
    print(f"unused declared:  {unused or '—'}")
    if fabricated:
        print(f"FABRICATED CALLS: {fabricated}   <-- calls outside the "
              f"declared surface")
    else:
        print("fabricated calls: none")
    if errors:
        print(f"protocol errors:  {errors}")
    if tool_errors:
        print(f"tool errors:      {tool_errors}   <-- server-side isError "
              f"results (the tool ran, the operation failed)")

    if violations:
        print("CONTEXT VIOLATIONS:")
        for a in violations:
            print(f"  [sev {a.severity}] seq {a.metadata.get('seq')} "
                  f"{a.subcategory}: {a.explanation}")
    else:
        print("context violations: none")
    return 0


# ─────────────────────────────────────────────────────────────────
# Detect mode — run every behavioral detector over one session log
# and print the findings. Exit 1 when anything was found (grep-style),
# exit 3 when zero MCP frames were observed (mirroring `probe`), so
# scripts and CI cannot mistake an empty capture for a clean pass.
# ─────────────────────────────────────────────────────────────────
def _cmd_detect(log_path: Path, as_sarif: bool = False) -> int:
    from glassport.adapters.mcp_session import from_mcp_session_file
    from glassport.detectors import annotate

    trace = from_mcp_session_file(log_path)
    frames = sum(1 for e in trace.events if not e.metadata.get("unparsed"))
    annotations = annotate(trace)
    if as_sarif:
        from glassport.sarif import render_session_sarif
        # full path (not base+name): _seq_to_line must read the real file
        # for line numbers; a repo-relative path already resolves in the Security tab
        print(render_session_sarif(trace, str(log_path)))
        return 0
    if not annotations:
        if frames == 0:
            print(f"detect: {log_path.name} — no MCP frames observed "
                  "(cannot verify server behavior)")
            return 3
        print(f"detect: {log_path.name} — no findings")
        return 0
    print(f"detect: {log_path.name} — {len(annotations)} finding(s)\n")
    for a in sorted(annotations,
                    key=lambda x: (-x.severity, x.metadata.get("seq") or 0)):
        sev_label = {1: "INFO", 2: "WARN", 3: "HIGH"}.get(
            a.severity, str(a.severity))
        print(f"  [{sev_label}] seq={a.metadata.get('seq', '?')} "
              f"{a.subcategory}: {a.explanation}")
    return 1


# ─────────────────────────────────────────────────────────────────
# Advise mode — render findings as a markdown advisory block for an
# agent-instruction file (CLAUDE.md / AGENTS.md / GEMINI.md).
# I/O lives only here; advise.py stays pure.
# ─────────────────────────────────────────────────────────────────
def _cmd_advise(audit: str | None, session: str | None,
                write: str | None, min_severity: int) -> int:
    from glassport.advise import render_advisory, wrap_block, splice_block

    if not audit and not session:
        print("usage: glassport advise [--audit <path>] [--session <s.jsonl>] "
              "[--write <FILE>] [--all]", file=sys.stderr)
        return 2

    report = None
    if audit:
        from glassport.audit import audit_path
        report = audit_path(audit)

    annotations = None
    if session:
        from glassport.adapters.mcp_session import from_mcp_session_file
        from glassport.detectors import annotate
        annotations = annotate(from_mcp_session_file(Path(session)))

    content = render_advisory(report, annotations,
                              min_severity=min_severity, base=audit or "")

    if not write:
        # never let a cp1252 console kill the render — degrade the
        # emoji, keep the findings (Windows default stdout is strict)
        block = wrap_block(content)
        try:
            print(block)
        except UnicodeEncodeError:
            enc = getattr(sys.stdout, "encoding", None) or "utf-8"
            print(block.encode(enc, "replace").decode(enc))
        return 0

    target = Path(write)
    # explicit utf-8 both ways: the block contains non-ASCII and the
    # platform default encoding (cp1252 on Windows) must never matter.
    # Context managers ensure handles are released before the idempotent
    # rewrite path re-opens the file (avoiding CI file-lock races).
    existing = ""
    if target.exists():
        with open(target, "r", encoding="utf-8") as fh:
            existing = fh.read()
    try:
        new_text = splice_block(existing, content)
    except ValueError as exc:
        print(f"advise: {exc}; fix or remove the glassport block in {write}",
              file=sys.stderr)
        return 1
    with open(target, "w", encoding="utf-8") as fh:
        fh.write(new_text)
    print(f"advise: wrote observations to {write}")
    return 0


def _cmd_observe(args: list[str]) -> int:
    """`glassport observe --url <remote>` — explicit HTTP observation mode.

    Strict on purpose, and deliberately separate from the `wrap` path's
    positional parsing: an unknown or duplicated option here must fail rather
    than silently select a different mode. Observation only — no gate exists.
    """
    from glassport import tap
    from glassport.adapters.mcp_http import _validate_remote, run_http_tap
    from glassport.decision_journal import DecisionJournal
    from glassport.http_sessions import HTTPObserver, HTTPRegistryLimits

    values: dict[str, str] = {}
    flags = {"--url", "--log-dir", "--journal-dir", "--bind", "--port",
             "--max-sessions"}
    rest = list(args)
    while rest:
        arg = rest.pop(0)
        if arg not in flags:
            print(f"glassport: unknown option {arg!r} for observe; expected "
                  f"one of {' '.join(sorted(flags))}", file=sys.stderr)
            return 2
        if arg in values:
            print(f"glassport: {arg} given more than once", file=sys.stderr)
            return 2
        if not rest:
            print(f"glassport: {arg} requires a value", file=sys.stderr)
            return 2
        values[arg] = rest.pop(0)
    if "--url" not in values:
        print("usage: glassport observe --url <remote-mcp-url> [--log-dir DIR] "
              "[--journal-dir DIR] [--bind HOST] [--port N] [--max-sessions N]",
              file=sys.stderr)
        return 2
    try:
        port = int(values.get("--port", "0"))
        sessions = int(values["--max-sessions"]) if "--max-sessions" in values else None
    except ValueError:
        print("glassport: --port and --max-sessions take integers", file=sys.stderr)
        return 2
    log_dir = Path(values.get("--log-dir", tap.DEFAULT_LOG_DIR))
    journal_dir = Path(values.get("--journal-dir", log_dir / "decisions"))
    # Validate before building anything, so a bad URL never leaves an observer
    # and a journal dangling behind an early return.
    try:
        _validate_remote(values["--url"])
        limits = (HTTPRegistryLimits(max_sessions=sessions) if sessions is not None
                  else HTTPRegistryLimits())
    except ValueError as exc:
        print(f"glassport: invalid observe configuration: {exc}", file=sys.stderr)
        return 2
    observer = HTTPObserver(log_dir, limits=limits)
    journal = DecisionJournal(journal_dir, observer)
    run_http_tap(values["--url"], log_dir, values.get("--bind", "127.0.0.1"),
                 port, observer=observer, journal=journal)
    return 0


def _run_http_gate(remote_url: str, log_dir: Path, port: int = 0, *,
                   endpoint_era: str = "auto",
                   scope_headers: tuple = (), public_surface: bool = False,
                   strict: bool = False,
                   block_sensitive_input_responses: bool = False,
                   policy_rules: Any = None) -> int:
    """`glassport gate --transport http --url <remote>` — HTTP enforcement.

    Deliberately the same construction as `observe`, differing in exactly one
    argument: the journal's mode (plus optional policy flags/rules). Enforcement
    is therefore not a second analysis path that could drift from the observed
    one — it is the observed one, with the verdict it already computed finally
    acted upon. Everything the observe command guarantees about session
    isolation, bounded state and fail-open recording holds here unchanged.
    """
    from glassport.adapters.mcp_http import GATE_MAX_BODY, _validate_remote, run_http_tap
    from glassport.decision_journal import MODE_GATE, DecisionJournal
    from glassport.http_sessions import HTTPObserver, HTTPRegistryLimits

    # Validate before building anything, so a bad URL never leaves an observer
    # and a journal dangling behind an early return (as `observe` does).
    _validate_remote(remote_url)
    # Gate mode refuses any body its observer cannot fold whole, so the
    # observer's frame limit is the enforcement inspection limit.
    observer = HTTPObserver(log_dir, limits=HTTPRegistryLimits(max_frame_bytes=GATE_MAX_BODY),
                            scope_headers=scope_headers, public_surface=public_surface)
    journal = DecisionJournal(
        log_dir / "decisions", observer, mode=MODE_GATE,
        strict=strict,
        block_sensitive_input_responses=block_sensitive_input_responses,
        policy_rules=policy_rules,
    )
    run_http_tap(remote_url, log_dir, port=port, observer=observer,
                 journal=journal, endpoint_era=endpoint_era)
    return 0


_ORIG_RUN_HTTP_GATE = _run_http_gate


# ─────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────
USAGE = """\
glassport — wire-level observability and enforcement for MCP servers

usage: glassport <command> [options]   (`glassport help <command>`, `glassport --version`)

  probe:           glassport probe [--call NAME JSON]... [--log-dir DIR]
                        [--timeout S] [--startup-timeout S] [-o out.html]
                        [--json] [--open] -- <server command...>
                   (be the client: handshake + tools/list through the tap,
                    then write the HTML report. List-only unless --call.
                    exit 0 clean, 1 findings, 3 handshake incomplete)
  wrap (default):  glassport [wrap] [--journal] [--log-dir DIR] -- <server command...>
                   (passive stdio by default; --journal opts into asynchronous,
                    bounded analysis; queue overflow makes evidence incomplete)
                   glassport wrap --transport http --url <remote-mcp-url> [--port N]
                        (passive MITM over MCP Streamable-HTTP; logs both
                         directions to the same JSONL as the stdio tap.
                         --port pins the local proxy port; default random)
  gate:            glassport gate [--controllable] [--strict]
                        [--block-sensitive-input-responses] [--log-dir DIR] -- <server command...>
                   (active: blocks tools/call outside the declared surface;
                    --controllable lets `tui --gate-control` toggle it;
                    --strict blocks when a check cannot run instead of
                    forwarding with a logged gate_skipped marker;
                    --block-sensitive-input-responses also blocks credential-
                    shaped inputResponses on tasks/update)
                   glassport gate --transport http --url <remote-mcp-url> [--strict] [--port N]
                        [--endpoint-era auto|legacy|modern]
                        [--scope-header NAME]... [--public-surface]
                        [--block-sensitive-input-responses] [--enforce-parity]
                        (active MITM over MCP Streamable-HTTP: everything
                         `observe` does, plus the recorded would-blocks are
                         enforced. --port pins the local proxy port; default
                         random. By default only a severity-3 tools/call proved against
                         an observed declared surface is refused — locally,
                         with a JSON-RPC -32000 error and no upstream request.
                         Default forwards missing/partial declarations and
                         faulted analysis. --strict blocks tools/call when
                         evidence is missing, including a failed wire write;
                         complete tools/list first and provide a scope for
                         modern stateless callers (or --public-surface).
                         --block-sensitive-input-responses opts into blocking
                         credential-shaped inputResponses on tools/call and
                         tasks/update; --enforce-parity additionally arms the
                         shared policy rules for semantic taint, declared-schema
                         violations, and outbound credential exfiltration;
                         otherwise PII, taint and schema findings remain warn-only)
  audit:           glassport audit <path> [--json|--sarif]
                        [--provenance [--provenance-cache DIR]
                         [--provenance-refresh]] | audit --rubric
                   (static, pre-deployment: reads source, never runs it.
                    --provenance: opt-in npm/PyPI registry enrichment, off
                    by default so the core audit stays offline/reproducible)
  observe:         glassport observe --url <remote-mcp-url> [--log-dir DIR]
                        [--journal-dir DIR] [--bind HOST] [--port N]
                        [--max-sessions N]
                   (HTTP tap with per-epoch session isolation plus recorded
                    candidate decisions and delivery outcomes. Observation
                    only: nothing is ever blocked)
  replay-decisions: glassport replay-decisions <journal.jsonl>
                        --wire <session.jsonl> [--json]
                   (re-derive one epoch's decisions under identical code;
                    digests cross-check artifacts, not signatures.
                   exit 0 only when analysis is equivalent)
  bundle:          glassport bundle (--wire PATH... | --log-dir DIR)
                        [--journal-dir DIR] [--audit PATH] -o OUT
                        [--sign KEYFILE] [--redact]
                   glassport bundle verify [--public] OUT [--trusted-key PUB] [--json]
                   (exit 0: proven; 1: contradicted; 2: evidence unavailable)
  summarize:       glassport summarize [--json|--sarif] <session.jsonl>
  detect:          glassport detect [--sarif] <session.jsonl>
                   (run all behavioral detectors; exit 0 clean, 1 findings,
                    3 no MCP frames observed, or emit SARIF 2.1.0 with --sarif)
  advise:          glassport advise [--audit <path>] [--session <s.jsonl>] [--write FILE] [--all]
  report:          glassport report <session.jsonl> [-o out.html]
  watch:           glassport watch [log-dir] [--json]
  serve:           glassport serve [--log-dir DIR]
                   (expose glassport itself as a queryable MCP server)
                   glassport serve --http [--port N] [--bind HOST]
                        [--log-dir DIR] [--audit PATH]
                   (web console at http://127.0.0.1:PORT/console —
                    live timeline, drift, audit, SARIF, advisory)
  tui:             glassport tui [session.jsonl] [--log-dir DIR]
                        [--audit PATH] [--gate-control]
                   (live curses inspector; no argument = session picker.
                    --audit adds the static scorecard to the `a` panel;
                    --gate-control lets `!` toggle a controllable gate)
  prune:           glassport prune --older-than 30d [--log-dir DIR]
                        [--apply] [--force] [--threshold N]
                   (retention: dry-run by default; keeps logs carrying
                    detector_error evidence unless --force)
  health:          glassport health [--log-dir DIR] [--last N] [--json]
                   (aggregate tap self-metrics: frames, blocks,
                    detector errors across recent sessions)

(`python3 glassport_tap.py ...` from a clone works identically.)
"""


VERBS = ("probe", "wrap", "gate", "audit", "observe", "replay-decisions", "bundle",
         "summarize", "detect", "advise", "report", "watch", "serve", "tui",
         "prune", "health")
_VERB_HEAD = re.compile(r"^  ([a-z-]+)(?: \([a-z]+\))?:", re.M)


def _verb_usage(verb: str) -> str:
    """That verb's block of USAGE (header line through its last
    continuation line), or the whole USAGE if the verb has no block."""
    heads = list(_VERB_HEAD.finditer(USAGE))
    for i, m in enumerate(heads):
        if m.group(1) == verb:
            end = heads[i + 1].start() if i + 1 < len(heads) else len(USAGE)
            return "usage:\n" + USAGE[m.start():end].rstrip() + "\n"
    return USAGE


def _escape_unencodable_output() -> None:
    """Session logs can carry lone surrogates (json.loads accepts "\\ud800")
    that a UTF-8 stdout cannot encode. Print them backslash-escaped, which
    inside JSON output is still a valid escape, rather than crash mid-report.
    A stream without reconfigure() (e.g. a test's StringIO) is left as is."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError, OSError):
            pass


def _parse_gate_flags(argv: list[str]) -> tuple[list[str], bool, bool]:
    """Strip leading `gate` flags in any order: (rest, controllable, strict)."""
    controllable = strict = False
    while argv and argv[0] in ("--controllable", "--strict"):
        if argv[0] == "--controllable":
            controllable = True
        else:
            strict = True
        argv = argv[1:]
    return argv, controllable, strict


def main(argv: list[str]) -> int:
    from glassport import tap

    if not argv or argv[0] in ("-h", "--help", "help"):
        if argv[1:2] and argv[1] in VERBS:
            print(_verb_usage(argv[1]))
        else:
            print(USAGE)
        return 0
    if argv[0] in ("--version", "-V", "version"):
        from glassport import __version__
        print(f"glassport {__version__}")
        return 0
    # `<verb> --help` answers for every verb here, uniformly, before any
    # verb-specific parsing can mistake the flag for a path, a URL, or (for
    # wrap/gate) a server command to launch
    if argv[0] in VERBS and argv[1:2] and argv[1] in ("-h", "--help"):
        print(_verb_usage(argv[0]))
        return 0

    # "wrap" stays the passive default forever; "gate" is the opt-in
    # enforcing sibling it was reserved for (M5)
    gate: Any = None
    gate_controllable = False
    if argv[0] == "wrap":
        argv = argv[1:]
    elif argv[0] == "gate":
        argv = argv[1:]
        strict = False
        block_sensitive_ir = False
        while argv and argv[0] in ("--controllable", "--strict",
                                   "--block-sensitive-input-responses"):
            if argv[0] == "--controllable":
                gate_controllable = True
            elif argv[0] == "--strict":
                strict = True
            else:
                block_sensitive_ir = True
            argv = argv[1:]
        gate = tap.Gate(strict=strict,
                        block_sensitive_input_responses=block_sensitive_ir)
    if not argv:
        print(USAGE)
        return 2

    if argv[0] == "summarize":
        args = argv[1:]
        as_json = "--json" in args
        as_sarif = "--sarif" in args
        args = [a for a in args if not a.startswith("--")]
        if len(args) != 1:
            print("usage: glassport summarize [--json|--sarif] <session.jsonl>",
                  file=sys.stderr)
            return 2
        _escape_unencodable_output()
        return summarize(Path(args[0]), as_json=as_json, as_sarif=as_sarif)

    if argv[0] == "detect":
        args = argv[1:]
        as_sarif = "--sarif" in args
        args = [a for a in args if not a.startswith("--")]
        if len(args) != 1:
            print(USAGE)
            return 2
        _escape_unencodable_output()
        return _cmd_detect(Path(args[0]), as_sarif=as_sarif)

    if argv[0] == "advise":
        args = argv[1:]
        min_sev = 0 if "--all" in args else 2

        def _val(flag):
            if flag in args:
                idx = args.index(flag) + 1
                return args[idx] if idx < len(args) else None
            return None

        return _cmd_advise(_val("--audit"), _val("--session"),
                           _val("--write"), min_sev)

    if argv[0] == "serve":
        # glassport as a queryable MCP audit server. Lazy import.
        from glassport import server as server_mod
        return server_mod.main(argv[1:])

    if argv[0] == "probe":
        # one-command client: drive a server through the tap, then report
        from glassport import probe as probe_mod
        return probe_mod.main(argv[1:])

    if argv[0] == "report":
        # M3 — static HTML render. Lazy import keeps tap mode import-light.
        from glassport import report as report_mod
        return report_mod.main(argv[1:])

    if argv[0] == "watch":
        # M4 — drift across sessions. Same lazy-import contract.
        from glassport import watch as watch_mod
        return watch_mod.main(argv[1:])

    if argv[0] == "audit":
        # static pre-deployment audit; standalone module, no trace deps
        from glassport import audit as audit_mod
        return audit_mod.main(argv[1:])

    if argv[0] == "tui":
        # live/replay curses inspector. Same lazy-import contract.
        from glassport import tui as tui_mod
        return tui_mod.main(argv[1:])

    if argv[0] == "prune":
        # retention for the log dir; dry-run by default. Lazy import.
        from glassport import prune as prune_mod
        return prune_mod.main(argv[1:])

    if argv[0] == "observe":
        # Explicit HTTP observation mode (session isolation + decision
        # journal). Its own strict parser; the wrap path below is untouched.
        return _cmd_observe(argv[1:])

    if argv[0] == "replay-decisions":
        # Verify recorded decisions against their wire evidence. Lazy import.
        from glassport import decision_replay
        return decision_replay.main(argv[1:])

    if argv[0] == "bundle":
        from glassport import bundle as bundle_mod
        return bundle_mod.main(argv[1:])

    if argv[0] == "health":
        # tap self-metrics over recent sessions. Lazy import.
        from glassport import health as health_mod
        return health_mod.main(argv[1:])

    log_dir = tap.DEFAULT_LOG_DIR
    journal_enabled = False
    while argv and argv[0] in ("--log-dir", "--journal"):
        if argv[0] == "--journal":
            if gate is not None or journal_enabled:
                print("glassport: --journal is a wrap-only flag, given at most once", file=sys.stderr)
                return 2
            journal_enabled = True
            argv = argv[1:]
        else:
            if len(argv) < 2:
                print("glassport: --log-dir requires a directory", file=sys.stderr)
                return 2
            log_dir = Path(argv[1])
            argv = argv[2:]
    # H2.01: passive tap over MCP's Streamable-HTTP transport. Default stays
    # stdio (spawn + relay a child). `--transport http --url <remote>` runs a
    # local MITM proxy instead. Gate (active enforcement) now covers both
    # stdio and HTTP; they differ only in control surface — `--controllable`
    # is stdio-only and refused below for the HTTP gate.
    transport = "stdio"
    remote_url = None
    if argv and argv[0] == "--transport":
        transport = argv[1] if len(argv) > 1 else ""
        argv = argv[2:]
    if argv and argv[0] == "--url":
        remote_url = argv[1] if len(argv) > 1 else None
        argv = argv[2:]
    endpoint_era = "auto"
    if transport == "http":
        if journal_enabled:
            print("glassport: --journal requires stdio wrap", file=sys.stderr)
            return 2
        # Nothing after --url may be silently ignored: a mistyped enforcement
        # option would otherwise run with a weaker posture than was asked for.
        scope_headers: list[str] = []
        public_surface = False
        enforce_parity = False
        port = 0
        port_given = False
        while argv:
            option = argv[0]
            if option not in ("--endpoint-era", "--scope-header",
                              "--public-surface", "--strict", "--port",
                              "--block-sensitive-input-responses",
                              "--enforce-parity"):
                print(f"glassport: unexpected argument {option!r} for --transport http",
                      file=sys.stderr)
                return 2
            if option == "--port":
                if port_given:
                    print("glassport: --port given more than once", file=sys.stderr)
                    return 2
                if len(argv) < 2:
                    print("glassport: --port requires a value", file=sys.stderr)
                    return 2
                try:
                    port = int(argv[1])
                except ValueError:
                    print("glassport: --port must be an integer", file=sys.stderr)
                    return 2
                if not 0 <= port <= 65535:
                    print("glassport: --port must be between 0 and 65535",
                          file=sys.stderr)
                    return 2
                port_given = True
                argv = argv[2:]
                continue
            if gate is None:
                print(f"glassport: {option} applies to gate mode only", file=sys.stderr)
                return 2
            if option == "--strict":
                gate.strict, argv = True, argv[1:]
                continue
            if option == "--block-sensitive-input-responses":
                gate.block_sensitive_input_responses, argv = True, argv[1:]
                continue
            if option == "--public-surface":
                public_surface, argv = True, argv[1:]
                continue
            if option == "--enforce-parity":
                enforce_parity, argv = True, argv[1:]
                continue
            value = argv[1] if len(argv) > 1 else None
            if option == "--endpoint-era":
                from glassport.adapters.mcp_http import ENDPOINT_ERAS
                if value not in ENDPOINT_ERAS:
                    print("glassport: --endpoint-era must be one of "
                          + ", ".join(ENDPOINT_ERAS), file=sys.stderr)
                    return 2
                endpoint_era = value
            else:
                from glassport.http_sessions import _CREDENTIAL_NAMES, _HEADER_TOKEN
                if (value is None or not _HEADER_TOKEN.match(value.lower())
                        or value.lower() in _CREDENTIAL_NAMES):
                    print("glassport: --scope-header needs a header name other than "
                          "the credential headers", file=sys.stderr)
                    return 2
                scope_headers.append(value)
            argv = argv[2:]
        if not remote_url:
            print("usage: glassport %s --transport http --url <remote-mcp-url>"
                  % ("gate" if gate is not None else "wrap"), file=sys.stderr)
            return 2
        if gate is not None and gate_controllable:
            # --controllable toggles the stdio Gate through an override file;
            # the HTTP gate has no such control surface. Refuse rather than
            # accept the flag and quietly enforce unconditionally anyway.
            print("glassport: --controllable applies to the stdio gate only",
                  file=sys.stderr)
            return 2
        from glassport.adapters.mcp_http import run_http_tap
        try:
            if gate is not None:
                # `gate` here is only the sentinel meaning "the user asked for
                # enforcement" — the stdio Gate object itself is never used
                # over HTTP. HTTP enforcement is a property of the decision
                # journal's mode, and runs through the same observer the
                # `observe` command builds.
                http_gate_fn = (tap._run_http_gate
                                if tap._run_http_gate is not _ORIG_RUN_HTTP_GATE
                                else _run_http_gate)
                extra_http_gate_kwargs: dict[str, Any] = {}
                if gate.block_sensitive_input_responses:
                    extra_http_gate_kwargs["block_sensitive_input_responses"] = True
                if enforce_parity:
                    from glassport import policy
                    extra_http_gate_kwargs["policy_rules"] = policy.STDIO_GATE_RULES
                return http_gate_fn(remote_url, log_dir, port=port,
                                    endpoint_era=endpoint_era,
                                    scope_headers=tuple(scope_headers),
                                    public_surface=public_surface,
                                    strict=gate.strict,
                                    **extra_http_gate_kwargs)
            run_http_tap(remote_url, log_dir, "127.0.0.1", port)
        except ValueError as exc:
            print(f"[glassport] invalid --url: {exc}", file=sys.stderr)
            return 2
        except OSError as exc:
            print(f"glassport: cannot bind 127.0.0.1:{port}: {exc}",
                  file=sys.stderr)
            return 2
        return 0
    if transport != "stdio":
        print(f"glassport: unknown transport {transport!r} "
              "(expected 'stdio' or 'http')", file=sys.stderr)
        return 2
    if argv and argv[0] == "--":
        argv = argv[1:]
    if not argv:
        print(USAGE)
        return 2
    # Refuse before run_tap opens a session log: a typo or a flag we don't
    # know is a usage error, not a server to tap.
    if argv[0].startswith("-"):
        print(f"glassport: unknown option {argv[0]!r} (see `glassport --help`)",
              file=sys.stderr)
        return 2
    if shutil.which(argv[0]) is None:
        msg = f"glassport: command not found: {argv[0]}"
        close = difflib.get_close_matches(argv[0], VERBS, n=1)
        if close:
            msg += f" (did you mean `glassport {close[0]}`?)"
        print(msg, file=sys.stderr)
        return 127
    return tap.run_tap(argv, log_dir, gate=gate,
                       gate_controllable=gate_controllable,
                       journal_enabled=journal_enabled)


def cli() -> None:
    """Console-script entry point (``glassport`` command)."""
    sys.exit(main(sys.argv[1:]))


if __name__ == "__main__":
    cli()
