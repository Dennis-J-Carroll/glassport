#!/usr/bin/env python3
"""
glassport_tap — M0 of the Glassport active proxy.

A passive stdio man-in-the-middle for MCP servers. Drop it between any
MCP client (Claude Desktop, Cursor, Claude Code) and any stdio MCP
server. It relays every byte faithfully and logs every JSON-RPC frame
to a JSONL session file.

    The glass before the port. Observe first. Enforce later.

Usage (wrap mode — replaces the server command in your MCP config):

    {
      "mcpServers": {
        "exa": {
          "command": "python3",
          "args": ["/path/to/glassport_tap.py", "--", "npx", "exa-mcp-server"]
        }
      }
    }

Usage (summarize mode — read a session log after the fact):

    python3 glassport_tap.py summarize ~/.glassport/sessions/<file>.jsonl

Design constraints honored:
  * Zero dependencies. Pure stdlib. Runs in Termux.
  * Byte-faithful relay. The tap must NEVER alter, reorder, or delay
    frames beyond pipe latency. If logging fails, relaying continues.
  * Newline-delimited JSON framing per MCP stdio transport. Lines that
    don't parse as JSON are relayed verbatim and logged as raw.
  * Crash-isolated: a logging bug must not kill the session.

Frame log schema (one JSON object per wire line, between header and trailer):
  {
    "schema_version": "0.2",
    "seq":  int,            # monotonic per session, both directions
    "ts":   str,            # ISO 8601 UTC
    "dir":  "c2s" | "s2c",  # client→server or server→client
    "frame": dict | null,   # parsed JSON-RPC frame, if parseable
    "raw":  str | null      # raw line, only when parsing failed
  }

This log is the precursor wire format for InteractionTrace: the
from_mcp_session() adapter consumes exactly these records, and the
summarize command routes through that same adapter — one code path
from wire to report.

Author: Dennis J. Carroll · 2026 (skeleton drafted with Claude)
"""
from __future__ import annotations

from contextlib import nullcontext

from glassport import detectors as _detectors, policy
from glassport.adapters.mcp_session import MCPTraceBuilder
from glassport.attestation import ATTESTATION_KEY, validate_public_key
from glassport.evidence import gate_level
from glassport.detectors import (
    MAX_SCAN_BYTES, find_taint, _schema_problems, _scan_pii, _redact,
    neutralize_text, _TAINT_PATTERNS,
)
from glassport.incremental import (
    ContextDetector,
    DataExfiltrationDetector,
    DetectorEngine,
    FabricatedCallsDetector,
    SemanticTaintDetector,
    StreamingDetector,
)
from glassport.interaction_trace import (
    AnnotationKind,
    Event,
    EventKind,
    HallucinationCategory,
    Part,
    PartKind,
)
from glassport.session import SessionState

import hashlib
import importlib.metadata
import io
import json
import math
import os
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

SCHEMA_VERSION = "0.2"
DEFAULT_LOG_DIR = Path(os.environ.get("GLASSPORT_LOG_DIR",
                                      Path.home() / ".glassport" / "sessions"))


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _source_commit() -> str | None:
    """Installed VCS provenance or explicit build metadata; never infer HEAD."""
    candidate = os.environ.get("GLASSPORT_COMMIT")
    if candidate is None:
        try:
            direct_url = importlib.metadata.distribution("glassport").read_text(
                "direct_url.json")
            candidate = (json.loads(direct_url or "{}").get("vcs_info") or {}).get(
                "commit_id")
        except (importlib.metadata.PackageNotFoundError, ValueError, AttributeError):
            return None
    if isinstance(candidate, str) and re.fullmatch(r"[0-9a-fA-F]{7,64}", candidate):
        return candidate.lower()
    return None


def build_session_header(*, transport: str, mode: str, strict: bool = False,
                         remote_url: str | None = None) -> dict:
    """Tap-owned provenance, with no credential-bearing URL or header value."""
    from glassport import __version__
    from glassport.decision_journal import (DETECTOR_ENGINE_VERSION,
                                            JOURNAL_SCHEMA, POLICY_VERSION)

    header = {"type": "glassport.header", "schema_version": SCHEMA_VERSION,
              "glassport_version": __version__, "commit": _source_commit(),
              "transport": transport, "mode": mode, "strict": bool(strict),
              "redacted": ["url_userinfo", "url_query", "url_fragment", "url_path",
                           "header_values"],
              "policy_version": POLICY_VERSION,
              "detector_engine": DETECTOR_ENGINE_VERSION,
              "journal_schema": JOURNAL_SCHEMA, "started_at": _now_iso()}
    if transport == "stdio":
        header["epoch"] = secrets.token_hex(16)
    if remote_url is not None:
        parsed = urlsplit(remote_url)
        header["remote"] = {
            "scheme": parsed.scheme, "host": parsed.hostname,
            "port": parsed.port,
            "path_sha256": hashlib.sha256(parsed.path.encode("utf-8")).hexdigest(),
        }
    return header


# tools/call arguments nested deeper than this are blocked before any
# scanner runs: the scanners recurse, and a caller-chosen RecursionError
# must not become a fail-open skip of the credential check. Real tool
# schemas are a handful of levels deep.
MAX_ARGUMENT_DEPTH = 64


def _lenient_int(digits: str) -> int | str:
    """parse_int hook: CPython refuses integer literals past
    sys.get_int_max_str_digits() (4300), which V8 accepts. Keep such a
    literal as its digit string so the frame stays inspectable instead of
    becoming a parser differential the gate cannot judge."""
    try:
        return int(digits)
    except ValueError:
        return digits


def _unique_object(pairs: list) -> dict:
    """object_pairs_hook: refuse duplicate keys. Parsers disagree on which
    duplicate wins (V8 and CPython keep the last, some keep the first, serde
    derives reject), so a frame with one is ambiguous and the gate would be
    judging a different message than the peer receives."""
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate object key")
    return obj


def _loads(data: bytes) -> Any:
    """json.loads for gate decisions: tolerant of oversized integers, strict
    about duplicate keys (both are parser differentials)."""
    return json.loads(data, parse_int=_lenient_int, object_pairs_hook=_unique_object)


def _nesting_exceeds(value: Any, limit: int) -> bool:
    """True when dict/list nesting in `value` goes deeper than `limit`
    (a bare container is depth 1). Iterative, so it cannot itself hit the
    recursion limit it guards against."""
    stack = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, dict):
            children = node.values()
        elif isinstance(node, list):
            children = node
        else:
            continue
        if depth > limit:
            return True
        stack.extend((child, depth + 1) for child in children)
    return False


def _dumps_strict_json(obj: Any) -> str:
    """ASCII json.dumps that never emits Infinity/-Infinity/NaN, which are
    not JSON: strict parsers (V8's JSON.parse) reject the whole message.
    json.loads reads an overflowing literal such as 1e400 as inf; it is
    re-emitted as 1e999, which parses back to the same infinity. NaN (which
    json.loads also accepts) becomes null. Mutates non-finite floats in
    `obj`; the walk is iterative, so peer-sized nesting cannot overflow it."""
    text = json.dumps(obj, ensure_ascii=True)
    if "Infinity" not in text and "NaN" not in text:
        return text
    token = "\x00glassport-" + secrets.token_hex(8)   # unguessable by the peer
    literals = {token + "p": "1e999", token + "m": "-1e999", token + "n": "null"}
    stack = [obj]
    while stack:
        node = stack.pop()
        pairs = node.items() if isinstance(node, dict) else enumerate(node)
        for key, value in list(pairs):
            if isinstance(value, float) and not math.isfinite(value):
                node[key] = token + ("p" if value > 0 else "m" if value < 0 else "n")
            elif isinstance(value, (dict, list)):
                stack.append(value)
    text = json.dumps(obj, ensure_ascii=True)
    for sentinel, literal in literals.items():
        text = text.replace(json.dumps(sentinel, ensure_ascii=True), literal)
    return text


def _minimal_read_response(rid: Any, contents: list) -> bytes:
    """A resources/read response carrying only the string fields a client
    renders from each content item. Used when the server's full frame is
    too deep to re-encode; shallow by construction."""
    kept = [{k: v for k, v in item.items()
             if k in ("uri", "mimeType", "text", "blob") and isinstance(v, str)}
            for item in contents if isinstance(item, dict)]
    return (json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"contents": kept}},
                       ensure_ascii=True) + "\n").encode("utf-8")


def _note_skip(info: dict | None, tool: str | None, reason: str) -> dict:
    """Record a fail-open check fault on the forward marker. The first
    fault keeps the `reason` field; later ones append to `also_skipped`,
    so the log shows every check that could not run."""
    if info is None:
        return {"action": "gate_skipped", "tool": tool, "reason": reason}
    info.setdefault("also_skipped", []).append(reason)
    return info


# ─────────────────────────────────────────────────────────────────
# Session logger — append-only JSONL, thread-safe, failure-isolated.
# ─────────────────────────────────────────────────────────────────
def _serialize_entry(entry: dict) -> str:
    """One JSONL line for an envelope. A frame that parsed but is too deep to
    re-encode is kept as wire text in the SAME dict (so what a live fold saw
    and what is on disk never differ); a lone surrogate json.loads accepted
    but UTF-8 cannot carry is escaped, never dropped."""
    try:
        text = json.dumps(entry, ensure_ascii=False)
    except RecursionError:
        # build_session_entry already applied the wire-text fallback for a
        # frame it could not re-encode; a caller-mutated entry gets the same
        # treatment with whatever raw text it carries.
        entry["frame"] = None
        text = json.dumps(entry, ensure_ascii=False)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        text = json.dumps(entry, ensure_ascii=True)
    return text


def build_session_entry(direction: str, line: bytes, gate: dict | None = None,
                        metadata: dict | None = None, *,
                        observation: dict | None = None,
                        wire_bytes: bytes | None = None,
                        seq: int) -> tuple[dict, str]:
    """The envelope :meth:`SessionLog.record` writes for one wire line, plus
    its serialization. Pure: builds the dict every reader (`MCPTraceBuilder`,
    `from_mcp_session_file`, replay) consumes, without touching a file, so a
    live fold can be fed the exact object that is then written."""
    text = line.decode("utf-8", errors="replace").rstrip("\r\n")
    frame, raw = None, None
    try:
        frame = json.loads(text)
    except (json.JSONDecodeError, ValueError, RecursionError):
        raw = text
    entry = {
        "schema_version": SCHEMA_VERSION,
        "seq": seq,
        "ts": _now_iso(),
        "dir": direction,
        "frame": frame,
        "raw": raw,
    }
    if gate is not None:
        entry["gate"] = {**gate, "evidence_level": gate_level(gate)}
    if metadata is not None:
        entry["sse_meta"] = metadata
    if observation is not None:
        entry["http_observation"] = observation
    if wire_bytes is not None:
        import base64
        entry["wire_b64"] = base64.b64encode(wire_bytes).decode("ascii")
    try:
        serialized = json.dumps(entry, ensure_ascii=False)
    except RecursionError:
        # Parsed but too deep to re-encode: keep the wire text rather than
        # silently dropping the entry.
        entry["frame"], entry["raw"] = None, text
        serialized = json.dumps(entry, ensure_ascii=False)
    try:
        serialized.encode("utf-8")
    except UnicodeEncodeError:
        # json.loads accepts lone surrogates ("\\ud800") that UTF-8 cannot
        # carry: escape this entry, never drop it.
        serialized = json.dumps(entry, ensure_ascii=True)
    return entry, serialized


class SessionLog:
    def __init__(self, path: Path, header: dict | None = None):
        # Create the session dir private (0o700) and the log file private
        # (0o600) explicitly, independent of the caller's umask. Glassport
        # logs full MCP traffic — credentials, PII — so world/group access is
        # a policy violation, not a preference. POSIX only; on other OSes the
        # mode is advisory and we fall back to normal open() (SECURITY.md).
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name == "posix":
            # mkdir(mode=) is subject to umask, and exist_ok means a looser
            # pre-existing dir is possible — re-assert 0o700 either way.
            try:
                os.chmod(path.parent, 0o700)
            except OSError:
                pass
            # O_CREAT with an explicit 0o600 avoids the window where the file
            # exists at the umask-default mode before a chmod; fchmod
            # re-asserts if the file pre-existed looser.
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            self._fh = os.fdopen(fd, "ab", buffering=0)
        else:
            # Non-POSIX: st_mode is advisory; do not fake enforcement.
            self._fh = open(path, "ab", buffering=0)
        self._lock = threading.RLock()
        self.header = header
        self._seq = 0
        self.write_failures = 0
        self._warned_write_failure = False
        self.path = path
        self._digest = hashlib.sha256()
        self._entries_written = 0
        if header is not None:
            try:
                self._write(json.dumps(header, ensure_ascii=True) + "\n")
            except Exception:
                self.close()
                raise

    def _write(self, text: str) -> bytes:
        """Count failed append calls once; caller holds the session lock."""
        try:
            encoded = text.encode("utf-8")
            written = self._fh.write(encoded)
            if type(written) is not int or written < 0 or written > len(encoded):
                raise OSError("invalid session log write count")
            self._digest.update(encoded[:written])
            if written != len(encoded):
                raise OSError("short session log write")
            return encoded
        except Exception:
            self.write_failures += 1
            if not self._warned_write_failure:
                self._warned_write_failure = True
                try:
                    print("[glassport] session log write failed; capture incomplete; "
                          "relay continues", file=sys.stderr)
                except Exception:
                    pass
            raise

    def file_mode(self) -> int | None:
        """POSIX permission bits of the open log, or None (non-POSIX / error)."""
        if os.name != "posix":
            return None
        try:
            return os.fstat(self._fh.fileno()).st_mode & 0o777
        except (OSError, ValueError):
            return None

    def record(self, direction: str, line: bytes,
               gate: dict | None = None,
               metadata: dict | None = None, *,
               observation: dict | None = None,
               wire_bytes: bytes | None = None,
               sequence: int | None = None) -> dict | None:
        """Log one wire line; return its envelope on write success, else None.

        Never raises — relay must outlive logging. The receipt proves only a
        successful write call, not fsync durability or transport delivery.
        HTTP observation metadata is trusted outer evidence, never peer JSON.
        wire_bytes optionally preserves exact HTTP frame bytes as base64.
        sequence optionally assigns a strictly increasing caller-owned order,
        preserving linkage even after an earlier failed recording attempt.

        `gate` marks frames the gate acted on: {"action": "blocked"} on a
        c2s frame the server never received, {"action": "injected"} on an
        s2c frame the server never sent. Optional field — older schema 0.1
        logs without it stay readable.

        `metadata` carries transport-level annotations that must not be
        smashed into the parseable frame. For SSE it holds fields such as
        ``event``, ``id``, and ``retry`` so the JSON-RPC payload can still
        be logged as a structured ``frame``.

        Equivalent to :func:`build_session_entry` followed by
        :meth:`write_entry` under one lock; a caller that must fold an entry
        before it knows every outer fact uses those two steps directly.
        """
        try:
            with self._lock:
                seq = self._claim_sequence(sequence)
                entry, text = build_session_entry(
                    direction, line, gate=gate, metadata=metadata,
                    observation=observation, wire_bytes=wire_bytes, seq=seq)
                self._write(text + "\n")
                self._entries_written += 1
                return entry
        except Exception:
            return None  # logging is best-effort; the relay is sacred

    def record_with_digest(self, direction: str, line: bytes,
                           gate: dict | None = None, metadata: dict | None = None,
                           *, observation=None, wire_bytes=None, sequence=None):
        """Build once and append once; return the exact entry and line digest.

        The reentrant lock keeps sequence allocation and write_entry atomic.
        Existing record callers retain their original envelope-only receipt.
        """
        try:
            with self._lock:
                seq = self._seq + 1 if sequence is None else sequence
                entry, text = build_session_entry(
                    direction, line, gate=gate, metadata=metadata,
                    observation=observation, wire_bytes=wire_bytes, seq=seq)
                digest = self.write_entry(entry, text)
                return (entry, digest) if digest else None
        except Exception:
            return None  # logging is best-effort; the relay is sacred

    def _claim_sequence(self, sequence: int | None) -> int:
        """Caller holds the lock. Validates and advances the log's sequence."""
        if sequence is not None:
            if type(sequence) is not int or sequence <= self._seq:
                raise ValueError('session sequence must increase')
            self._seq = sequence
        else:
            self._seq += 1
        return self._seq

    def write_entry(self, entry: dict, text: str | None = None) -> str | None:
        """Append one envelope built by :func:`build_session_entry`; SHA-256 on
        a successful write call. `text` is its serialization when the caller
        still holds the one build_session_entry returned and has not changed
        the entry since; otherwise it is serialized here. Never raises."""
        try:
            with self._lock:
                self._claim_sequence(entry.get("seq"))
                if text is None:
                    text = _serialize_entry(entry)
                written = self._write(text + "\n")
                self._entries_written += 1
            return hashlib.sha256(written).hexdigest()
        except Exception:
            return None

    def write_json(self, entry: dict) -> str | None:
        """Append one caller-shaped JSON record; SHA-256 on a successful write.

        Not a wire frame and not part of the session schema: this is the
        private-file append primitive (0700 dir, 0600 file, one lock, never
        raises) reused by the decision journal, which owns its OWN files.
        Decision evidence and wire evidence are never written to one file.
        """
        try:
            line = json.dumps(entry, ensure_ascii=False) + "\n"
            with self._lock:
                written = self._write(line)
            return hashlib.sha256(written).hexdigest()
        except Exception:
            return None  # journaling is best-effort; the relay is sacred

    def write_metrics(self, **fields) -> None:
        """One self-observation line at session end (H1.09): what the tap
        itself witnessed — frames seen, blocks, duration, bytes. Tagged
        with "type": "glassport.metrics" so the adapter filters it out of
        every analysis view; detector-side facts are computed offline by
        `glassport health`, never asserted here. Never raises."""
        try:
            with self._lock:
                entry = {"type": "glassport.metrics", "ts": _now_iso(),
                         "frames_seen": self._seq, **fields}
                entry["write_failures"] = self.write_failures
                entry.setdefault("log_bytes", self._fh.tell())
                entry["log_sha256"] = self._digest.hexdigest()
                entry["entries_written"] = self._entries_written
                entry["seq_range"] = [1, self._seq] if self._seq else None
                self._write(json.dumps(entry, ensure_ascii=False) + "\n")
        except Exception:
            pass  # metrics are best-effort; the relay is sacred

    def close(self) -> None:
        try:
            self._fh.close()
        except Exception:
            pass


def open_session_log(path: Path, *, transport: str = "stdio",
                     mode: str = "wrap", strict: bool = False,
                     remote_url: str | None = None,
                     session: bool = True) -> "SessionLog | None":
    """Create a verified-private session log, or return None so the relay
    runs without recording. The relay is sacred: neither an unwritable dir
    nor a permission we could not secure may kill the session — we disable
    logging loudly instead."""
    try:
        header = (build_session_header(transport=transport, mode=mode,
                                       strict=strict, remote_url=remote_url)
                  if session else None)
        log = SessionLog(path, header=header)
    except OSError as exc:
        print(f"[glassport] logging disabled: cannot write to {path.parent} "
              f"({exc}) -- check permissions or set $GLASSPORT_LOG_DIR; "
              f"relay continues", file=sys.stderr)
        return None
    mode = log.file_mode()
    if mode is not None and (mode & 0o077):
        print(f"[glassport] logging disabled: {path} is not owner-only "
              f"(mode {mode:04o}) -- refusing to record sensitive traffic to "
              f"a readable file; relay continues", file=sys.stderr)
        log.close()
        return None
    return log


# Map DetectorEngine fault detector names to the stdio Gate's canonical
# gate_skipped / --strict reason codes.
_GATE_DETECTOR_SKIP_REASON: dict[str, str] = {
    "semantic_taint": "taint_scan_error",
    "params_extras_taint": "taint_scan_error",
    "context_violations": "schema_scan_error",
    "data_exfiltration": "pii_scan_error",
    "params_extras_pii": "pii_scan_error",
}


class _ParamsExtrasTaintDetector(StreamingDetector):
    """Scan non-`arguments` params fields (e.g. `_meta`, siblings) for taint (A2)."""

    name = "params_extras_taint"

    def on_event(self, event: Event, state: SessionState) -> list:
        if event.kind != EventKind.TOOL_CALL:
            return []
        frame = _detectors._json_frame(event)
        params = frame.get("params") if isinstance(frame, dict) else None
        if not isinstance(params, dict):
            return []
        extras = {k: v for k, v in params.items() if k not in ("name", "arguments")}
        if not extras:
            return []
        hit = _detectors.find_taint(extras)
        if hit is None:
            return []
        pat_name, key_path, _snippet = hit
        name = params.get("name")
        return [_detectors._ann(
            event, AnnotationKind.HALLUCINATION, pat_name,
            f"tools/call '{name}' params field '{key_path}' contains a "
            f"semantic taint signature ({pat_name})",
            severity=3, category=HallucinationCategory.TOOL_USE)]


class _ParamsExtrasPiiDetector(StreamingDetector):
    """Scan non-`arguments` params fields (e.g. `_meta`, siblings) for severity-3 PII (A2)."""

    name = "params_extras_pii"

    def on_event(self, event: Event, state: SessionState) -> list:
        if event.kind != EventKind.TOOL_CALL:
            return []
        frame = _detectors._json_frame(event)
        params = frame.get("params") if isinstance(frame, dict) else None
        if not isinstance(params, dict):
            return []
        extras = {k: v for k, v in params.items() if k not in ("name", "arguments")}
        if not extras:
            return []
        blob = json.dumps(extras, ensure_ascii=False, default=str)
        name = params.get("name")
        out = []
        for pat, value in _detectors._scan_pii(blob):
            if pat.severity == 3:
                out.append(_detectors._ann(
                    event, AnnotationKind.DIVERGENCE, f"pii_{pat.category}",
                    f"tools/call '{name}' params contain {pat.description}: "
                    f"{_detectors._redact(value, pat.category)}",
                    severity=3, category=HallucinationCategory.TOOL_USE,
                    pii_category=pat.category, tool=name))
        return out


# ─────────────────────────────────────────────────────────────────
# Gate — M5. Active enforcement on the c2s path. Opt-in, last, on
# purpose: it ships only because the passive detectors came first.
# ─────────────────────────────────────────────────────────────────
class Gate:
    """
    Blocks c2s tools/call frames that name a tool outside the server's
    declared surface, or trip the shared DetectorEngine + policy.PolicyRules
    checks (semantic taint, declared schema, outbound credentials, opt-in
    sensitive inputResponses). Everything else relays untouched.

    The gate only blocks what the wire can prove. The declaration is the
    shared SessionState fold (the same one the HTTP gate and replay use):
    only a complete, correlated tools/list reply establishes or replaces
    it; a server's notifications/tools/list_changed or an elapsed ttlMs
    makes it unknown (never empty); a reply from before an invalidation
    restores nothing. A pipelined client may fire tools/call while a
    listing is in flight, so the gate HOLDS such calls (blocking the c2s
    pump; stdio backpressure is the flow control a real client expects
    anyway) until that listing settles or `hold_timeout` expires. With no
    current declaration it fails open and the forwarded frame is logged
    with a "gate_skipped" marker, so the log still shows enforcement was
    impossible. The latest complete declaration IS the contract: a server
    that re-declares a smaller surface shrinks what it may be asked to do.

    A blocked request never reaches the server; the client receives a
    synthesized JSON-RPC error (code -32000) whose error.data carries
    {"glassport": "gate_blocked"} so callers can tell the gate's voice
    from the server's. Both the blocked frame and the injected response
    are logged with a "gate" marker — the session log records what each
    side actually saw, and they legitimately differ.
    """

    # Shared enforcement ruleset aligned with `glassport.policy.STDIO_GATE_RULES`.
    policy_rules: policy.PolicyRules = policy.STDIO_GATE_RULES

    def __init__(self, hold_timeout: float = 2.0,
                 control_path: "Path | None" = None,
                 idempotency_ttl: float = 5.0,
                 idempotency_max_repeats: int = 3,
                 enforce_attestation: bool = False,
                 attestation_pubkey_b64: str | None = None,
                 strict: bool = False,
                 block_sensitive_input_responses: bool = False,
                 policy_rules: policy.PolicyRules | None = None) -> None:
        if enforce_attestation:
            validate_public_key(attestation_pubkey_b64)
        if policy_rules is not None and not isinstance(policy_rules, policy.PolicyRules):
            raise ValueError("policy_rules must be a PolicyRules instance")
        # Fault policy. False (default): a check that cannot run fails open
        # with a logged gate_skipped marker. True (opt-in, `gate --strict`):
        # it blocks instead, naming the fault in data.reason.
        self.strict = strict
        base_rules = (policy_rules if policy_rules is not None
                      else policy.STDIO_GATE_RULES)
        effective_ir = (bool(block_sensitive_input_responses)
                        or base_rules.block_sensitive_input_responses)
        self.block_sensitive_input_responses = effective_ir
        self.policy_rules = policy.PolicyRules(
            block_fabricated=base_rules.block_fabricated,
            block_sensitive_input_responses=effective_ir,
            block_taint=base_rules.block_taint,
            block_schema_violation=base_rules.block_schema_violation,
            block_pii_exfiltration=base_rules.block_pii_exfiltration,
        )
        self._lock = threading.Lock()
        # Declaration facts: the wire as the server saw it, folded in order.
        # Guarded by _lock; _state_changed wakes calls held for a listing.
        self._builder = MCPTraceBuilder(retain_events=False)
        self._fold_seq = 0
        self._state_changed = threading.Condition(self._lock)
        self._pending_reads: dict[Any, str] = {}  # jsonrpc id -> uri
        self._hold_timeout = hold_timeout
        self.blocked_count = 0
        self.idempotency_ttl = idempotency_ttl
        self.idempotency_max_repeats = idempotency_max_repeats
        # request_hash -> (count, first_seen_monotonic)
        self._recent_calls: dict[str, tuple[int, float]] = {}
        self.enforce_attestation = enforce_attestation
        self.attestation_pubkey_b64 = attestation_pubkey_b64
        # Runtime enable/disable via an override file (M6 TUI control).
        # None (the default) means enforcement is unconditional. Only a
        # tap launched with `gate --controllable` sets this.
        #
        # Threat-model note: the wrapped server runs as the same user,
        # so a hostile server process could write this file itself —
        # same-uid isolation is not achievable here (such a process
        # could equally kill the tap). The override protects against
        # accidents and cross-user actors; every call forwarded while
        # disabled still carries a "gate_disabled" marker in the log.
        self.control_path = control_path

    def _eval_state(self, snapshot: tuple[frozenset[str], dict[str, dict]] | None
                    ) -> SessionState:
        """Build a point-in-time SessionState view from an atomic declaration snapshot."""
        state = SessionState()
        state.ready = True
        if snapshot is not None:
            declared, declared_defs = snapshot
            state.surface = set(declared)
            state.tool_defs = declared_defs
        return state

    def _run_engine(self, event: Event, eval_state: SessionState,
                    active: tuple[StreamingDetector, ...]
                    ) -> tuple[list, policy.Decision]:
        """Run DetectorEngine + policy.decide() over one candidate c2s event.

        Preserves fault isolation (detector exceptions become `detector_error`
        annotations) and forwards any test-level patches on `glassport.tap`'s
        re-exported scanner functions into `glassport.detectors` for the call.
        """
        overrides: list[tuple[str, Any]] = []
        for attr, local_fn in (("find_taint", find_taint),
                               ("_schema_problems", _schema_problems),
                               ("_scan_pii", _scan_pii)):
            orig = getattr(_detectors, attr)
            if local_fn is not orig:
                overrides.append((attr, orig))
                setattr(_detectors, attr, local_fn)
        try:
            annotations = DetectorEngine(active).on_event(event, eval_state)
        finally:
            for attr, orig in overrides:
                setattr(_detectors, attr, orig)
        decision = policy.decide(event.id, annotations, rules=self.policy_rules)
        return annotations, decision

    def _error_object(self, rid, reason: str, tool: str | None, message: str,
                      suggestion: str | None = None, **extra_data) -> dict | None:
        """The JSON-RPC error object behind _block, or None when `rid` is
        unaddressable (see _block)."""
        if rid is None or isinstance(rid, bool) or not isinstance(rid, (str, int, float)):
            return None
        if isinstance(rid, float) and not math.isfinite(rid):
            return None
        data = {"glassport": "gate_blocked", "reason": reason, **extra_data}
        if tool is not None:
            data["tool"] = tool
        if suggestion is not None:
            data["suggestion"] = suggestion
        return {"jsonrpc": "2.0", "id": rid,
                "error": {"code": -32000, "message": message, "data": data}}

    def _strict_block(self, frame: dict, tool: str | None, skipped: dict
                      ) -> tuple[str, bytes | None, dict | None]:
        """Strict mode: a check that could not run blocks the call. The first
        fault is the reason; any later ones travel in also_skipped."""
        reasons = [skipped.get("reason"), *skipped.get("also_skipped", [])]
        reasons = [r for r in reasons if isinstance(r, str)] or ["gate_check_error"]
        extra = {"also_skipped": reasons[1:]} if len(reasons) > 1 else {}
        self.blocked_count += 1
        response = self._block(
            frame.get("id"), reasons[0], tool,
            f"glassport gate: tools/call '{tool}' blocked — strict mode: "
            f"{', '.join(reasons)} could not run",
            suggestion="Retry later; the gate could not complete its checks.",
            **extra)
        return ("block", response,
                {"action": "blocked", "tool": tool, "reason": reasons[0], **extra})

    def fault_verdict(self, line: bytes) -> tuple[str, bytes | None, dict | None]:
        """Decision for a line whose check_c2s raised. Default: forward the
        original bytes with a gate_skipped marker (fail open, visibly).
        Strict and enforcing: block, answering the request id if one can be
        read. Never raises."""
        forward = ("forward", None,
                   {"action": "gate_skipped", "reason": "gate_check_error"})
        if not self.strict:
            return forward
        try:
            if not self._enforcement_on():
                return forward
        except Exception:
            pass   # strict: an unreadable override keeps enforcement on
        response = None
        try:
            frame = _loads(line)
            if isinstance(frame, dict):
                response = self._block(
                    frame.get("id"), "gate_check_error", None,
                    "glassport gate: request blocked — strict mode: the gate "
                    "check failed")
        except Exception:
            response = None
        self.blocked_count += 1
        return ("block", response,
                {"action": "blocked", "tool": None, "reason": "gate_check_error"})

    def _block_batch(self, batch: list) -> tuple[str, bytes | None, dict | None]:
        """JSON-RPC batches are refused whole while enforcing: MCP 2025-06-18
        removed batching, and checking elements one by one would mean
        splitting a byte-faithful relay. No element is ever forwarded. Each
        addressable request gets a -32000 batch_unsupported error, returned
        together as one batch response; notifications, client replies,
        unaddressable ids, and nested arrays get nothing, and a batch with no
        addressable request gets no response at all."""
        if not self._enforcement_on():
            return ("forward", None,
                    {"action": "gate_disabled", "tool": None,
                     "reason": "batch_unsupported"})
        self.blocked_count += 1
        errors = []
        for element in batch:
            if isinstance(element, dict) and "method" in element:
                err = self._error_object(
                    element.get("id"), "batch_unsupported", None,
                    "glassport gate: JSON-RPC batch requests are not supported; "
                    "no request in this batch was forwarded",
                    suggestion="Send each request as its own message.")
                if err is not None:
                    errors.append(err)
        response = ((json.dumps(errors, ensure_ascii=True) + "\n").encode("utf-8")
                    if errors else None)
        return ("block", response,
                {"action": "blocked", "tool": None, "reason": "batch_unsupported"})

    def _block(self, rid, reason: str, tool: str | None, message: str,
               suggestion: str | None = None, **extra_data) -> bytes | None:
        """Build the synthesized JSON-RPC error for any gate block.

        All gate blocks reuse -32000 and distinguish checks via data.reason.
        Callers build suggestions from known structured values, never from
        matched payload content.

        Only a JSON-RPC id (string or finite number) is echoed. A notification
        (no id) gets nothing back, and so does a caller-built container,
        boolean, or non-finite number: such a request is unaddressable, and
        re-encoding a deeply nested id could itself overflow and turn the
        block into a fail-open forward.
        """
        err = self._error_object(rid, reason, tool, message, suggestion, **extra_data)
        if err is None:
            return None
        # ASCII-escaped: the message quotes caller text, which may hold lone
        # surrogates that UTF-8 cannot encode; the resulting exception would
        # otherwise turn a block into a fail-open forward.
        return (json.dumps(err, ensure_ascii=True) + "\n").encode("utf-8")

    def _idempotency_hit(self, name: str, arguments: Any) -> bool:
        """Detect repeated canonical calls in a monotonic TTL window."""
        now = time.monotonic()
        key = hashlib.sha256(json.dumps(
            {"name": name, "arguments": arguments},
            sort_keys=True, default=str).encode("utf-8")).hexdigest()
        with self._lock:
            stale = [k for k, (_, ts) in self._recent_calls.items()
                     if now - ts > self.idempotency_ttl]
            for k in stale:
                del self._recent_calls[k]
            count, first_seen = self._recent_calls.get(key, (0, now))
            count += 1
            self._recent_calls[key] = (count, first_seen)
            return count > self.idempotency_max_repeats

    def _enforcement_on(self) -> bool:
        """Consult the override file. Fail-closed: enforcement stays ON
        unless the file is a well-formed {"enforce": false} owned by
        this uid with no group/world write bits."""
        p = self.control_path
        if p is None:
            return True
        if os.name != "posix":
            # Windows has no uid and st_mode is decorative — the
            # owner/permission proof this reader requires cannot be
            # expressed. Fail closed: enforcement stays ON and the
            # override file is inert (documented in SECURITY.md).
            return True
        try:
            st = p.stat()
            if st.st_uid != os.getuid() or (st.st_mode & 0o022):
                return True
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError, RecursionError):
            return True
        if not isinstance(data, dict):
            return True
        # Only a literal JSON false disables enforcement; null, 0, "", [] and
        # {} are falsy but are not the documented {"enforce": false}.
        return data.get("enforce", True) is not False

    def _fold(self, direction: str, line: bytes) -> None:
        """Fold one relayed line into the declaration facts. Never raises.

        A fold fault is attributed to its direction: a server line that
        cannot be folded leaves the declaration unknown (it may have been a
        retraction), while a client line only abandons a pending listing
        (a caller must not be able to switch enforcement off).
        """
        try:
            frame = _loads(line)
        except (json.JSONDecodeError, ValueError, UnicodeDecodeError,
                RecursionError):
            return
        if not isinstance(frame, dict):
            return
        with self._state_changed:
            try:
                self._fold_seq += 1
                self._builder.ingest_frame({"seq": self._fold_seq, "ts": _now_iso(),
                                            "dir": direction, "frame": frame})
            except Exception:
                state = self._builder.state
                if direction == "s2c":
                    state._invalidate_declaration()
                else:
                    state._cancel_pending_declaration()
            self._state_changed.notify_all()

    def observe_s2c(self, line: bytes) -> None:
        """Fold a server line before the client sees it. Never raises."""
        self._fold("s2c", line)

    def observe_c2s(self, line: bytes) -> None:
        """Fold a client line the server is about to receive. Never raises.

        Called only for forwarded lines, before they are written, so a fast
        reply always finds its request already correlated.
        """
        self._fold("c2s", line)

    def _declaration(self) -> tuple[frozenset[str], dict[str, dict]] | None:
        """Names and tool definitions from one consistent state, or None
        when no declaration is current. Caller holds _lock."""
        state = self._builder.state
        if state.surface is None or not state.current_at(_now_iso()):
            return None
        return state.surface, state.tool_defs

    def _await_declaration(self) -> tuple[frozenset[str], dict[str, dict]] | None:
        """Current declaration, waiting (lock released) only while a
        correlated listing is in flight. Rechecked after every wake."""
        deadline = None
        with self._state_changed:
            snapshot = self._declaration()
            while snapshot is None and self._builder.state.listing_in_flight:
                if deadline is None:
                    deadline = time.monotonic() + self._hold_timeout
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._state_changed.wait(remaining)
                snapshot = self._declaration()
            return snapshot

    def _take_pending_read(self, rid: Any) -> str | None:
        """Pop the uri of the resources/read this reply answers, for the log
        marker only. A boolean id never pops: True == 1 in Python, so a
        {"id": true} primer used to consume pending read 1 (A9)."""
        if rid is None or isinstance(rid, bool):
            return None
        try:
            with self._lock:
                return self._pending_reads.pop(rid, None)
        except TypeError:   # unhashable id: answers no tracked request
            return None

    def _uninspectable_s2c(self, reason: str
                           ) -> tuple[str, bytes | None, dict | None]:
        """A server line the gate cannot read may be a resources/read reply
        whose text a client parser (V8) would still accept, and its id is
        unreadable. While enforcing it is dropped, not released."""
        if not self._enforcement_on():
            return ("forward", None, {"action": "gate_disabled", "reason": reason})
        return ("drop", None, {"action": "quarantine_dropped", "reason": reason})

    def check_s2c(self, line: bytes
                  ) -> tuple[str, bytes | None, dict | None]:
        """Forward results, or rewrite tainted resources/read text in place.

        A scan failure preserves the original response so the waiting client
        still receives it. Readable results are never dropped by this check;
        unreadable lines are (see _uninspectable_s2c). Blank lines pass.
        """
        if not line.strip():
            return ("forward", None, None)
        try:
            frame = _loads(line)
        except RecursionError:
            return self._uninspectable_s2c("frame_too_deep")
        except (json.JSONDecodeError, ValueError, UnicodeDecodeError):
            return self._uninspectable_s2c("uninspectable_frame")
        if isinstance(frame, list):
            # the gate refuses client batches, so a server batch answers
            # nothing legitimate; it could smuggle a read reply past the scan
            return self._uninspectable_s2c("batch_unsupported")
        if not isinstance(frame, dict):
            return self._uninspectable_s2c("uninspectable_frame")
        if "method" in frame:
            return ("forward", None, None)
        uri = None
        rid = None
        try:
            rid = frame.get("id")
            uri = self._take_pending_read(rid)
            result = frame.get("result")
            if not isinstance(result, dict):
                return ("forward", None, None)
            contents = result.get("contents")
            if not isinstance(contents, list):
                return ("forward", None, None)
            # A `contents` array is the shape of a resources/read result (tool
            # results use `content`). Scan it whatever its id: MCP SDKs
            # normalize response ids (TS Number(id), Python int(str)), so "1",
            # 1.0 or true all reach request 1, and correlating on the pending
            # id let a mismatched id carry unneutralized text (A8).
            if uri is None:
                uri = next((item.get("uri") for item in contents
                            if isinstance(item, dict)
                            and isinstance(item.get("uri"), str)), None)
            changed = False
            for item in contents:
                if not isinstance(item, dict):
                    continue
                text = item.get("text")
                if not isinstance(text, str):
                    continue
                # detection reads only the first MAX_SCAN_BYTES; a longer text
                # is neutralized whole rather than trusted past the cap (A4)
                if len(text) > MAX_SCAN_BYTES or find_taint({"text": text}) is not None:
                    sanitized = neutralize_text(text)
                    # Unicode neutralization preserves ASCII delimiters.
                    # Reuse the detection pattern to remove those explicitly.
                    for kind, pattern in _TAINT_PATTERNS:
                        if kind == "role_switch_delimiter":
                            sanitized = pattern.sub("[role delimiter removed]", sanitized)
                    item["text"] = sanitized
                    changed = True
            if not changed:
                return ("forward", None, None)
            # ASCII-escaped so a lone surrogate in any sibling field cannot
            # fail the encode and release the unneutralized original.
            try:
                new_line = (_dumps_strict_json(frame) + "\n").encode("utf-8")
            except RecursionError:
                # The server sized this structure; near the parser's depth
                # limit it can parse but not re-encode. Deliver only the
                # neutralized contents instead of releasing the original. A
                # container id could itself be too deep to encode (and TS
                # clients read Number([[1]]) as 1), so such a reply is dropped.
                if isinstance(rid, bool) or not isinstance(rid, (str, int, float)):
                    return ("drop", None,
                            {"action": "quarantine_dropped", "uri": uri,
                             "reason": "unencodable_reply"})
                new_line = _minimal_read_response(rid, contents)
                return ("rewrite", new_line,
                        {"action": "quarantined", "uri": uri, "reduced": True})
        except Exception:
            if self.strict and self._enforcement_on():
                # strict: never release a read reply the quarantine could
                # not finish; answer its id with an error, or drop it
                withheld = self._block(
                    rid, "quarantine_scan_error", None,
                    "glassport gate: resource content withheld — strict mode: "
                    "the quarantine scan failed")
                if withheld is None:
                    return ("drop", None, {"action": "quarantine_dropped",
                                           "uri": uri, "reason": "quarantine_scan_error"})
                return ("rewrite", withheld, {"action": "quarantine_withheld",
                                              "uri": uri, "reason": "quarantine_scan_error"})
            return ("forward", None,
                    {"action": "quarantine_scan_error", "uri": uri})
        return ("rewrite", new_line, {"action": "quarantined", "uri": uri})

    def _uninspectable_c2s(self, reason: str
                           ) -> tuple[str, bytes | None, dict | None]:
        """A client line the gate cannot read (too deep, malformed,
        invalid UTF-8, \\r-joined messages a
        universal-newline server splits, or a bare non-object value) may still
        parse on the server and run a call the gate never read. While
        enforcing it is dropped; its id is unreadable, so no error response
        can be addressed."""
        if not self._enforcement_on():
            return ("forward", None,
                    {"action": "gate_disabled", "tool": None, "reason": reason})
        self.blocked_count += 1
        return ("block", None, {"action": "blocked", "tool": None, "reason": reason})

    def check_c2s(self, line: bytes
                  ) -> tuple[str, bytes | None, dict | None]:
        """
        Decide one client→server line. Returns (action, response, info):
        action "forward" relays the line untouched; "block" drops it,
        sends `response` (bytes, or None for id-less calls) back to the
        client, and logs `info` on the blocked entry.
        """
        if not line.strip():
            return ("forward", None, None)   # blank lines carry no message
        try:
            frame = _loads(line)
        except RecursionError:
            return self._uninspectable_c2s("frame_too_deep")
        except (json.JSONDecodeError, ValueError, UnicodeDecodeError):
            return self._uninspectable_c2s("uninspectable_frame")
        if isinstance(frame, list):
            return self._block_batch(frame)
        if not isinstance(frame, dict):
            return self._uninspectable_c2s("uninspectable_frame")
        method = frame.get("method")
        if method == "resources/read":
            try:
                rid = frame.get("id")
                uri = (frame.get("params") or {}).get("uri")
                if rid is not None and uri is not None:
                    with self._lock:
                        self._pending_reads[rid] = uri
            except Exception:
                return ("forward", None,
                        {"action": "gate_skipped", "reason": "resource_tracking_error"})
            return ("forward", None, None)
        if method == "tasks/update":
            if not self.policy_rules.block_sensitive_input_responses:
                return ("forward", None, None)
            params = frame.get("params")
            ir = params.get("inputResponses") if isinstance(params, dict) else None
            if not isinstance(ir, dict) or not ir:
                return ("forward", None, None)
            event = Event(
                id="gate_task_update",
                timestamp=_now_iso(),
                actor_id="client",
                kind=EventKind.MESSAGE,
                target_id="server",
                parts=[Part(kind=PartKind.JSON, content=frame)],
                metadata={
                    "method": "tasks/update",
                    "jsonrpc_id": frame.get("id"),
                    "input_response_keys": [k for k in list(ir)[:64]
                                            if isinstance(k, str)],
                },
            )
            annotations, decision = self._run_engine(
                event, SessionState(), (DataExfiltrationDetector(),))
            if decision.action is policy.Action.BLOCK:
                if not self._enforcement_on():
                    return ("forward", None,
                            {"action": "gate_disabled", "tool": None,
                             "reason": decision.reason})
                hit_ann = next(
                    (a for a in annotations
                     if a.subcategory == "input_response_sensitive" and a.severity == 3),
                    None,
                )
                detail = (hit_ann.explanation if hit_ann is not None
                          else "inputResponses carried credential-shaped data")
                self.blocked_count += 1
                rid = frame.get("id")
                response = self._block(
                    rid, decision.reason, None,
                    f"glassport gate: tasks/update blocked — {detail}",
                    suggestion="Remove the credential/secret from "
                               "inputResponses before retrying.")
                return ("block", response,
                        {"action": "blocked", "tool": None,
                         "reason": decision.reason})
            fault = next(
                (a for a in annotations if a.subcategory == "detector_error"),
                None,
            )
            if fault is not None:
                info = {"action": "gate_skipped", "tool": None,
                        "reason": "pii_scan_error"}
                if self.strict and self._enforcement_on():
                    return self._strict_block(frame, None, info)
                return ("forward", None, info)
            return ("forward", None, None)
        if method != "tools/call":
            return ("forward", None, None)

        # MCP tools/call params are an object with a string name. Any other
        # shape carries no declared tool: it falls through to the
        # undeclared-surface block instead of raising (an unhashable name
        # used to crash the relay) or reaching a positional-params server.
        params = frame.get("params")
        if not isinstance(params, dict):
            params = {}
        name = params.get("name")
        if not isinstance(name, str):
            name = None
        # Names and schemas come from one snapshot: a declaration replaced
        # mid-decision must not pair the new names with the old schema.
        snapshot = self._await_declaration()
        surface_missing = snapshot is None
        declared, declared_defs = snapshot if snapshot is not None else (frozenset(), {})
        eval_state = self._eval_state(snapshot)

        # Check declared-surface exclusion via FabricatedCallsDetector +
        # policy.decide() before deep body scans, so an undeclared call with a
        # giant body is refused immediately without regex scanning.
        if not surface_missing:
            outside_surface = (name is None and self.policy_rules.block_fabricated)
            if not outside_surface and name is not None:
                surface_event = Event(
                    id="gate_surface_check",
                    timestamp=_now_iso(),
                    actor_id="client",
                    kind=EventKind.TOOL_CALL,
                    target_id="server",
                    parts=[Part(kind=PartKind.TOOL_USE,
                                content={"name": name, "arguments": None})],
                    metadata={"method": "tools/call", "jsonrpc_id": frame.get("id")},
                )
                _, surface_decision = self._run_engine(
                    surface_event, eval_state, (FabricatedCallsDetector(),))
                outside_surface = (
                    surface_decision.action is policy.Action.BLOCK
                    and surface_decision.reason == policy.REASON_OUTSIDE_SURFACE
                )
            if outside_surface:
                if not self._enforcement_on():
                    # would have been blocked; forward, but say so in the log
                    return ("forward", None,
                            {"action": "gate_disabled", "tool": name,
                             "declared": sorted(declared)})
                self.blocked_count += 1
                rid = frame.get("id")
                suggestion = (f"Call one of the declared tools: "
                              f"{', '.join(sorted(declared))}") if declared else None
                response = self._block(
                    rid, "gate_blocked", name,
                    f"glassport gate: tools/call '{name}' blocked — not in the "
                    f"declared tool surface",
                    suggestion=suggestion, declared=sorted(declared))
                info = {"action": "blocked", "tool": name,
                        "declared": sorted(declared)}
                return ("block", response, info)

        # With no declared surface only the undeclared-tool and schema
        # checks are impossible: fail open for those, visibly, but still
        # run attestation, depth, idempotency, taint, and PII.
        forward_info = ({"action": "gate_skipped",
                         "reason": "no_surface_timeout", "tool": name}
                        if surface_missing else None)
        if self.enforce_attestation:
            att = None
            sig_ok = None
            try:
                from glassport.attestation import (
                    check_meta, signing_payload, verify_signature)
                meta = params.get("_meta")
                att = check_meta(meta)
                if att.present and att.well_formed and not att.expired:
                    try:
                        payload = signing_payload(params)
                    except (ValueError, TypeError, RecursionError):
                        # The caller chose a frame that cannot be signed
                        # (non-finite numbers, excessive nesting); that
                        # is a failed attestation, not a scanner fault.
                        sig_ok = False
                    else:
                        sig_ok = verify_signature(
                            payload, meta[ATTESTATION_KEY]["sig"],
                            self.attestation_pubkey_b64)
                    if sig_ok is None:
                        # Unavailable verification does not disable the
                        # remaining taint/schema/PII boundary checks.
                        forward_info = _note_skip(
                            forward_info, name, "attestation_unavailable")
            except Exception:
                # Fail open, visibly, but keep the remaining boundary
                # checks: a scanner fault must not skip them.
                att = None
                forward_info = _note_skip(
                    forward_info, name, "attestation_check_error")
            if att is not None and (
                    not att.present or not att.well_formed or att.expired
                    or sig_ok is False):
                if not self._enforcement_on():
                    return ("forward", None,
                            {"action": "gate_disabled", "tool": name,
                             "reason": "attestation_failed"})
                self.blocked_count += 1
                rid = frame.get("id")
                response = self._block(
                    rid, "attestation_failed", name,
                    f"glassport gate: tools/call '{name}' blocked — "
                    f"caller attestation missing, malformed, expired, "
                    f"or invalid",
                    suggestion=f"Include a valid {ATTESTATION_KEY} "
                               f"entry in params._meta, signed with "
                               f"the configured key.")
                return ("block", response,
                        {"action": "blocked", "tool": name,
                         "reason": "attestation_failed"})
        arguments = params.get("arguments")
        if _nesting_exceeds(params, MAX_ARGUMENT_DEPTH + 1):
            if not self._enforcement_on():
                return ("forward", None,
                        {"action": "gate_disabled", "tool": name,
                         "reason": "params_too_deep"})
            self.blocked_count += 1
            rid = frame.get("id")
            response = self._block(
                rid, "params_too_deep", name,
                f"glassport gate: tools/call '{name}' blocked — "
                f"params nested deeper than {MAX_ARGUMENT_DEPTH} "
                f"levels cannot be inspected safely",
                suggestion=f"Flatten the arguments to at most "
                           f"{MAX_ARGUMENT_DEPTH} levels of nesting.")
            return ("block", response,
                    {"action": "blocked", "tool": name,
                     "reason": "params_too_deep"})
        try:
            blob = json.dumps(params, ensure_ascii=False, default=str)
        except Exception:
            blob = None
            forward_info = _note_skip(forward_info, name, "pii_scan_error")
        # The scanners inspect at most MAX_SCAN_BYTES per blob/string;
        # anything past that cap would pass unread, so it is refused (A3/A4).
        if blob is not None and len(blob) > MAX_SCAN_BYTES:
            if not self._enforcement_on():
                return ("forward", None,
                        {"action": "gate_disabled", "tool": name,
                         "reason": "params_too_large"})
            self.blocked_count += 1
            rid = frame.get("id")
            response = self._block(
                rid, "params_too_large", name,
                f"glassport gate: tools/call '{name}' blocked — params "
                f"exceed the {MAX_SCAN_BYTES}-character inspection limit",
                suggestion="Send large content by reference (a resource "
                           "URI) rather than inline in the call.")
            return ("block", response,
                    {"action": "blocked", "tool": name,
                     "reason": "params_too_large"})
        # A check that faults is skipped visibly, but the remaining
        # checks still run: one scanner error must not waive the rest.
        try:
            repeat = self._idempotency_hit(name, arguments)
        except Exception:
            repeat = False
            forward_info = _note_skip(forward_info, name, "idempotency_check_error")
        if repeat:
            if not self._enforcement_on():
                return ("forward", None,
                        {"action": "gate_disabled", "tool": name,
                         "reason": "retry_loop_exceeded"})
            self.blocked_count += 1
            rid = frame.get("id")
            response = self._block(
                rid, "retry_loop_exceeded", name,
                f"glassport gate: tools/call '{name}' blocked — "
                f"identical request repeated more than "
                f"{self.idempotency_max_repeats} times within "
                f"{self.idempotency_ttl}s",
                suggestion="This call is not idempotent-safe to retry "
                           "blindly. Inspect the last result before "
                           "retrying, or wait for the TTL window to "
                           "pass.")
            return ("block", response,
                    {"action": "blocked", "tool": name,
                     "reason": "retry_loop_exceeded"})

        # Run shared DetectorEngine + policy.decide() for taint, declared
        # schema, outbound credentials, and (opt-in) sensitive inputResponses.
        event_meta: dict[str, Any] = {
            "method": "tools/call",
            "jsonrpc_id": frame.get("id"),
        }
        ir = params.get("inputResponses")
        if isinstance(ir, dict) and ir:
            event_meta["input_response_keys"] = [
                k for k in list(ir)[:64] if isinstance(k, str)
            ]
        call_event = Event(
            id="gate_tool_call",
            timestamp=_now_iso(),
            actor_id="client",
            kind=EventKind.TOOL_CALL,
            target_id="server",
            parts=[
                Part(kind=PartKind.TOOL_USE,
                     content={"name": name or "", "arguments": arguments}),
                Part(kind=PartKind.JSON, content=frame),
            ],
            metadata=event_meta,
        )
        # Order matches legacy gate skip reporting (taint -> schema -> pii) so
        # multi-fault logs keep deterministic primary reason + also_skipped.
        detectors_active: list[StreamingDetector] = [
            SemanticTaintDetector(),
            _ParamsExtrasTaintDetector(),
            ContextDetector(),
        ]
        if blob is not None:
            detectors_active.append(DataExfiltrationDetector())
            detectors_active.append(_ParamsExtrasPiiDetector())
        annotations, decision = self._run_engine(
            call_event, eval_state, tuple(detectors_active))

        for ann in annotations:
            if ann.subcategory == "detector_error":
                det_name = ann.metadata.get("detector", "")
                skip_reason = _GATE_DETECTOR_SKIP_REASON.get(det_name)
                if skip_reason is not None:
                    forward_info = _note_skip(forward_info, name, skip_reason)

        if decision.action is policy.Action.BLOCK:
            reason = decision.reason
            if not self._enforcement_on():
                return ("forward", None,
                        {"action": "gate_disabled", "tool": name,
                         "reason": reason})
            self.blocked_count += 1
            rid = frame.get("id")
            if reason == policy.REASON_SENSITIVE_INPUT_RESPONSE:
                hit_ann = next(
                    (a for a in annotations
                     if a.subcategory == "input_response_sensitive" and a.severity == 3),
                    None,
                )
                detail = (hit_ann.explanation if hit_ann is not None
                          else "inputResponses carried credential-shaped data")
                message = f"glassport gate: tools/call '{name}' blocked — {detail}"
                suggestion = ("Remove the credential/secret from "
                              "inputResponses before retrying.")
            elif reason == policy.REASON_TAINT:
                hit_ann = next(
                    (a for a in annotations
                     if a.subcategory in policy.TAINT_SUBCATEGORIES and a.severity == 3),
                    None,
                )
                detail = (hit_ann.explanation if hit_ann is not None
                          else "params contain a semantic taint signature")
                message = f"glassport gate: tools/call '{name}' blocked — {detail}"
                suggestion = ("Remove role-switching delimiters and "
                              "zero-width characters from the argument "
                              "and retry with plain text.")
            elif reason == policy.REASON_SCHEMA:
                hit_ann = next(
                    (a for a in annotations
                     if a.subcategory == "schema_violation" and a.severity >= 2),
                    None,
                )
                detail = (hit_ann.explanation if hit_ann is not None
                          else "arguments violated the declared inputSchema")
                message = f"glassport gate: tools/call '{name}' blocked — {detail}"
                suggestion = f"Fix the argument and retry: {detail}"
            else:
                hit_ann = next(
                    (a for a in annotations
                     if a.kind == AnnotationKind.DIVERGENCE
                     and a.severity == 3
                     and a.subcategory.startswith("pii_")
                     and not a.subcategory.startswith("pii_in_result_")),
                    None,
                )
                detail = (hit_ann.explanation if hit_ann is not None
                          else "params contain a credential")
                message = f"glassport gate: tools/call '{name}' blocked — {detail}"
                suggestion = ("Remove the credential/secret from the "
                              "argument before retrying; this tool call "
                              "will not be forwarded with it present.")
            response = self._block(
                rid, reason, name, message, suggestion=suggestion)
            return ("block", response,
                    {"action": "blocked", "tool": name, "reason": reason})

        if self.strict and forward_info is not None and self._enforcement_on():
            return self._strict_block(frame, name, forward_info)
        return ("forward", None, forward_info)


# ─────────────────────────────────────────────────────────────────
# Pump — moves lines from one fd to another, tapping each line.
# ─────────────────────────────────────────────────────────────────
def pump(src, dst, log: SessionLog | None, direction: str,
         gate: Gate | None = None, client_write=None,
         dst_lock: threading.Lock | None = None,
         observer=None, journal=None) -> None:
    """
    Read newline-delimited lines from src, relay them to dst, and tap each
    into the session log. Binary-safe for untouched lines; a gate quarantine
    is the one exception — see below.

    With a gate: c2s lines are checked before forwarding — a blocked
    line never reaches dst, and the synthesized error goes back to the
    client via client_write. s2c lines feed the gate's view of the
    declared surface. A gate may also rewrite a resources/read result whose
    text matches a taint signature before forwarding. Both the server's
    original and the client's replacement are logged with distinct markers.
    dst_lock serializes client-bound writes so an
    injected error can't interleave with a real server response.
    """
    def record(direction, raw, marker=None):
        try:
            if observer is not None:
                return observer.record(direction, raw, marker)
            if log is not None:
                log.record(direction, raw, gate=marker)
        except Exception:
            pass  # optional evidence never changes transport control flow
        return None

    def delivery(seq, outcome, code, marker):
        try:
            if observer is not None:
                observer.delivery(seq, outcome, code, marker)
        except Exception:
            pass

    try:
        for line in iter(src.readline, b""):
            gate_info = None   # marker for forwarded-but-noteworthy frames
            if gate is not None and direction == "c2s":
                try:
                    action, response, info = gate.check_c2s(line)
                except Exception:
                    # An unexpected gate fault must not stop the relay. By
                    # default it fails open, visibly; `gate --strict` blocks.
                    # Caller-chosen shapes are handled inside check_c2s, so
                    # this is for defects, not attacker input.
                    try:
                        action, response, info = gate.fault_verdict(line)
                    except Exception:
                        action, response, info = (
                            "forward", None,
                            {"action": "gate_skipped", "reason": "gate_check_error"})
                if action == "block" and info is not None:
                    handle = record(direction, line, info)
                    # A refusal is already terminal even if the client pipe fails.
                    code = ("stdio_gate_strict_blocked"
                            if gate_level(info) == "blocked_evidence_gap"
                            else "stdio_gate_blocked")
                    delivery(handle, "blocked", code, info)
                    if response is not None and client_write is not None:
                        client_write(response)
                        record("s2c", response, {"action": "injected",
                                                 "tool": info["tool"]})
                    continue
                gate_info = info   # e.g. gate_skipped fail-open
                # Before the write: the reply must find its request folded.
                gate.observe_c2s(line)
            # Gate publication on s2c and wire enqueueing share this order.
            # c2s gate checks above remain outside the observer lock.
            with (observer.lock if observer is not None and direction == "s2c"
                  else nullcontext()):
                if gate is not None and direction == "s2c":
                    try:
                        gate.observe_s2c(line)
                    except Exception:
                        # never let a surface-harvest defect stop the s2c relay
                        gate_info = {"action": "gate_skipped",
                                     "reason": "surface_observe_error"}
                    try:
                        s2c_action, s2c_new_line, s2c_info = gate.check_s2c(line)
                    except Exception:
                        strict_now = getattr(gate, "strict", False)
                        try:
                            strict_now = strict_now and gate._enforcement_on()
                        except Exception:
                            pass   # strict: an unreadable override keeps enforcing
                        s2c_action, s2c_new_line, s2c_info = (
                            ("drop", None, {"action": "quarantine_dropped",
                                            "reason": "quarantine_scan_error"})
                            if strict_now
                            else ("forward", None, {"action": "quarantine_scan_error"}))
                    if s2c_action == "drop":
                        record(direction, line, s2c_info)
                        continue
                    if s2c_action == "rewrite" and s2c_new_line is not None:
                        record(direction, line, s2c_info)
                        line = s2c_new_line
                        # The common log call below records the replacement once.
                        gate_info = {**(s2c_info or {}), "action": "quarantine_replacement"}
                    elif s2c_info is not None:
                        gate_info = s2c_info
                # Passive wrap keeps the original post-write capture path.
                observation = (record(direction, line, gate_info)
                               if observer is not None or gate is not None else None)
            handle = observation if direction == "c2s" else None
            try:
                if dst_lock is not None:
                    with dst_lock:
                        dst.write(line)
                        dst.flush()
                else:
                    dst.write(line)
                    dst.flush()
            except (BrokenPipeError, ValueError, OSError):
                if direction == "c2s":
                    delivery(handle, "unknown", "stdio_write_failed", gate_info)
                raise
            if observer is None and gate is None:
                record(direction, line, gate_info)
            if direction == "c2s":
                delivery(handle, "sent", "stdio_written", gate_info)
    except (BrokenPipeError, ValueError, OSError):
        pass  # one side hung up; let the session wind down
    finally:
        try:
            dst.close()
        except Exception:
            pass


# Read size for the server's stdout. Large enough to take a whole typical
# frame in a few syscalls, small enough to stay out of the way.
LINE_READ_BUFFER = 64 * 1024


def line_reader(raw):
    """Buffer a raw pipe for readline without delaying any frame.

    readline() on an unbuffered FileIO reads one byte per syscall: a 1 MB
    line costs about a million read() calls. BufferedReader asks the pipe for
    up to LINE_READ_BUFFER bytes and takes whatever is already there, so a
    frame is returned as soon as its newline arrives, never held for more.
    """
    return io.BufferedReader(raw, buffer_size=LINE_READ_BUFFER)


# Longest a passive capture waits, after the server exits, for its last output
# to reach the client. Journal captures use stdio_sessions.DRAIN_TIMEOUT_SECONDS.
PUMP_DRAIN_SECONDS = 2.0


def pump_stderr(src, dst) -> None:
    """Pass the child's stderr through untouched (no framing assumed)."""
    try:
        for chunk in iter(lambda: src.read(4096), b""):
            dst.write(chunk)
            dst.flush()
    except (BrokenPipeError, ValueError, OSError):
        pass


# ─────────────────────────────────────────────────────────────────
# Tap mode — spawn the real server and sit in the middle.
# ─────────────────────────────────────────────────────────────────
def run_tap(server_cmd: list[str], log_dir: Path,
            gate: Gate | None = None,
            gate_controllable: bool = False, *, journal_enabled: bool = False) -> int:
    session_start = time.time()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe_name = "".join(c if c.isalnum() else "_" for c in server_cmd[0])[:32]
    log_path = log_dir / f"{stamp}_{safe_name}_{os.getpid()}.jsonl"
    if gate is not None and gate_controllable:
        gate.control_path = log_path.with_name(log_path.name + ".gate")
    # The relay is sacred: a logging failure must never alter, delay, or kill
    # a live session. If the log dir is unwritable, disable logging and relay
    # anyway — pump() already tolerates a None log.
    probe_capture = os.environ.pop("GLASSPORT_INTERNAL_PROBE", None) == "1"
    mode = "gate" if gate is not None else "probe" if probe_capture else "wrap"
    log = open_session_log(log_path, transport="stdio", mode=mode,
                           strict=bool(gate is not None and gate.strict))

    observer = journal = None
    if log is not None and (gate is not None or (journal_enabled and not probe_capture)):
        try:
            from glassport.stdio_sessions import StdioObserver
            from glassport.decision_journal import DecisionJournal
            observer = StdioObserver(log)
            journal = DecisionJournal(
                log_dir / "decisions", observer,
                mode="gate" if gate else "observe",
                strict=gate.strict if gate else False,
                block_sensitive_input_responses=(
                    gate.block_sensitive_input_responses if gate else False
                ),
            )
            observer.start(journal)
        except Exception:
            pass  # capture/analysis setup cannot prevent the child from running

    # Announce on stderr only — stdout belongs to the protocol.
    print(f"[glassport] tapping: {shlex.join(server_cmd)}", file=sys.stderr)
    print(f"[glassport] session log: {log_path}", file=sys.stderr)
    if gate is not None:
        print("[glassport] GATE ACTIVE: tools/call frames outside the "
              "declared surface will be blocked", file=sys.stderr)
        if gate.control_path is not None:
            print(f"[glassport] gate controllable via "
                  f"{gate.control_path} (tui --gate-control)",
                  file=sys.stderr)

    try:
        child = subprocess.Popen(
            server_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            # Unbuffered so a frame written to the child never sits in a
            # buffer. Reads are buffered separately (line_reader), which
            # never waits for more data than the pipe already holds.
            bufsize=0,
        )
    except FileNotFoundError:
        if observer is not None:
            observer.finish()
        if journal is not None:
            journal.close()
        if log is not None:
            log.close()
        print(f"[glassport] command not found: {server_cmd[0]}", file=sys.stderr)
        return 127

    stdin_b = sys.stdin.buffer
    stdout_b = sys.stdout.buffer

    # One lock for everything client-bound: real server responses and
    # gate-injected errors must never interleave mid-line.
    out_lock = threading.Lock()

    def client_write(data: bytes) -> None:
        with out_lock:
            stdout_b.write(data)
            stdout_b.flush()

    threads = [
        threading.Thread(target=pump, daemon=True,
                         args=(stdin_b, child.stdin, log, "c2s"),
                         kwargs={"gate": gate, "client_write": client_write,
                                 "observer": observer, "journal": journal}),
        threading.Thread(target=pump, daemon=True,
                         args=(line_reader(child.stdout), stdout_b, log, "s2c"),
                         kwargs={"gate": gate, "dst_lock": out_lock,
                                 "observer": observer}),
        threading.Thread(target=pump_stderr, daemon=True,
                         args=(child.stderr, sys.stderr.buffer)),
    ]
    for t in threads:
        t.start()

    # Forward termination signals to the child so configs behave normally.
    def _forward(sig, _frame):
        try:
            child.send_signal(sig)
        except Exception:
            pass
    for s in (signal.SIGINT, signal.SIGTERM):
        signal.signal(s, _forward)

    rc = child.wait()
    time.sleep(0.1)  # allow a final c2s write; stdin can remain blocked forever
    if observer is not None:
        from glassport.stdio_sessions import DRAIN_TIMEOUT_SECONDS
        drain_seconds = DRAIN_TIMEOUT_SECONDS
    else:
        drain_seconds = PUMP_DRAIN_SECONDS
    deadline = time.monotonic() + drain_seconds
    # stdout/stderr reach EOF when the child exits; stdin need not. Never
    # wait indefinitely for a client keeping its input pipe open. Without
    # this join, os._exit below could drop server output a slow client had
    # not yet received.
    for thread in threads[1:]:
        thread.join(max(0, deadline - time.monotonic()))
    if observer is not None:
        observer.finish(max(0, deadline - time.monotonic()),
                        pumps_complete=not threads[1].is_alive())
    if log is not None:
        log.write_metrics(
            frames_blocked=gate.blocked_count if gate is not None else 0,
            session_duration_s=round(time.time() - session_start, 3))
        log.close()
    if journal is not None:
        try:
            journal.close()
        except Exception:
            pass
    log_note = str(log_path) if log is not None else "(logging disabled)"
    suffix = f"; blocked {gate.blocked_count} call(s)" \
        if gate is not None and gate.blocked_count else ""
    print(f"[glassport] session ended (exit {rc}){suffix}; "
          f"log: {log_note}", file=sys.stderr)

    # The c2s pump is a daemon thread blocked on a buffered sys.stdin read. If we
    # `return` and let the interpreter finalize, that finalization can trip
    # `_enter_buffered_busy` on the stdin BufferedReader the daemon still holds
    # and abort the process with SIGABRT — *after* a clean relay (a rare,
    # load-sensitive shutdown race). run_tap owns the process lifetime (it
    # installs SIGINT/SIGTERM handlers and is always the terminal call), so we
    # exit immediately with os._exit, skipping the finalization that aborts.
    #
    # Only stderr is flushed here: relayed stdout is already flushed frame-by-
    # frame in client_write, so nothing is buffered there. Do NOT add
    # `sys.stdout.flush()` — flushing stdout in this state re-triggers the exact
    # `_enter_buffered_busy` stdin abort this exit is avoiding (verified).
    sys.stderr.flush()
    os._exit(rc)


# ─────────────────────────────────────────────────────────────────
# CLI re-exports — implementation lives in glassport.cli; kept here for
# backwards compatibility with callers, scripts, and `python -m glassport.tap`.
# ─────────────────────────────────────────────────────────────────
from glassport.cli import (  # noqa: E402
    USAGE,
    VERBS,
    _VERB_HEAD,
    _cmd_advise,
    _cmd_detect,
    _cmd_observe,
    _escape_unencodable_output,
    _parse_gate_flags,
    _run_http_gate,
    _verb_usage,
    cli,
    main,
    summarize,
)


if __name__ == "__main__":
    cli()
