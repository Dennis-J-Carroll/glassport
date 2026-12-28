"""Re-derive a recorded journal under identical code against its wire capture.

Matching digests show artifact equivalence, not a signature or independent
proof that the capture is complete and authentic.

Equivalence is a claim about two runs of the same analysis over the same
evidence, so this module refuses to make it unless it can first prove the
preconditions:

* the journal carries a configuration profile, and that profile matches the
  implementation and pattern configuration active right now (schema, policy
  version, detector engine identity, frozen PII pattern digest). Two versions
  are in play and the result names both: ``recorded_engine`` is what the
  writer put into the journal when it recorded, ``analyzer_engine`` is what
  this reader folds with now. They are compared, never reconciled: a journal
  recorded under an older fold is ``unsupported`` here, and this module makes
  no claim about how an older reader would interpret a log written now;
* the recorded pattern profile is reproducible — a consumer-registered
  arbitrary callable validator cannot be reconstructed from a digest, so such a
  run is reported ``incomplete``, never compared and called equal;
* the wire evidence for the epoch is present, in order, and belongs to that
  epoch.

Where a precondition fails the run is ``unsupported``; where the recording
itself was partial — a detector fault captured during the original pass, a
record dropped by the journal's per-epoch bound, a missing terminal delivery,
or wire evidence missing for a recorded decision — the run is ``incomplete``.
A recorded fault is *never*
re-executed and compared: whether detectors raise identically twice is not a
fact this module is willing to assume.

Digests here cross-check artifacts. They are not signatures: an attacker able
to rewrite both the journal and the wire log can make them agree, and nothing
in this module claims otherwise.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import sys

from glassport import decision_journal as dj
from glassport import detectors, policy
from glassport.adapters.mcp_session import MCPTraceBuilder
from glassport.incremental import DetectorEngine, default_detectors
from glassport.session import SessionLimits

STATUS_EQUIVALENT = "equivalent"
STATUS_DIVERGENT = "divergent"
STATUS_INCOMPLETE = "incomplete"
STATUS_UNSUPPORTED = "unsupported"

# Replay reads the wire file whole and line by line, deliberately NOT through
# from_mcp_session_file(): that reader's default 50 MB tail cap would silently
# compare a recorded journal against a partial capture.


@dataclass
class ReplayResult:
    status: str
    epoch: str | None = None
    compared: int = 0
    matched: int = 0
    mismatched: list = field(default_factory=list)
    recorded_faults: int = 0
    missing_evidence: list = field(default_factory=list)
    not_analyzable: int = 0
    reasons: list = field(default_factory=list)
    # Provenance: the detector-engine identity the journal's writer recorded
    # into it, and the one this reader analyzed with. Equal when equivalence
    # is even attempted; both are reported so a mismatch names its sides.
    recorded_engine: str | None = None
    analyzer_engine: str = dj.DETECTOR_ENGINE_VERSION

    def as_dict(self) -> dict:
        return {"status": self.status, "epoch": self.epoch,
                "compared": self.compared, "matched": self.matched,
                "mismatched": list(self.mismatched),
                "recorded_faults": self.recorded_faults,
                "missing_evidence": list(self.missing_evidence),
                "not_analyzable": self.not_analyzable,
                "reasons": list(self.reasons),
                "recorded_engine": self.recorded_engine,
                "analyzer_engine": self.analyzer_engine}


def _unsupported(reason, epoch=None, recorded_engine=None) -> ReplayResult:
    result = ReplayResult(STATUS_UNSUPPORTED, epoch, reasons=[reason])
    result.recorded_engine = recorded_engine if isinstance(recorded_engine, str) else None
    return result


def _read_records(path):
    """Parse JSONL and retain each exact line for integrity checks."""
    records, lines = [], []
    try:
        with open(path, "rb") as fh:
            for raw in fh:
                if not raw.strip():
                    continue
                try:
                    obj = json.loads(raw)
                except (ValueError, UnicodeDecodeError):
                    return records, "malformed_line", lines
                if not isinstance(obj, dict):
                    return records, "malformed_line", lines
                records.append(obj)
                lines.append(raw)
    except OSError:
        return records, "unreadable", lines
    return records, None, lines


def _profile_core(record) -> tuple:
    """The identity of a configuration profile, ignoring per-write fields."""
    return (record.get("schema"), record.get("mode"), record.get("strict"),
            record.get("transport", "http"),
            json.dumps(record.get("authorization"), sort_keys=True),
            record.get("policy_version"), record.get("detector_engine"),
            record.get("pattern_digest"), record.get("pattern_status"),
            json.dumps(record.get("registry_limits"), sort_keys=True),
            json.dumps(record.get("session_limits"), sort_keys=True))


def _session_limits(record) -> SessionLimits | None:
    raw = record.get("session_limits")
    if not isinstance(raw, dict):
        return None
    try:
        return SessionLimits(**{k: v for k, v in raw.items()
                                if k in SessionLimits.__dataclass_fields__})
    except (TypeError, ValueError):
        return None


def verify_journal(journal_path, wire_path, *, patterns=None) -> ReplayResult:
    """Replay one epoch's journal against its wire log under the same profile."""
    journal, err, journal_lines = _read_records(journal_path)
    if err:
        return _unsupported(f"journal_{err}")
    if not journal:
        return _unsupported("journal_empty")

    profiles = [r for r in journal if r.get("kind") == "profile"]
    if not profiles:
        return _unsupported("profile_missing")
    # An epoch evicted from the journal's bounded map and later resumed writes
    # its profile again. An identical repeat is a benign resume marker; a
    # CONFLICTING one means two different configurations wrote one file.
    if len({_profile_core(p) for p in profiles}) > 1:
        return _unsupported("profile_conflict", profiles[0].get("epoch"))
    profile = profiles[0]
    epoch = profile.get("epoch")
    recorded_engine = profile.get("detector_engine")
    transport = profile.get("transport", "http")
    if transport not in ("stdio", "http"):
        return _unsupported("profile_invalid_transport", epoch, recorded_engine)

    current = dj.pattern_profile(
        detectors.snapshot_pii_patterns() if patterns is None else patterns)
    for field_name, expected in (("schema", dj.JOURNAL_SCHEMA),
                                 ("policy_version", dj.POLICY_VERSION),
                                 ("detector_engine", dj.DETECTOR_ENGINE_VERSION),
                                 ("pattern_digest", current.digest)):
        if profile.get(field_name) != expected:
            return _unsupported(f"profile_mismatch_{field_name}", epoch, recorded_engine)
    if type(profile.get("strict")) is not bool:
        return _unsupported("profile_invalid_strict", epoch, recorded_engine)
    block_sensitive_ir = profile.get("block_sensitive_input_responses", False)
    if type(block_sensitive_ir) is not bool:
        return _unsupported("profile_invalid_block_sensitive_input_responses",
                            epoch, recorded_engine)
    raw_rules = profile.get("policy_rules")
    if raw_rules is None:
        replay_rules = policy.PolicyRules(
            block_fabricated=True,
            block_sensitive_input_responses=block_sensitive_ir,
        )
    else:
        expected_rule_keys = {"block_taint", "block_schema_violation",
                              "block_pii_exfiltration"}
        if (not isinstance(raw_rules, dict)
                or set(raw_rules) != expected_rule_keys
                or any(type(v) is not bool for v in raw_rules.values())):
            return _unsupported("profile_invalid_policy_rules", epoch, recorded_engine)
        replay_rules = policy.PolicyRules(
            block_fabricated=True,
            block_sensitive_input_responses=block_sensitive_ir,
            block_taint=raw_rules["block_taint"],
            block_schema_violation=raw_rules["block_schema_violation"],
            block_pii_exfiltration=raw_rules["block_pii_exfiltration"],
        )
    if profile.get("authorization") != {"status": "not_evaluated"}:
        return _unsupported("profile_invalid_authorization", epoch, recorded_engine)

    previous_hash = dj.GENESIS_SHA256
    for record, raw in zip(journal, journal_lines):
        if record.get("prev_sha256") != previous_hash:
            result = ReplayResult(STATUS_DIVERGENT, epoch,
                                  reasons=["journal_chain_mismatch"])
            result.recorded_engine = recorded_engine
            return result
        previous_hash = hashlib.sha256(raw).hexdigest()

    result = ReplayResult(STATUS_EQUIVALENT, epoch)
    result.recorded_engine = recorded_engine if isinstance(recorded_engine, str) else None
    if profile.get("pattern_status") != dj.PROFILE_REPRODUCIBLE:
        # An arbitrary callable validator was active. Never compare and call it
        # equal — the recording cannot be reconstructed from what is on disk.
        result.status = STATUS_INCOMPLETE
        result.reasons.append("nonreproducible_pattern_profile")
        return result
    if profile.get("pattern_snapshot_exact") is False:
        result.status = STATUS_INCOMPLETE
        result.reasons.append("pattern_snapshot_inexact")
        return result
    if any(r.get("kind") == "truncated" for r in journal):
        result.status = STATUS_INCOMPLETE
        result.reasons.append("journal_truncated")
        return result

    intents = [r for r in journal if r.get("kind") == "intent"]
    if any(r.get("epoch") != epoch for r in journal):
        return _unsupported("journal_epoch_mismatch", epoch)

    wire, err, wire_lines = _read_records(wire_path)
    if err:
        return _unsupported(f"wire_{err}", epoch)

    if transport == "stdio":
        header = next((r for r in wire if r.get("type") == "glassport.header"), {})
        if header.get("transport") != "stdio" or header.get("epoch") != epoch:
            return _unsupported("wire_epoch_mismatch", epoch, recorded_engine)

    by_seq, last = {}, None
    wire_hashes = {}
    limits = _session_limits(profile)
    builder = MCPTraceBuilder(retain_events=False, limits=limits)
    engine = DetectorEngine(default_detectors(
        detectors.snapshot_pii_patterns() if patterns is None else patterns))
    for entry, raw in zip(wire, wire_lines):
        seq = entry.get("seq")
        if str(entry.get("type", "")).startswith("glassport."):
            continue
        if isinstance(seq, int) and not isinstance(seq, bool):
            if last is not None and seq <= last:
                return _unsupported("wire_reordered", epoch)
            last = seq
            wire_hashes[seq] = hashlib.sha256(raw).hexdigest()
        observation = entry.get("http_observation")
        if isinstance(observation, dict) and observation.get("epoch") not in (None, epoch):
            return _unsupported("wire_epoch_mismatch", epoch)
        try:
            event = builder.feed(entry)
        except Exception:
            return _unsupported("wire_unfoldable", epoch)
        if event is None or not isinstance(seq, int):
            continue
        by_seq[seq] = (event, tuple(engine.on_event(event, builder.state)))

    missing_digests = []
    for record in intents:
        seq = record.get("wire_seq")
        if type(seq) is not int:
            continue
        if seq not in wire_hashes:
            continue  # existing missing-wire path below reports incomplete
        expected = record.get("wire_entry_sha256")
        if expected is None:
            missing_digests.append(seq)
        elif expected != wire_hashes[seq]:
            result.status = STATUS_DIVERGENT
            result.reasons.append("wire_digest_mismatch")
            result.mismatched.append({"event_seq": seq,
                                      "problems": ["wire_digest_mismatch"],
                                      "recorded_action": record.get("action"),
                                      "replayed_action": None})
            return result

    # Stdio promises one intent per client line, including blank/batch frames.
    # A failed observer may omit one; that must not certify the surviving prefix.
    if transport == "stdio":
        client_seqs = {r["seq"] for r in wire if r.get("dir") == "c2s"
                       and type(r.get("seq")) is int}
        intent_seqs = [r.get("wire_seq") for r in intents]
        if len(intent_seqs) != len(set(intent_seqs)):
            return _unsupported("journal_duplicate_intent", epoch, recorded_engine)
        if client_seqs - set(intent_seqs):
            result.status = STATUS_INCOMPLETE
            result.reasons.append("stdio_intent_missing")
        if set(intent_seqs) - client_seqs:
            result.status = STATUS_INCOMPLETE
            result.reasons.append("missing_wire_evidence")

    comparable = []
    for record in intents:
        seq = record.get("event_seq")
        if record.get("faults"):
            # Recorded fault: analysis was already incomplete when this decision
            # was made. Re-running detectors that may not raise this time proves
            # nothing about equivalence, so this record is never compared.
            result.recorded_faults += 1
            continue
        if not isinstance(seq, int) or isinstance(seq, bool):
            result.not_analyzable += 1
            continue
        comparable.append(record)

    # Concurrent HTTP requests can append intents in a different order from
    # their locked wire writes. Chain and wire-line digests were checked above
    # in file order; only decision comparison follows wire sequence order.
    comparable.sort(key=lambda record: record["event_seq"])
    if any(left["event_seq"] == right["event_seq"]
           for left, right in zip(comparable, comparable[1:])):
        return _unsupported("journal_duplicate_intent", epoch)
    for record in comparable:
        seq = record["event_seq"]
        if seq not in by_seq:
            result.missing_evidence.append(seq)
            continue
        event, annotations = by_seq[seq]
        faults = [a for a in annotations if getattr(a, "subcategory", None) == "detector_error"]
        findings = dj.semantic_findings(annotations, event.id)
        # The recorded `action` is the CANDIDATE verdict, which record_intent
        # computes with the blocking rule armed in both modes. Replaying it
        # with block_fabricated=False would report action_mismatch for every
        # real observed-surface exclusion, in observe-mode journals as much as
        # gate-mode ones. Mode needs no branch here precisely because the
        # candidate is mode-independent; what a gate additionally *did* with it
        # lives in the delivery records, which equivalence does not re-execute.
        decision = policy.decide(event.id, annotations, rules=replay_rules)
        problems = []
        if faults:
            problems.append("unrecorded_fault")
        if decision.action.value != record.get("action"):
            problems.append("action_mismatch")
        # Stdio historical-surface proof may accept a false candidate. Keep
        # that redundant flag bound to the recomputed policy action, so the
        # fallback cannot hide a rewritten candidate on an ordinary block.
        if (transport == "stdio" and record.get("candidate_block") is not
                (decision.action is policy.Action.BLOCK)):
            problems.append("candidate_block_mismatch")
        if dj.findings_digest(findings) != record.get("findings_digest"):
            problems.append("findings_mismatch")
        result.compared += 1
        if problems:
            result.mismatched.append({"event_seq": seq, "problems": problems,
                                      "recorded_action": record.get("action"),
                                      "replayed_action": decision.action.value})
        else:
            result.matched += 1

    if result.mismatched:
        result.status = STATUS_DIVERGENT
        result.reasons.append("findings_or_action_diverged")
        return result
    if result.missing_evidence:
        result.status = STATUS_INCOMPLETE
        if "missing_wire_evidence" not in result.reasons:
            result.reasons.append("missing_wire_evidence")
    if missing_digests:
        result.status = STATUS_INCOMPLETE
        result.reasons.append("wire_digest_missing")
    if result.recorded_faults:
        result.status = STATUS_INCOMPLETE
        result.reasons.append("recorded_fault_not_re_executed")
    if not result.compared and result.status == STATUS_EQUIVALENT:
        result.status = STATUS_INCOMPLETE
        result.reasons.append("no_comparable_records")
    if result.status == STATUS_EQUIVALENT:
        # A valid hash-chain prefix does not prove the final delivery record
        # was retained. Analysis and delivery are separate facts, but an
        # overall replay verdict cannot claim complete equivalence without
        # exactly one terminal delivery for each recorded intent.
        intent_positions = {record.get("n"): index
                            for index, record in enumerate(journal)
                            if record.get("kind") == "intent"
                            and type(record.get("n")) is int}
        if len(intent_positions) != len(intents):
            result.status = STATUS_DIVERGENT
            result.reasons.append("journal_intent_number_invalid")
        else:
            counts = {number: 0 for number in intent_positions}
            invalid_delivery = False
            for index, record in enumerate(journal):
                if record.get("kind") != "delivery":
                    continue
                number = record.get("intent")
                if (type(number) is not int or number not in counts
                        or index <= intent_positions[number]
                        or record.get("outcome") not in dj.DELIVERY_OUTCOMES
                        or record.get("code") not in dj.DELIVERY_CODES):
                    invalid_delivery = True
                else:
                    counts[number] += 1
            if invalid_delivery or any(count > 1 for count in counts.values()):
                result.status = STATUS_DIVERGENT
                result.reasons.append("delivery_duplicate_or_orphaned")
            elif any(count == 0 for count in counts.values()):
                result.status = STATUS_INCOMPLETE
                result.reasons.append("delivery_missing")
    return result


def main(argv: list[str]) -> int:
    """`glassport replay-decisions <journal.jsonl> --wire <session.jsonl>`.

    Exit 0 only when equivalence is proved; 1 when it is not (divergent,
    incomplete or unsupported); 2 on a usage error.
    """
    args, wire, as_json = list(argv), None, False
    positional = []
    while args:
        arg = args.pop(0)
        if arg == "--json":
            if as_json:
                print("glassport: --json given twice", file=sys.stderr)
                return 2
            as_json = True
        elif arg == "--wire":
            if wire is not None or not args:
                print("glassport: --wire requires exactly one session log",
                      file=sys.stderr)
                return 2
            wire = args.pop(0)
        elif arg.startswith("-"):
            print(f"glassport: unknown option {arg!r} for replay-decisions",
                  file=sys.stderr)
            return 2
        else:
            positional.append(arg)
    if len(positional) != 1 or wire is None:
        print("usage: glassport replay-decisions <journal.jsonl> "
              "--wire <session.jsonl> [--json]", file=sys.stderr)
        return 2
    result = verify_journal(Path(positional[0]), Path(wire))
    if as_json:
        print(json.dumps(result.as_dict(), indent=2))
    else:
        print(f"replay: {result.status} (epoch {result.epoch})")
        print(f"  compared={result.compared} matched={result.matched} "
              f"recorded_faults={result.recorded_faults} "
              f"missing_evidence={len(result.missing_evidence)}")
        for reason in result.reasons:
            print(f"  reason: {reason}")
        if result.recorded_engine != result.analyzer_engine:
            print(f"  recorded detector engine: {result.recorded_engine or '(none)'}; "
                  f"this analyzer: {result.analyzer_engine}")
        for item in result.mismatched:
            print(f"  mismatch seq={item['event_seq']}: "
                  f"{','.join(item['problems'])}")
    return 0 if result.status == STATUS_EQUIVALENT else 1
