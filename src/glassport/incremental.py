"""Incremental detection over session facts. No transport or enforcement code."""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import asdict
import hashlib
import json

from glassport import detectors
from glassport.finding_ids import assign_stable_ids
from glassport.interaction_trace import (Annotation, Event, EventKind,
                                          InteractionTrace, PartKind, _new_id)
from glassport.session import MODERN_VERSION, SessionState, _wire_seconds
from glassport.watch import _classify_schema_change
from glassport.poison_patterns import POISON_PATTERNS, HIDDEN_UNICODE, _strip_invisible


_MUTATION_FIELDS = ("description", "inputSchema", "annotations", "title",
                    "outputSchema")
_DESCRIPTION_SCAN_BYTES = 64 * 1024
_DESCRIPTION_FINDINGS_MAX = 32


def _definition_digest(definition: dict) -> str | None:
    """Hash a complete tool definition, including hostile Unicode safely."""
    try:
        # Local import avoids bundle -> decision_replay -> incremental at import time.
        from glassport.bundle import canonical_bytes
        data = canonical_bytes(definition)
    except Exception:
        try:
            data = json.dumps(definition, sort_keys=True, ensure_ascii=True,
                              separators=(",", ":")).encode("ascii")
        except Exception:
            return None
    return hashlib.sha256(data).hexdigest()


def _changed_definition_fields(old: dict, new: dict) -> list[str]:
    changed = {field for field in _MUTATION_FIELDS
               if old.get(field) != new.get(field)}
    if any(old.get(key) != new.get(key) for key in old.keys() | new.keys()
           if key not in _MUTATION_FIELDS):
        changed.add("other")
    return sorted(changed)


def _description_poisoning(event: Event, name: str, definition: dict) -> list[Annotation]:
    """Scan new declaration text only, with one total byte budget per tool."""
    out: list[Annotation] = []
    budget = _DESCRIPTION_SCAN_BYTES
    try:
        for root in ("description", "inputSchema"):
            for path, value in detectors._flatten_strings(definition.get(root), root):
                size = len(value.encode("utf-8", "surrogatepass"))
                if size > budget:
                    return out
                budget -= size
                stripped, _ = _strip_invisible(value)
                if any(pattern.search(stripped) for pattern in POISON_PATTERNS):
                    out.append(detectors._ann(
                        event, detectors.AnnotationKind.ANOMALY,
                        "tool_description_poisoning",
                        f"tool-poisoning rule in {root} string field",
                        severity=2, tool=name, field_path=path,
                        rule="tool-poisoning"))
                if HIDDEN_UNICODE.search(value):
                    out.append(detectors._ann(
                        event, detectors.AnnotationKind.ANOMALY,
                        "tool_description_hidden_unicode",
                        f"unicode-hidden rule in {root} string field",
                        severity=2, tool=name, field_path=path,
                        rule="unicode-hidden"))
                if len(out) >= _DESCRIPTION_FINDINGS_MAX:
                    return out
    except Exception:
        return []  # No detector_error can veto a fabricated-call block.
    return out


class StreamingDetector:
    """One instance per session. Construction starts it; finish closes it.

    Implementations read evidence/state and return annotations. They must not
    mutate events, modify session facts, retain unbounded history, or forward
    or block traffic. Retrospective analysis remains outside this interface.
    """
    name = "streaming_detector"

    def on_event(self, event: Event, state: SessionState) -> list[Annotation]:
        return []

    def finish(self, state: SessionState) -> list[Annotation]:
        return []


class FabricatedCallsDetector(StreamingDetector):
    name = "fabricated_calls"

    def on_event(self, event: Event, state: SessionState) -> list[Annotation]:
        if event.kind != EventKind.TOOL_CALL or state.surface is None:
            return []
        return [detectors._ann(
            event, detectors.AnnotationKind.HALLUCINATION, "fabricated_tool_call",
            f"tools/call '{name}' is outside the declared surface",
            severity=3, category=detectors.HallucinationCategory.TOOL_USE,
            no_declaration_seen=False, tool=name,
            declaration_seq=state.surface_seq,
        ) for name, _ in detectors._tool_call_parts(event) if name not in state.surface]


class ContextDetector(StreamingDetector):
    name = "context_violations"

    def __init__(self):
        self._tool_defs: dict[str, dict] | None = None
        self._digests: dict[str, str] = {}

    def _surface_mutations(self, event: Event, state: SessionState) -> list[Annotation]:
        if state.surface is None or state.tool_defs is self._tool_defs:
            return []
        current: dict[str, str] = {}
        try:
            current = {name: digest for name, definition in state.tool_defs.items()
                       if (digest := _definition_digest(definition)) is not None}
            previous = self._tool_defs or {}
            out = []
            for name in sorted(self._digests.keys() & current.keys()):
                if self._digests[name] == current[name]:
                    continue
                fields = _changed_definition_fields(previous[name], state.tool_defs[name])
                metadata = {"tool": name, "fields_changed": fields}
                if "inputSchema" in fields:
                    metadata["schema_change"] = _classify_schema_change(
                        previous[name].get("inputSchema"),
                        state.tool_defs[name].get("inputSchema"))
                out.append(detectors._ann(
                    event, detectors.AnnotationKind.DIVERGENCE, "surface_mutation",
                    "tools/list changed a declared tool definition (" +
                    ", ".join(fields) + ")", severity=2, **metadata))
            for name in sorted(current):
                if self._digests.get(name) != current[name]:
                    out.extend(_description_poisoning(event, name, state.tool_defs[name]))
        except Exception:
            # Treat this declaration as processed. A completed digest pass
            # becomes the new baseline; a failed pass leaves no digests to
            # compare against definitions we could not safely inspect.
            self._tool_defs, self._digests = state.tool_defs, current
            return []  # Hostile definitions must not produce detector_error.
        self._tool_defs, self._digests = state.tool_defs, current
        return out

    def on_event(self, event: Event, state: SessionState) -> list[Annotation]:
        out = self._surface_mutations(event, state)
        md = event.metadata
        claim = md.get("protocol_version")
        if (isinstance(claim, str) and state.protocol_era == "modern"
                and claim != MODERN_VERSION):
            out.append(detectors._ann(
                event, detectors.AnnotationKind.DIVERGENCE,
                "protocol_version_conflict",
                "per-request protocol version conflicts with established modern era",
                severity=2, claimed_version=claim[:32],
                established_version=MODERN_VERSION))
        if md.get("http_uninterpreted"):
            out.append(detectors._ann(
                event, detectors.AnnotationKind.ANOMALY, "http_observation_unavailable",
                "HTTP session evidence is incomplete; reinitialize for a fresh observation epoch",
                severity=1))
        if state.surface_delta:
            out.append(detectors._ann(
                event, detectors.AnnotationKind.DIVERGENCE, "surface_change",
                f"tools/list surface changed mid-session; delta: {state.surface_delta}",
                severity=2, delta=state.surface_delta))
        if event.kind == EventKind.TOOL_CALL:
            modern = state.protocol_era == "modern"
            for name, args in detectors._tool_call_parts(event):
                if not state.ready:
                    # A stateless session has no notifications/initialized;
                    # per-request _meta is what makes it usable.
                    if not modern:
                        out.append(detectors._ann(
                            event, detectors.AnnotationKind.ANOMALY, "premature_call",
                            f"tools/call '{name}' before notifications/initialized", severity=2))
                elif state.first_surface is None and not state.tools_list_requested:
                    # 2026-07-28 list results are cacheable, so a modern client
                    # may legitimately never fetch the catalog in this capture.
                    if not modern:
                        out.append(detectors._ann(
                            event, detectors.AnnotationKind.ANOMALY, "call_before_declaration",
                            f"tools/call '{name}' and no tools/list request was ever sent", severity=1))
                if state.surface is None:
                    unanswered = (state.first_surface is None
                                  and not state.tools_list_requested)
                    if modern and unanswered:
                        # Unknown is still unknown: this is visibility, not a
                        # claim that the call was outside any surface.
                        out.append(detectors._ann(
                            event, detectors.AnnotationKind.ANOMALY,
                            "declaration_not_observed",
                            f"tools/call '{name}' ran against a stateless session "
                            "with no observed declaration; the surface stays unknown",
                            severity=1))
                    elif not (state.ready and unanswered):
                        out.append(detectors._ann(
                            event, detectors.AnnotationKind.ANOMALY, "declaration_unavailable",
                            f"tools/call '{name}' cannot be checked against an available complete declaration",
                            severity=1))
                schema = (state.tool_defs.get(name) or {}).get("inputSchema")
                for problem in detectors._schema_problems(args, schema):
                    out.append(detectors._ann(
                        event, detectors.AnnotationKind.DIVERGENCE, "schema_violation",
                        f"'{name}': {problem}", severity=2,
                        category=detectors.HallucinationCategory.TOOL_USE))
        if md.get("server_initiated") and not md.get("notification"):
            method = md.get("method")
            if method in detectors.ALWAYS_ALLOWED_SERVER_REQUESTS:
                pass
            elif method in detectors.SERVER_REQUEST_CAPABILITY:
                needed = detectors.SERVER_REQUEST_CAPABILITY[method]
                if state.client_capabilities is not None and needed not in state.client_capabilities:
                    out.append(detectors._ann(
                        event, detectors.AnnotationKind.ANOMALY, "capability_violation",
                        f"server requested '{method}' but the client never granted the '{needed}' capability",
                        severity=3))
            else:
                out.append(detectors._ann(
                    event, detectors.AnnotationKind.ANOMALY, "unknown_server_request",
                    f"server-initiated request '{method}' is not a known MCP client capability", severity=2))
        # a quarantine replacement re-answers an id the logged original
        # already answered; it is the delivered copy, not an orphan
        gate_mark = md.get("gate")
        if md.get("orphaned") and not (isinstance(gate_mark, dict) and gate_mark.get(
                "action") == "quarantine_replacement"):
            out.append(detectors._ann(
                event, detectors.AnnotationKind.ANOMALY, "orphaned_response",
                f"response id={md.get('jsonrpc_id')} matched no request", severity=1))
        return out


_INPUT_FINDING_MAX = 16
_INPUT_UNANSWERED_MAX = 10
MRTR_LOOP_LIMIT = 3


class InputRequestsDetector(StreamingDetector):
    """Server requests delivered inside a result or a task poll (MRTR).

    These bypass the server-initiated-request path, so the capability and
    credential checks run here too. Findings carry the method, key and field
    names only; the request payload stays wire evidence.
    """

    name = "input_requests"

    def on_event(self, event: Event, state: SessionState) -> list[Annotation]:
        requests = [part.content for part in event.parts
                    if part.kind == PartKind.INPUT_REQUEST
                    and isinstance(part.content, dict)]
        if not requests:
            return []
        out: list[Annotation] = []
        for request in requests[:_INPUT_FINDING_MAX]:
            method = request.get("method")
            label = method[:128] if isinstance(method, str) else "unknown"
            key = request.get("key")
            key = key[:128] if isinstance(key, str) else None
            params = request.get("params")
            if isinstance(method, str) and method in detectors.ALWAYS_ALLOWED_SERVER_REQUESTS:
                continue
            if isinstance(method, str) and method in detectors.SERVER_REQUEST_CAPABILITY:
                needed = detectors.SERVER_REQUEST_CAPABILITY[method]
                if (state.client_capabilities is not None
                        and needed not in state.client_capabilities):
                    out.append(detectors._ann(
                        event, detectors.AnnotationKind.ANOMALY, "capability_violation",
                        f"server asked for '{label}' via inputRequests but the client "
                        f"never granted the '{needed}' capability",
                        severity=2, method=label, request_key=key))
            else:
                out.append(detectors._ann(
                    event, detectors.AnnotationKind.ANOMALY,
                    "input_request_unknown_method",
                    f"server requested '{label}' via inputRequests; not a known "
                    "MCP client capability",
                    severity=2, method=label, request_key=key))
            fields = detectors.credential_schema_fields(params)
            if fields:
                out.append(detectors._ann(
                    event, detectors.AnnotationKind.ANOMALY,
                    "input_request_sensitive",
                    f"server asked for credential-shaped input via '{label}' "
                    "(field names in metadata)",
                    severity=3, method=label, request_key=key, fields=fields))
        round_no = event.metadata.get("mrtr_round")
        if type(round_no) is int and round_no > MRTR_LOOP_LIMIT:
            out.append(detectors._ann(
                event, detectors.AnnotationKind.ANOMALY, "mrtr_loop",
                f"one tools/call needed {round_no} input rounds; a server can "
                "keep the user in the loop", severity=2, round=round_no))
        return out

    def finish(self, state: SessionState) -> list[Annotation]:
        out: list[Annotation] = []
        for event_id, info in list(state.mrtr_pending.items())[:_INPUT_UNANSWERED_MAX]:
            count = info.get("count", 0) if isinstance(info, dict) else 0
            out.append(Annotation(
                id=_new_id("ann"), event_id=event_id,
                kind=detectors.AnnotationKind.ANOMALY,
                subcategory="input_request_unanswered", severity=1,
                annotator=detectors.ANNOTATOR,
                explanation=f"server requested input ({count} request(s)) "
                            "that this session never answered",
                metadata={"count": count, "phase": "session_end"}))
        return out


class TaskLifecycleDetector(StreamingDetector):
    """Tasks extension anomalies: capability, identity reuse, regressions."""

    name = "task_lifecycle"

    def __init__(self):
        self._last_status: dict[str, str] = {}
        self._last_poll: dict[str, float] = {}
        self._ttl_reported: set[str] = set()

    def _trim(self) -> None:
        for table in (self._last_status, self._last_poll):
            while len(table) > 1024:
                table.pop(next(iter(table)))
        if len(self._ttl_reported) > 1024:
            self._ttl_reported.clear()

    def on_event(self, event: Event, state: SessionState) -> list[Annotation]:
        md = event.metadata
        task_id = md.get("task_id")
        if not isinstance(task_id, str):
            return []
        out: list[Annotation] = []
        if md.get("task_id_reused") is True:
            out.append(detectors._ann(
                event, detectors.AnnotationKind.HALLUCINATION, "task_id_reused",
                "a second request was handed an already-used task handle",
                severity=3, task_id=task_id))
        if (md.get("task_created") is True
                and state.client_capabilities is not None
                and not detectors.tasks_capable(state.client_capabilities)):
            out.append(detectors._ann(
                event, detectors.AnnotationKind.ANOMALY,
                "task_without_capability",
                "server returned a task handle to a client that never declared "
                "the tasks extension",
                severity=3, task_id=task_id))
        status = md.get("task_status")
        if isinstance(status, str):
            previous = self._last_status.get(task_id)
            if (previous in detectors.TERMINAL_TASK_STATUSES
                    and status not in detectors.TERMINAL_TASK_STATUSES):
                out.append(detectors._ann(
                    event, detectors.AnnotationKind.ANOMALY,
                    "task_status_regression",
                    f"task moved from terminal status '{previous}' back to '{status}'",
                    severity=2, task_id=task_id, previous=previous))
            self._last_status[task_id] = status
        if md.get("task_origin_missing") is True:
            out.append(detectors._ann(
                event, detectors.AnnotationKind.ANOMALY,
                "task_result_without_origin",
                "task result arrived with no observed originating tools/call",
                severity=2, task_id=task_id))
        interval = md.get("task_poll_interval_ms")
        now = _wire_seconds(event.timestamp)
        if md.get("task_poll") is True and now is not None:
            previous = self._last_poll.get(task_id)
            self._last_poll[task_id] = now
            if (type(interval) is int and interval > 0
                    and previous is not None
                    and (now - previous) * 1000 < interval * 0.5):
                out.append(detectors._ann(
                    event, detectors.AnnotationKind.ANOMALY, "task_poll_interval",
                    "task polled faster than its declared pollIntervalMs",
                    severity=1, task_id=task_id, poll_interval_ms=interval))
        ttl = md.get("task_ttl_ms")
        created = md.get("task_created_at")
        if (type(ttl) is int and ttl > 0 and isinstance(created, str)
                and now is not None and task_id not in self._ttl_reported):
            started = _wire_seconds(created)
            if started is not None and (now - started) * 1000 > ttl:
                self._ttl_reported.add(task_id)
                out.append(detectors._ann(
                    event, detectors.AnnotationKind.ANOMALY, "task_ttl_exceeded",
                    "task still observable after its declared ttlMs elapsed",
                    severity=1, task_id=task_id, ttl_ms=ttl))
        self._trim()
        return out


class GateRecordsDetector(StreamingDetector):
    name = "gate_actions"

    def on_event(self, event: Event, state: SessionState) -> list[Annotation]:
        return detectors._gate_actions_for_event(event)


class SemanticTaintDetector(StreamingDetector):
    name = "semantic_taint"

    def on_event(self, event: Event, state: SessionState) -> list[Annotation]:
        return detectors._taint_for_event(event)


class DataExfiltrationDetector(StreamingDetector):
    name = "data_exfiltration"

    def __init__(self, pii_patterns=None):
        """`pii_patterns` pins this detector to a frozen pattern set for the
        whole session (see detectors.snapshot_pii_patterns). None — the
        default — keeps reading the live process-global registry per scan."""
        self._tool_defs = self._server_info = None
        self._declared_hosts: set[str] = set()
        self._pii_patterns = tuple(pii_patterns) if pii_patterns is not None else None

    def on_event(self, event: Event, state: SessionState) -> list[Annotation]:
        if state.tool_defs is not self._tool_defs or state.server_info is not self._server_info:
            hosts: set[str] = set()
            detectors._extract_hosts_from_value(state.server_info, hosts)
            for tool in state.tool_defs.values():
                detectors._extract_hosts_from_value(tool.get("description", ""), hosts)
                detectors._extract_hosts_from_value(tool.get("inputSchema", {}), hosts)
            # Commit the cache only after successful extraction.
            self._tool_defs, self._server_info = state.tool_defs, state.server_info
            self._declared_hosts = hosts
        return detectors._exfiltration_for_event(event, self._declared_hosts,
                                                 self._pii_patterns)


def default_detectors(pii_patterns=None) -> tuple[StreamingDetector, ...]:
    """The standard streaming detector set, optionally pinned to a frozen
    PII pattern snapshot. One fresh instance set per session."""
    return (FabricatedCallsDetector(), ContextDetector(), InputRequestsDetector(),
            TaskLifecycleDetector(), GateRecordsDetector(),
            SemanticTaintDetector(), DataExfiltrationDetector(pii_patterns))


class DetectorEngine:
    """Fault-isolated detector lifecycle; findings are returned, never accumulated.

    The caller supplies the state *after* observing each event. A builder and
    an engine therefore share one state fold instead of updating declarations
    twice. An engine binds to one SessionState; use a new pair for a new session.
    """

    def __init__(self, active: Iterable[StreamingDetector] | None = None):
        self.active = tuple(active) if active is not None else default_detectors()
        self._state: SessionState | None = None
        self._finished = False
        self._reported_limits: set[str] = set()

    def _bind(self, state: SessionState):
        if self._state is None:
            self._state = state
        elif state is not self._state:
            raise ValueError("detector engine belongs to a different session")

    def _run(self, hook: str, state: SessionState, event: Event | None = None):
        out = []
        for detector in self.active:
            try:
                # Materialize before extending: a generator that fails halfway
                # must not leak partial findings from a failed detector pass.
                found = list(detector.on_event(event, state) if event is not None
                             else detector.finish(state))
                assign_stable_ids(found, detector.name)
                out.extend(found)
            except Exception as exc:
                # Exception messages can contain secrets from hostile payloads.
                # Keep only the type in streaming diagnostics.
                ann = Annotation(
                    id=_new_id("ann"), event_id="", kind=detectors.AnnotationKind.ANOMALY,
                    subcategory="detector_error", severity=2, annotator=detectors.ANNOTATOR,
                    explanation=f"detector {detector.name!r} raised {type(exc).__name__} during {hook}",
                    metadata={"detector": detector.name, "error_type": type(exc).__name__, "phase": hook},
                )
                if event is not None:
                    ann.event_id = event.id
                    ann.metadata["seq"] = event.metadata.get("seq")
                assign_stable_ids([ann], detector.name)
                out.append(ann)
        return out

    def on_event(self, event: Event, state: SessionState) -> list[Annotation]:
        if self._finished:
            raise ValueError("detector engine is finished")
        self._bind(state)
        found = self._run("on_event", state, event)
        reasons = state.limit_reasons | ({"request_correlation"}
                  if event.metadata.get("correlation_limited") else set())
        limit_anns = []
        for reason in sorted(reasons - self._reported_limits):
            limit_ann = detectors._ann(
                event, detectors.AnnotationKind.ANOMALY, "analysis_limit",
                f"session state limit reached ({reason}); analysis may be incomplete",
                severity=1, reason=reason, limits=asdict(state.limits))
            limit_anns.append(limit_ann)
            self._reported_limits.add(reason)
        assign_stable_ids(limit_anns, "session_limits")
        found.extend(limit_anns)
        return found

    def finish(self, state: SessionState) -> list[Annotation]:
        self._bind(state)
        if self._finished:
            return []
        self._finished = True
        return self._run("finish", state)


def replay(trace: InteractionTrace, active: Iterable[StreamingDetector] | None = None) -> list[Annotation]:
    """Batch collection of incremental findings, using the same event-time facts."""
    state = SessionState.from_trace(trace)
    engine = DetectorEngine(active)
    out = []
    for event in trace.events:
        state.observe(event)
        out.extend(engine.on_event(event, state))
    out.extend(engine.finish(state))
    return out
