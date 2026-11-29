"""
adapters/mcp_session.py — turn a glassport_tap session log into an
InteractionTrace.

The tap log is the contract (see glassport_tap.py header). Each line:

    {schema_version, seq, ts, dir: "c2s"|"s2c", frame: dict|null, raw: str|null}

What a tap sees and what it does NOT see
----------------------------------------
The tap sits on the stdio wire between an MCP *client* and an MCP
*server*. It never sees the model's reasoning, the user's prompt, or the
agent's internal plan — only JSON-RPC frames crossing the pipe. So the
mapping is deliberately modest and honest about its blind spots:

  * The CLIENT is modeled as an AGENT actor. It is the thing that emits
    tool calls, so for the purposes of called_tools() it plays the agent.
  * The SERVER is modeled as an EXTERNAL actor hosting tools. Its surface
    comes from correlated tools/list results, published in actor metadata
    and reconstructed in wire order by SessionState.
  * tools/call (c2s)      -> TOOL_CALL event
  * the matching result (s2c) -> TOOL_RESULT event, parent = the call
  * JSON-RPC errors (s2c) -> TOOL_RESULT event flagged is_error, OR a
    STATE_CHANGE if the error is not tied to a call.
  * tools/list result     -> populates the server actor's declared tools;
    also emitted as an INFO-ish STATE_CHANGE so the handshake is visible
    in the timeline.
  * notifications (no id)  -> MESSAGE events; they carry no request/response
    pairing and that distinction is preserved in metadata.

Correlation is by JSON-RPC `id`. A request and its response share an id;
that is how a TOOL_RESULT finds its parent TOOL_CALL. Responses whose id
never matched a request are still emitted, parented to None, and flagged
in metadata as orphaned — that orphaning is itself a signal worth seeing.

This adapter intentionally does NOT detect hallucinations. It produces the
faithful trace; detectors (fabricated_tool_calls, context_violations, …)
run on top. Keep the ingest dumb and the analysis separate.
"""
from __future__ import annotations

import json
from collections import OrderedDict
from dataclasses import asdict, dataclass
from itertools import islice
from pathlib import Path
from typing import Any, Iterable, Optional

from glassport.interaction_trace import (
    Actor, Event, Part, InteractionTrace,
    ProtocolKind, ActorKind, EventKind, PartKind, TaskState,
    _new_id,
)

from glassport.session import (MAX_TASK_ID_CHARS, MAX_TRACKED_TASKS,
                               META_CLIENT_CAPS, META_CLIENT_INFO,
                               META_SERVER_INFO, META_VERSION, TASK_STATUSES,
                               SessionLimits, SessionState, bounded_copy)

# Bounded MRTR wire facts. Keys map to responses on a retry/tasks-update, so
# an unbounded map is a server-controlled memory and CPU channel.
_INPUT_REQUESTS_MAX = 64
_MRTR_MAX_PER_TOOL = 8
_MRTR_MATCH_KEYS_MAX = 256
_TASK_METHODS = frozenset({"tasks/get", "tasks/update", "tasks/cancel"})


def _iter_entries(source: Iterable[str]) -> Iterable[dict]:
    """Yield parsed log entries; bare non-JSON lines become synthetic entries."""
    for line in source:
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            # bare wire line — wrap it so the main loop can emit an event
            yield {"schema_version": "0.1", "seq": None, "ts": "",
                   "dir": None, "frame": None, "raw": line}
            continue
        if isinstance(entry, dict) and \
                str(entry.get("type", "")).startswith("glassport."):
            # tap self-observation (e.g. glassport.metrics) — not wire
            # traffic; it must never appear in any analysis view
            continue
        yield entry


@dataclass(frozen=True)
class _PendingRequest:
    event_id: str | None
    method: str | None
    tool_name: str | None = None
    cursor: str | None = None
    generation: int | None = None


@dataclass(frozen=True)
class _InterimResult:
    event_id: str
    keys: frozenset[str]
    round: int


@dataclass(frozen=True)
class _CorrelationPlan:
    """What admitting one client request would do to the correlation maps.

    Phase one of :meth:`MCPTraceBuilder._remember` computes this plan and
    stamps the event with everything the plan implies (``correlation_limited``,
    ``declaration_correlation_lost``, ``correlation_saturated``, and a
    ``tools/list``'s ``declaration_generation``) *before* the session state
    folds the event, exactly as the eager fold always has. Phase two applies
    it. The two are separable so a transport that must analyse a request
    before deciding whether the server will ever see it can fold first and
    insert the pending correlation only once the request is admitted: a
    request glassport refuses never enters the server's view of the wire.
    """
    pending: object
    direction: str
    key: object
    pop_prior: bool
    evicted_key: object
    quarantine: tuple
    saturate: bool
    record: _PendingRequest
    tool_name: str | None
    method: str | None
    event_id: str | None


# Admission modes for a client request's correlation (see _CorrelationPlan).
_APPLY = "apply"     # eager: plan and apply in one step (every reader's default)
_DEFER = "defer"     # live gate: plan now, commit_correlation()/discard_correlation() later
_SKIP = "skip"       # the entry itself says the request was never admitted


class MCPTraceBuilder:
    """Incremental MCP evidence normalization and bounded session facts.

    ingest_frame() returns the newly observed event; snapshot() keeps the
    same InteractionTrace object. History retention defaults on for existing
    file/report consumers. Use retain_events=False for bounded live analysis.
    """

    def __init__(self,
                 server_name: str = "mcp_server",
                 client_name: str = "mcp_client",
                 user_intent: Optional[str] = None, *,
                 retain_events: bool = True,
                 limits: SessionLimits | None = None) -> None:
        self.state = SessionState(limits)
        self.retain_events = retain_events
        self.correlation_evictions = 0
        self.client = Actor.agent(client_name)  # the caller == agent surface
        # The server HOSTS tools; it is not itself a callable tool. Modeling
        # it as TOOL would leak its name into declared_tools(). EXTERNAL is
        # honest: the declared surface lives on the client's AgentCard.
        self.server = Actor(id=_new_id("ext"), kind=ActorKind.EXTERNAL,
                            name=server_name,
                            metadata={"role": "mcp_server"})
        self.events: list[Event] = []
        # JSON-RPC ids are per-sender: the client and the server each run
        # their own id sequence over the same pipe, so id 1 from the client
        # and id 1 from the server are different requests. Two pending maps,
        # one per direction, keep them from cross-pairing.
        # request id -> typed request facts (None method marks ambiguous reuse)
        self.pending: OrderedDict = OrderedDict()      # client-initiated
        self.pending_s2c: OrderedDict = OrderedDict()  # server-initiated
        self._quarantined = {"c2s": set(), "s2c": set()}
        # Requests the gate refused, keyed like `pending`, so the reply the
        # gate injected for one can still be paired to it without the refused
        # request ever having been a pending correlation. Bounded like pending.
        self._blocked: OrderedDict = OrderedDict()
        # A planned-but-unapplied correlation for the entry being folded under
        # _DEFER; resolved by commit_correlation()/discard_correlation().
        self._reservation: Optional[_CorrelationPlan] = None
        self._admission = _APPLY
        self._injected = False
        # MRTR/tasks facts: bounded correlation state, never evidence.
        self._interim: OrderedDict[str, list[_InterimResult]] = OrderedDict()
        self._mrtr_rounds: dict[str, int] = {}
        self._mrtr_reservation: tuple[Event, str, _InterimResult] | None = None
        self._tasks: OrderedDict[str, dict] = OrderedDict()
        # Opaque HTTP exchange of the entry being folded (stateless scopes).
        self._exchange: Optional[str] = None
        self._correlation_saturated: set[str] = set()
        self._generation_counter = 0
        self.error_seen = False
        self.last_event_id: Optional[str] = None    # rough causal spine
        self._client_name = client_name
        self._user_intent = user_intent
        self._trace: Optional[InteractionTrace] = None

    def _lost(self, request, event):
        if (request is not None and request.method == "tools/list"
                and request.generation is not None
                and request.generation == self.state.declaration_generation):
            event.metadata["declaration_correlation_lost"] = True

    def _quarantine(self, direction, key, event):
        quarantine = self._quarantined[direction]
        if key in quarantine:
            return
        if len(quarantine) < self.state.limits.max_pending:
            quarantine.add(key)
        else:
            # Forgetting ambiguous IDs would permit a delayed old response to
            # impersonate a new request. Once this bounded set fills, stop
            # establishing new correlations in this direction for this session.
            self._correlation_saturated.add(direction)
            event.metadata["correlation_saturated"] = direction

    def _key(self, pending, rid):
        """Correlation key for a request id, or None when the id is invalid.

        A client request in a stateless HTTP scope is answered on its own
        POST, so it is keyed by (exchange, id): callers reusing ids on
        independent exchanges never collide. Server-initiated requests are
        answered on a different POST, and legacy HTTP and stdio carry no
        exchange, so they keep id-only keys.
        """
        if not self._valid_id(rid):
            return None
        if pending is self.pending and self._exchange is not None:
            return (self._exchange, type(rid), rid)
        return (type(rid), rid)

    def _remember(self, pending, rid, event, method, tool_name=None, cursor=None):
        """Plan the correlation this request would establish, stamp the event,
        and apply the plan unless the entry is being folded under _DEFER or
        _SKIP (client requests only; a server-initiated request always
        applies). Stamps are identical in every mode: the facts the detectors
        and the session fold see do not depend on what the transport later
        decides."""
        plan = self._plan_correlation(pending, rid, event, method, tool_name, cursor)
        if plan.key is None:
            return
        if pending is not self.pending or self._admission == _APPLY:
            self._apply_correlation(plan)
        elif self._admission == _DEFER:
            self._reservation = plan
        else:
            self._note_blocked(plan)

    def _plan_correlation(self, pending, rid, event, method, tool_name, cursor) -> _CorrelationPlan:
        direction = "c2s" if pending is self.pending else "s2c"
        limits = self.state.limits
        key = self._key(pending, rid)
        quarantine = self._quarantined[direction]
        prior = pending.get(key) if key is not None else None
        # Simulate the quarantine set exactly as applying would mutate it, in
        # the same order (prior, eviction, invalid key), so the saturation
        # stamp and the validity check read the state the apply step reaches.
        adds: list = []
        size = len(quarantine)
        saturate = direction in self._correlation_saturated

        def plan_quarantine(k):
            nonlocal size, saturate
            if k in quarantine or k in adds:
                return
            if size < limits.max_pending:
                adds.append(k)
                size += 1
            else:
                # Forgetting ambiguous IDs would permit a delayed old response
                # to impersonate a new request. Once the bounded set is full,
                # stop establishing new correlations in this direction.
                saturate = True
                event.metadata["correlation_saturated"] = direction

        if prior is not None:
            plan_quarantine(key)
        if pending is self.pending:
            self._lost(prior, event)
        evicted_key = None
        remaining = len(pending) - (1 if prior is not None else 0)
        if key is not None and remaining >= limits.max_pending:
            evicted_key = next(k for k in pending if k != key)
            plan_quarantine(evicted_key)
            if pending is self.pending:
                self._lost(pending[evicted_key], event)
            event.metadata["correlation_limited"] = True
        valid = (key is not None and prior is None
                 and key not in quarantine
                 and not saturate
                 and isinstance(method, str) and bool(method)
                 and len(method) <= limits.max_name_chars
                 and (method != "tools/call" or (isinstance(tool_name, str)
                      and len(tool_name) <= limits.max_name_chars))
                 and (cursor is None or (isinstance(cursor, str)
                      and 0 < len(cursor) <= limits.max_name_chars)))
        if method == "tools/list":
            params = event.parts[0].content.get("params")
            valid = valid and (params is None or isinstance(params, dict))
        generation = None
        if pending is self.pending and method == "tools/list":
            if cursor is None:
                # Fixed-size, deterministic identity also survives raw replay.
                # Exhaustion fails to unknown instead of wrapping into old IDs.
                if self._generation_counter < (1 << 128) - 1:
                    self._generation_counter += 1
                    generation = self._generation_counter
            elif self.state.can_continue(cursor):
                generation = self.state.declaration_generation
            if not valid:
                generation = None
            # Stamped here, before SessionState.observe() runs: the pending
            # listing the state opens for this request must carry the same
            # generation the reply will be checked against, whether or not the
            # pending correlation itself is inserted now or at commit.
            event.metadata["declaration_generation"] = generation
        if not valid:
            event.metadata["correlation_limited"] = True
            if key is not None:
                plan_quarantine(key)
        record = (_PendingRequest(event.id, method, tool_name, cursor, generation)
                  if valid else _PendingRequest(None, None))
        return _CorrelationPlan(pending, direction, key, prior is not None, evicted_key,
                                tuple(adds), saturate, record,
                                tool_name if isinstance(tool_name, str) else None,
                                method if isinstance(method, str) else None, event.id)

    def _apply_correlation(self, plan: _CorrelationPlan) -> None:
        pending = plan.pending
        if plan.pop_prior:
            pending.pop(plan.key, None)
        if plan.evicted_key is not None and plan.evicted_key in pending:
            del pending[plan.evicted_key]
            self.correlation_evictions += 1
        quarantine = self._quarantined[plan.direction]
        for k in plan.quarantine:
            quarantine.add(k)
        if plan.saturate:
            self._correlation_saturated.add(plan.direction)
        pending[plan.key] = plan.record

    def _note_blocked(self, plan: _CorrelationPlan) -> None:
        """A refused request: no correlation, but remember it so the reply the
        gate injected in its place can still be paired to it in the trace."""
        self._blocked.pop(plan.key, None)
        while len(self._blocked) >= self.state.limits.max_pending:
            self._blocked.popitem(last=False)
        self._blocked[plan.key] = _PendingRequest(plan.event_id, plan.method, plan.tool_name)

    def commit_correlation(self) -> bool:
        """Admit the client request folded under ``defer_correlation=True``:
        its pending correlation is inserted now. True when there was one."""
        plan, self._reservation = self._reservation, None
        if plan is None:
            return False
        self._apply_correlation(plan)
        if self._mrtr_reservation is not None:
            event, tool, interim = self._mrtr_reservation
            self._mrtr_reservation = None
            self._link_interim(event, tool, interim)
        return True

    def discard_correlation(self) -> bool:
        """The client request folded under ``defer_correlation=True`` was
        refused: the server never sees it, so it never becomes a pending
        correlation (and never displaces or quarantines a real one). True
        when there was a reservation to discard."""
        plan, self._reservation = self._reservation, None
        self._mrtr_reservation = None
        if plan is None:
            return False
        self._note_blocked(plan)
        return True

    def _end_exchange(self, exchange: str) -> None:
        """Forget an ended exchange's unanswered requests and quarantines.

        Its replies can only arrive on the exchange itself, so they never
        will. Without this, a long-lived scope would accumulate them until
        correlation saturated and no declaration could be established.
        """
        for key in [k for k in self.pending if len(k) == 3 and k[0] == exchange]:
            del self.pending[key]
        for key in [k for k in self._blocked if len(k) == 3 and k[0] == exchange]:
            del self._blocked[key]
        self._quarantined["c2s"] = {k for k in self._quarantined["c2s"]
                                    if not (len(k) == 3 and k[0] == exchange)}

    def _valid_id(self, rid):
        return ((type(rid) is int and rid.bit_length() <= 128)
                or (type(rid) is str and len(rid) <= self.state.limits.max_name_chars))

    def _reply(self, pending, rid):
        key = self._key(pending, rid)
        if key is None:
            return _PendingRequest(None, None)
        if self._injected and pending is self.pending:
            # A reply the gate synthesized answers only the request the gate
            # refused; it never consumes a real pending request that happens
            # to carry the same id (the server may still answer that one).
            return self._blocked.pop(key, _PendingRequest(None, None))
        return pending.pop(key, _PendingRequest(None, None))

    def ingest_frame(self, entry: dict, *, defer_correlation: bool = False) -> Optional[Event]:
        """Normalize one tap entry, update session facts, return its event.

        Set retain_events=False for a bounded live fold. Persist input entries
        separately; snapshot() then contains current actors/state, not history.

        ``defer_correlation=True`` folds a client request completely (event,
        stamps, session state, so detectors can judge it) but holds back its
        pending correlation until :meth:`commit_correlation` admits it or
        :meth:`discard_correlation` refuses it. A reader of a saved log needs
        neither: an entry whose outer facts say ``admitted: false`` (the HTTP
        gate) or whose ``gate.action`` is ``blocked`` (the stdio gate) is
        folded the same way and never inserted, and an entry whose
        ``gate.action`` is ``injected`` is a reply the server never sent, which
        pairs to the refused request and pops no real one. Outer facts and the
        ``gate`` marker are written by the tap; peer JSON cannot set them.
        """
        if not isinstance(entry, dict):
            raise ValueError("tap entry must be an object")
        # A reservation can only survive here if the previous fold faulted
        # between planning and resolution; never apply a half-made plan.
        self._reservation = None
        self._mrtr_reservation = None
        observation = entry.get("http_observation")
        observation = observation if isinstance(observation, dict) else {}
        gate = entry.get("gate") if isinstance(entry.get("gate"), dict) else {}
        if defer_correlation:
            self._admission = _DEFER
        elif observation.get("admitted") is False or gate.get("action") == "blocked":
            self._admission = _SKIP
        else:
            self._admission = _APPLY
        self._injected = gate.get("action") == "injected"
        exchange = observation.get("exchange")
        if observation.get("exchange_end") is True:
            if isinstance(exchange, str) and 0 < len(exchange) <= 64:
                self._end_exchange(exchange)
            return None
        if observation.get("skip") is True:
            return None
        self._exchange = (exchange if isinstance(exchange, str)
                          and 0 < len(exchange) <= 64 else None)
        loss = observation.get("loss")
        if loss or observation.get("uninterpreted"):
            raw = entry.get("raw")
            if raw is None:
                raw = json.dumps(entry.get("frame"), ensure_ascii=False)
            entry = dict(entry, frame=None, raw=raw)
        if loss:
            self.pending.clear()
            self.pending_s2c.clear()
            self._blocked.clear()
            self.client.metadata.clear()
            self.server.metadata.clear()
            self._interim.clear()
            self._mrtr_rounds.clear()
            self._mrtr_reservation = None
            self._tasks.clear()
        before = len(self.events)
        self._feed_entry(entry)
        if len(self.events) == before:
            return None
        event = self.events[-1]
        frame = entry.get("frame")
        if isinstance(frame, dict):
            if entry.get("dir") == "c2s":
                fields = self._client_meta_fields(frame)
                for key, value in fields.items():
                    event.metadata[key] = value
                if ("client_capabilities" in fields
                        and not self.client.metadata.get("capabilities")):
                    self.client.metadata["capabilities"] = fields["client_capabilities"]
                if ("client_info" in fields
                        and not self.client.metadata.get("client_info")):
                    self.client.metadata["client_info"] = fields["client_info"]
            elif entry.get("dir") == "s2c":
                result = frame.get("result")
                meta = result.get("_meta") if isinstance(result, dict) else None
                info = meta.get(META_SERVER_INFO) if isinstance(meta, dict) else None
                if isinstance(info, dict):
                    copied = bounded_copy(info, self.state.limits.max_state_bytes)
                    if copied is None:
                        event.metadata["session_metadata_limited"] = True
                    else:
                        event.metadata["server_info"] = copied
                        if not self.server.metadata.get("server_info"):
                            self.server.metadata["server_info"] = copied
        if loss:
            event.metadata["http_observation_loss"] = True
        if loss or observation.get("uninterpreted"):
            event.metadata["http_uninterpreted"] = True
        if isinstance(entry.get("gate"), dict):
            event.metadata["gate"] = entry["gate"]
        # Actor metadata is a bounded materialized view; events remain faithful.
        changed_actors = (self.client, self.server) if (
            event.metadata.get("method") == "initialize"
            or event.metadata.get("method_replied_to") == "<initialize>"
        ) else ()
        for actor in changed_actors:
            for key, value in list(actor.metadata.items()):
                copied = bounded_copy(value, self.state.limits.max_state_bytes)
                if copied is None and value is not None:
                    actor.metadata.pop(key, None)
                    event.metadata["session_metadata_limited"] = True
        self.state.observe(event)
        if not self.retain_events:
            self.events.clear()
        return event

    def feed(self, entry: dict, *, defer_correlation: bool = False) -> Optional[Event]:
        """Compatibility spelling for ingest_frame()."""
        return self.ingest_frame(entry, defer_correlation=defer_correlation)

    def _client_meta_fields(self, frame: dict) -> dict:
        """Adapter-stamped per-request metadata (2026-07-28), bounded.

        Every request is self-describing: protocol version, client
        capabilities and identity live in _meta, not an initialize handshake.
        Copy only those facts, and never the whole attacker-shaped object.
        """
        params = frame.get("params")
        meta = params.get("_meta") if isinstance(params, dict) else None
        if not isinstance(meta, dict):
            return {}
        out: dict = {}
        version = meta.get(META_VERSION)
        if isinstance(version, str) and 0 < len(version) <= 32:
            out["protocol_version"] = version
        for key, source in (("client_capabilities", META_CLIENT_CAPS),
                            ("client_info", META_CLIENT_INFO)):
            value = meta.get(source)
            if isinstance(value, dict):
                copied = bounded_copy(value, self.state.limits.max_state_bytes)
                if copied is None:
                    out["session_metadata_limited"] = True
                else:
                    out[key] = copied
        return out

    def _input_request_parts(self, result: dict) -> tuple[list[Part], int, bool]:
        """Bounded INPUT_REQUEST parts from an MRTR/task inputRequests map."""
        requests = result.get("inputRequests")
        if not isinstance(requests, dict):
            return [], 0, False
        items = list(requests.items())
        limited = len(items) > _INPUT_REQUESTS_MAX
        parts: list[Part] = []
        for key, request in items[:_INPUT_REQUESTS_MAX]:
            if (not isinstance(key, str)
                    or not (0 < len(key) <= self.state.limits.max_name_chars)
                    or not isinstance(request, dict)):
                limited = True
                continue
            method = request.get("method")
            if (not isinstance(method, str)
                    or not (0 < len(method) <= self.state.limits.max_name_chars)):
                limited = True
                continue
            raw_params = request.get("params")
            params = (None if raw_params is None else
                      bounded_copy(raw_params, self.state.limits.max_state_bytes))
            if raw_params is not None and params is None:
                limited = True
            parts.append(Part(kind=PartKind.INPUT_REQUEST,
                              content={"key": key, "method": method,
                                       "params": params}))
        return parts, len(items), limited

    def _stamp_task(self, event: Event, params: dict, *, poll: bool = False) -> bool:
        """Stamp bounded task facts from a Task-shaped object."""
        task_id = params.get("taskId")
        if not isinstance(task_id, str) or not (0 < len(task_id) <= MAX_TASK_ID_CHARS):
            return False
        event.task_id = task_id
        event.metadata["task_id"] = task_id
        if poll:
            event.metadata["task_poll"] = True
        status = params.get("status")
        if isinstance(status, str) and status in TASK_STATUSES:
            event.metadata["task_status"] = status
        interval = params.get("pollIntervalMs")
        if type(interval) is int and interval > 0:
            event.metadata["task_poll_interval_ms"] = interval
        elif poll:
            # A tasks/get body need not repeat the create-time promise.
            facts = self._tasks.get(task_id) if isinstance(task_id, str) else None
            if facts and type(facts.get("poll_interval_ms")) is int:
                event.metadata["task_poll_interval_ms"] = facts["poll_interval_ms"]
        ttl = params.get("ttlMs")
        if not (type(ttl) is int and ttl > 0):
            facts = self._tasks.get(task_id) if isinstance(task_id, str) else None
            ttl = facts.get("ttl_ms") if facts else None
        if type(ttl) is int and ttl > 0:
            event.metadata["task_ttl_ms"] = ttl
            created = params.get("createdAt")
            if not isinstance(created, str) or not created:
                facts = self._tasks.get(task_id) if isinstance(task_id, str) else None
                created = facts.get("created_at") if facts else None
            if isinstance(created, str) and 0 < len(created) <= 64:
                event.metadata["task_created_at"] = created
        if status == "input_required":
            parts, count, limited = self._input_request_parts(params)
            event.parts.extend(parts)
            event.metadata["interim_result"] = True
            event.metadata["input_request_count"] = count
            if limited:
                event.metadata["input_requests_limited"] = True
        return True

    def _task_terminal_event(self, params: dict, rid, seq, ts) -> Event:
        """A terminal task result is the tool's real output: model it as one."""
        task_id = params.get("taskId")
        facts = self._tasks.get(task_id) if isinstance(task_id, str) else None
        origin = facts.get("origin") if facts else None
        failed = params.get("status") == "failed"
        output = params.get("error") if failed else params.get("result")
        event = Event.tool_result(
            self.server.id,
            tool_use_id=task_id if isinstance(task_id, str) else str(rid),
            output=output,
            is_error=failed, target_id=self.client.id,
            parent_event_id=origin or self.last_event_id,
            metadata={"seq": seq, "jsonrpc_id": rid,
                      "tool_name": facts.get("tool") if facts else None,
                      "task_id": task_id,
                      "task_status": "failed" if failed else "completed",
                      "task_poll": True},
        )
        event.timestamp = ts
        event.task_id = task_id if isinstance(task_id, str) else None
        if origin is None:
            event.metadata["task_origin_missing"] = True
        else:
            event.metadata["task_origin"] = origin
        if facts and type(facts.get("ttl_ms")) is int and facts["ttl_ms"] > 0:
            event.metadata.setdefault("task_ttl_ms", facts["ttl_ms"])
            if isinstance(facts.get("created_at"), str):
                event.metadata.setdefault("task_created_at", facts["created_at"])
        return event

    def _remember_interim(self, tool, event_id: str,
                          parts: list[Part], round_no: int, limited: bool) -> None:
        keys = frozenset(part.content["key"] for part in parts
                         if part.kind == PartKind.INPUT_REQUEST)
        if not isinstance(tool, str) or not keys or limited:
            return
        ids = self._interim.get(tool)
        if ids is None:
            if len(self._interim) >= self.state.limits.max_pending:
                self._interim.popitem(last=False)
            ids = self._interim[tool] = []
        ids.append(_InterimResult(event_id, keys, round_no))
        del ids[:-_MRTR_MAX_PER_TOOL]

    def _match_interim(self, tool, keys: list[str]) -> _InterimResult | None:
        ids = self._interim.get(tool) if isinstance(tool, str) else None
        if not ids or not keys:
            return None
        answered = frozenset(keys)
        matches = [item for item in ids if answered & item.keys]
        return matches[0] if len(matches) == 1 else None

    def _link_interim(self, event: Event, tool: str,
                      interim: _InterimResult) -> None:
        ids = self._interim.get(tool)
        if not ids or interim not in ids:
            return
        ids.remove(interim)
        if not ids:
            self._interim.pop(tool, None)
        event.metadata["mrtr_retry_of"] = interim.event_id
        event.metadata["mrtr_round"] = interim.round + 1
        self._mrtr_rounds[event.id] = interim.round + 1
        while len(self._mrtr_rounds) > self.state.limits.max_pending:
            self._mrtr_rounds.pop(next(iter(self._mrtr_rounds)))
        self.state.mrtr_pending.pop(interim.event_id, None)

    def _register_task(self, task_id: str, origin, tool, created_at,
                       ttl_ms, poll_interval_ms=None) -> bool:
        """Remember a task's originating call. True when the id was reused."""
        reused = task_id in self._tasks
        self._tasks.pop(task_id, None)
        self._tasks[task_id] = {"origin": origin, "tool": tool,
                                "created_at": created_at,
                                "ttl_ms": ttl_ms if type(ttl_ms) is int else None,
                                "poll_interval_ms": (poll_interval_ms
                                                     if type(poll_interval_ms) is int
                                                     else None)}
        while len(self._tasks) > min(self.state.limits.max_pending, MAX_TRACKED_TASKS):
            self._tasks.popitem(last=False)
        return reused

    def _feed_entry(self, entry: dict) -> None:
        client, server = self.client, self.server
        events = self.events
        pending, pending_s2c = self.pending, self.pending_s2c
        last_event_id = self.last_event_id
        frame = entry.get("frame")
        if not isinstance(frame, dict):
            # raw/unparseable wire line — preserve it as a MESSAGE so no
            # data is lost on import (Open design Q #2: don't drop on ingest)
            raw = entry.get("raw")
            is_batch = raw is None and isinstance(frame, list)
            if is_batch:
                # a JSON-RPC batch (the gate refuses these): keep it as one
                # MESSAGE so the wire record and its gate marker survive import
                try:
                    raw = json.dumps(frame, ensure_ascii=False)
                except (RecursionError, ValueError):
                    raw = "[JSON-RPC batch]"
            if raw is None:
                return
            ev = Event(
                id=_new_id("evt"), timestamp=entry.get("ts", ""),
                actor_id=(client.id if entry.get("dir") == "c2s" else server.id),
                kind=EventKind.MESSAGE,
                parts=[Part(kind=PartKind.TEXT, content=raw)],
                parent_event_id=last_event_id,
                metadata={"seq": entry.get("seq"), "unparsed": True,
                          "dir": entry.get("dir"), "batch": is_batch},
            )
            events.append(ev)
            self.last_event_id = ev.id
            return

        direction = entry.get("dir")
        ts = entry.get("ts", "")
        seq = entry.get("seq")
        method = frame.get("method")
        rid = frame.get("id")
        is_notification = method is not None and "id" not in frame

        # ── client → server ─────────────────────────────────────────
        if direction == "c2s":
            # the initialize request carries the client's granted
            # capabilities — the context the server is allowed to use
            if method == "initialize":
                params = frame.get("params") or {}
                client.metadata["capabilities"] = params.get("capabilities") or {}
                client.metadata["client_info"] = params.get("clientInfo")
                client.metadata["protocol_version"] = params.get("protocolVersion")

            if method == "tools/call":
                params = frame.get("params") or {}
                name = params.get("name", "?")
                args = params.get("arguments", {})
                ev = Event.tool_call(
                    client.id, name, args,
                    target_id=server.id, parent_event_id=last_event_id,
                    metadata={"seq": seq, "jsonrpc_id": rid},
                )
                ev.timestamp = ts
                events.append(ev)
                self.last_event_id = ev.id
                if rid is not None:
                    self._remember(pending, rid, ev, "tools/call", tool_name=name)
                responses = params.get("inputResponses")
                if isinstance(responses, dict):
                    keys = [k[:self.state.limits.max_name_chars]
                            for k in islice(responses, _INPUT_REQUESTS_MAX)
                            if isinstance(k, str)
                            and 0 < len(k) <= self.state.limits.max_name_chars]
                    ev.metadata["input_response_keys"] = keys
                    # The response values are the egress payload, not a fact:
                    # keep the frame for the scanner, never copy values into
                    # metadata.
                    ev.parts.append(Part(kind=PartKind.JSON, content=frame))
                    # Link only one uniquely matching outstanding request.
                    # Same-name calls can be interleaved; LIFO invents edges.
                    match_keys = (list(responses) if len(responses) <= _MRTR_MATCH_KEYS_MAX
                                  else [])
                    valid_match_keys = (len(match_keys) == len(responses)
                                        and all(isinstance(k, str)
                                                and 0 < len(k) <= self.state.limits.max_name_chars
                                                for k in match_keys))
                    match = (self._match_interim(name, match_keys)
                             if valid_match_keys
                             and not ev.metadata.get("correlation_limited")
                             and self._admission != _SKIP else None)
                    if match is None:
                        ev.metadata["mrtr_correlation_ambiguous"] = True
                    elif self._admission == _DEFER:
                        ev.metadata["mrtr_correlation_deferred"] = True
                        self._mrtr_reservation = (ev, name, match)
                    else:
                        self._link_interim(ev, name, match)

            elif is_notification:
                ev = Event(
                    id=_new_id("evt"), timestamp=ts, actor_id=client.id,
                    kind=EventKind.MESSAGE, target_id=server.id,
                    parts=[Part(kind=PartKind.JSON, content=frame)],
                    parent_event_id=last_event_id,
                    metadata={"seq": seq, "method": method,
                              "notification": True},
                )
                events.append(ev)
                self.last_event_id = ev.id

            elif method is None and ("result" in frame or "error" in frame):
                # client's reply to a server-initiated request
                request = self._reply(pending_s2c, rid)
                parent_eid = request.event_id
                req_method = f"<{request.method}>" if request.method else None
                ev = Event(
                    id=_new_id("evt"), timestamp=ts, actor_id=client.id,
                    kind=EventKind.MESSAGE, target_id=server.id,
                    parts=[Part(kind=PartKind.JSON, content=frame)],
                    parent_event_id=parent_eid or last_event_id,
                    metadata={"seq": seq, "jsonrpc_id": rid,
                              "responds_to": req_method,
                              "orphaned": parent_eid is None and rid is not None},
                )
                events.append(ev)
                self.last_event_id = ev.id

            else:
                # other request methods (initialize, tools/list, ping…)
                ev = Event(
                    id=_new_id("evt"), timestamp=ts, actor_id=client.id,
                    kind=EventKind.MESSAGE, target_id=server.id,
                    parts=[Part(kind=PartKind.JSON, content=frame)],
                    parent_event_id=last_event_id,
                    metadata={"seq": seq, "method": method, "jsonrpc_id": rid},
                )
                events.append(ev)
                self.last_event_id = ev.id
                if rid is not None and "method" in frame:
                    # remember non-call requests so their results can pair too
                    params = frame.get("params")
                    if (isinstance(method, str) and method in _TASK_METHODS
                            and isinstance(params, dict)):
                        task_id = params.get("taskId")
                        if (isinstance(task_id, str)
                                and 0 < len(task_id) <= MAX_TASK_ID_CHARS):
                            ev.metadata["task_id"] = task_id
                            ev.metadata["task_method"] = method
                        if method == "tasks/update":
                            responses = params.get("inputResponses")
                            if isinstance(responses, dict):
                                ev.metadata["input_response_keys"] = [
                                    k[:self.state.limits.max_name_chars]
                                    for k in list(responses)[:_INPUT_REQUESTS_MAX]
                                    if isinstance(k, str) and 0 < len(k)
                                    <= self.state.limits.max_name_chars]
                    cursor = params.get("cursor") if isinstance(params, dict) else None
                    self._remember(pending, rid, ev, method, cursor=cursor if method == "tools/list" else None)

        # ── server → client ─────────────────────────────────────────
        elif direction == "s2c":
            if method is not None:
                # server-initiated traffic: a request (sampling/createMessage,
                # roots/list, ping, …) or a notification. Never a response,
                # so it must not consume the client's pending map.
                if (method == "notifications/tasks"
                        and isinstance(frame.get("params"), dict)
                        and frame["params"].get("status") in ("completed", "failed")):
                    events.append(self._task_terminal_event(
                        frame["params"], rid, seq, ts))
                    self.last_event_id = events[-1].id
                    return
                ev = Event(
                    id=_new_id("evt"), timestamp=ts, actor_id=server.id,
                    kind=EventKind.MESSAGE, target_id=client.id,
                    parts=[Part(kind=PartKind.JSON, content=frame)],
                    parent_event_id=last_event_id,
                    metadata={"seq": seq, "method": method,
                              "server_initiated": True,
                              "notification": is_notification,
                              "jsonrpc_id": rid},
                )
                if (method == "notifications/tasks"
                        and isinstance(frame.get("params"), dict)):
                    self._stamp_task(ev, frame["params"], poll=True)
                events.append(ev)
                self.last_event_id = ev.id
                if rid is not None:
                    self._remember(pending_s2c, rid, ev, method)
                return

            result = frame.get("result")
            error = frame.get("error")

            request = self._reply(pending, rid)
            parent_eid, call_name = request.event_id, request.tool_name
            call_round = (self._mrtr_rounds.pop(parent_eid, 1)
                          if request.method == "tools/call" and parent_eid else 1)
            reply_method = f"<{request.method}>" if request.method else None

            # Cache fields describe this tools/list response only. An omitted
            # field clears the prior promise; unrelated results cannot renew it.
            if (request.method == "tools/list" and isinstance(result, dict)
                    and isinstance(result.get("tools"), list) and error is None):
                server.metadata["tools_list_ttl_ms"] = result.get("ttlMs")
                server.metadata["tools_list_cache_scope"] = result.get("cacheScope")
                server.metadata["tools_list_ts"] = ts

            # the initialize result carries the server's declared
            # capabilities and identity — stamp them on the server actor
            if request.method == "initialize" and isinstance(result, dict):
                server.metadata["capabilities"] = result.get("capabilities") or {}
                server.metadata["server_info"] = result.get("serverInfo")
                server.metadata["protocol_version"] = result.get("protocolVersion")

            if error is not None:
                msg = (error or {}).get("message", str(error))
                if parent_eid is not None and request.method == "tools/call":
                    # error responding to a real tools/call
                    ev = Event.tool_result(
                        server.id, tool_use_id=str(rid), output=error,
                        is_error=True, target_id=client.id,
                        parent_event_id=parent_eid,
                        metadata={"seq": seq, "jsonrpc_id": rid,
                                  "tool_name": call_name},
                    )
                else:
                    # protocol-level error not tied to a tool call
                    ev = Event(
                        id=_new_id("evt"), timestamp=ts, actor_id=server.id,
                        kind=EventKind.STATE_CHANGE, target_id=client.id,
                        parts=[Part(kind=PartKind.ERROR, content=error)],
                        parent_event_id=parent_eid or last_event_id,
                        metadata={"seq": seq, "jsonrpc_id": rid,
                                  "error_message": msg,
                                  # glassport's own reply matched no *server*
                                  # request by construction; it is not an orphan
                                  "orphaned": (parent_eid is None and rid is not None
                                               and not self._injected)},
                    )
                ev.timestamp = ts
                events.append(ev)
                self.last_event_id = ev.id
                self.error_seen = True

            elif parent_eid is not None and request.method == "tools/call":
                # successful result to a tools/call
                ev = Event.tool_result(
                    server.id, tool_use_id=str(rid), output=result,
                    is_error=bool(isinstance(result, dict)
                                  and result.get("isError")),
                    target_id=client.id, parent_event_id=parent_eid,
                    metadata={"seq": seq, "jsonrpc_id": rid,
                              "tool_name": call_name},
                )
                if isinstance(result, dict):
                    result_type = result.get("resultType")
                    if result_type == "input_required":
                        parts, count, limited = self._input_request_parts(result)
                        ev.parts.extend(parts)
                        ev.metadata["interim_result"] = True
                        ev.metadata["mrtr_round"] = call_round
                        ev.metadata["input_request_count"] = count
                        if limited:
                            ev.metadata["input_requests_limited"] = True
                        self._remember_interim(call_name, ev.id, parts,
                                               call_round, limited)
                    elif result_type == "task":
                        task_id = result.get("taskId")
                        if (isinstance(task_id, str)
                                and 0 < len(task_id) <= MAX_TASK_ID_CHARS):
                            ev.task_id = task_id
                            ev.metadata["task_id"] = task_id
                            ev.metadata["task_created"] = True
                            created_at = ts
                            if self._register_task(task_id, parent_eid, call_name,
                                                   created_at, result.get("ttlMs"),
                                                   result.get("pollIntervalMs")):
                                ev.metadata["task_id_reused"] = True
                            self._stamp_task(ev, result)
                ev.timestamp = ts
                events.append(ev)
                self.last_event_id = ev.id

            else:
                # result to a non-call request (initialize, tools/list, …)
                # or an orphaned response with no matching request
                if (request.method == "tasks/get" and isinstance(result, dict)
                        and result.get("status") in ("completed", "failed")):
                    # A terminal poll carries the request's real result.
                    ev = self._task_terminal_event(result, rid, seq, ts)
                    events.append(ev)
                    self.last_event_id = ev.id
                    return
                ev = Event(
                    id=_new_id("evt"), timestamp=ts, actor_id=server.id,
                    kind=EventKind.STATE_CHANGE, target_id=client.id,
                    parts=[Part(kind=PartKind.JSON, content=frame)],
                    parent_event_id=parent_eid or last_event_id,
                    metadata={"seq": seq, "jsonrpc_id": rid,
                              "method_replied_to": reply_method,
                              "orphaned": (parent_eid is None and rid is not None
                                           and not self._injected)},
                )
                if request.method == "tasks/get" and isinstance(result, dict):
                    self._stamp_task(ev, result, poll=True)
                events.append(ev)
                self.last_event_id = ev.id

            if request.method == "tools/list":
                ev.metadata["method_replied_to"] = "<tools/list>"
                ev.metadata["declaration_generation"] = request.generation
                if request.cursor is not None:
                    ev.metadata["request_cursor"] = request.cursor

    def snapshot(self) -> InteractionTrace:
        """Materialize the current state. Re-runnable after more feed()
        calls: finalization is idempotent, and the same trace object is
        returned every time (events list shared, updated in place)."""
        declared = list(self.state.tool_defs.values())
        if self.state.surface is not None:
            self.server.metadata["tools"] = declared
            self.client.metadata["agent_card"] = {
                "name": self._client_name,
                "skills": [{"name": name} for name in self.state.tool_defs],
            }
        else:
            self.server.metadata.pop("tools", None)
            self.client.metadata.pop("agent_card", None)

        final_state: Optional[TaskState] = None
        if self.error_seen:
            final_state = TaskState.FAILED
        elif self.last_event_id is not None:
            final_state = TaskState.COMPLETED

        if self._trace is None:
            self._trace = InteractionTrace(
                id=_new_id("trace"),
                protocol=ProtocolKind.AGENT_TOOL,
                actors=[self.client, self.server],
                events=self.events,
                intent=self._user_intent,
                final_state=final_state,
                metadata={"source": "glassport_tap",
                          "declared_tool_count": len(declared),
                          "declaration_known": self.state.surface is not None},
            )
        else:
            self._trace.final_state = final_state
            self._trace.metadata["declared_tool_count"] = len(declared)
            self._trace.metadata["declaration_known"] = self.state.surface is not None
        self._trace.metadata["session_limits"] = asdict(self.state.limits)
        self._trace.metadata["correlation_evictions"] = self.correlation_evictions
        self._trace.metadata["history_retained"] = self.retain_events
        if not self.retain_events:
            self._trace.metadata["current_surface"] = (
                sorted(self.state.surface) if self.state.surface is not None else None)
        return self._trace


# Existing file-poll consumers keep their private import during migration.
_TraceBuilder = MCPTraceBuilder


def from_mcp_session(
    log_lines: Iterable[str],
    server_name: str = "mcp_server",
    client_name: str = "mcp_client",
    user_intent: Optional[str] = None,
    *, limits: SessionLimits | None = None,
) -> InteractionTrace:
    """
    Build an InteractionTrace from glassport_tap JSONL lines.

    `log_lines` is any iterable of strings (open file, list, generator).
    Order is taken from the log as written; `seq` is preserved in event
    metadata so timeline ordering is reconstructable even if timestamps
    collide.
    """
    builder = _TraceBuilder(server_name=server_name,
                            client_name=client_name,
                            user_intent=user_intent, limits=limits)
    for entry in _iter_entries(log_lines):
        builder.feed(entry)
    return builder.snapshot()


# Beyond this, only the trailing tail_cap_bytes are parsed and the trace
# carries metadata["tail_only"] = True so every consumer can say so.
# Shared with adapters/streaming.py — batch and streaming must agree on
# what a large file means, or their test-locked equality breaks at 50MB.
TAIL_CAP_BYTES = 50_000_000

_USE_DEFAULT = -1


def from_mcp_session_file(path: str | Path,
                          tail_cap_bytes: int | None = _USE_DEFAULT,
                          **kw) -> InteractionTrace:
    """Read a .jsonl session file from disk.

    Files larger than tail_cap_bytes (default TAIL_CAP_BYTES; None
    disables) are ingested tail-only from a line boundary, mirroring
    StreamingSession: metadata["tail_only"] = True marks the trace as
    partial — doctrine says a dropped head must never look complete."""
    cap = TAIL_CAP_BYTES if tail_cap_bytes == _USE_DEFAULT else tail_cap_bytes
    p = Path(path)
    if cap is not None and p.stat().st_size > cap:
        with open(p, "rb") as fh:
            fh.seek(p.stat().st_size - cap)
            fh.readline()                    # drop the cut-off line
            data = fh.read()
        lines = (raw.decode("utf-8", errors="replace")
                 for raw in data.split(b"\n"))
        trace = from_mcp_session(lines, **kw)
        trace.metadata["tail_only"] = True
        return trace
    with open(p, encoding="utf-8") as fh:
        return from_mcp_session(fh, **kw)
