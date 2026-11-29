"""Bounded, replayable session facts. No annotations or forwarding decisions."""
from __future__ import annotations

from collections import OrderedDict
from copy import deepcopy
from dataclasses import asdict, dataclass
from datetime import datetime
import json
from typing import Any

from glassport.interaction_trace import Event, EventKind, PartKind, tool_declaration


@dataclass(frozen=True)
class SessionLimits:
    max_pending: int = 4096
    max_tools: int = 4096
    max_state_bytes: int = 1_000_000
    max_name_chars: int = 1024

    def __post_init__(self):
        if any(type(v) is not int or v < 1 for v in asdict(self).values()):
            raise ValueError("session limits must be positive integers")


def bounded_copy(value: Any, limit: int):
    """Copy JSON-compatible state only when its serialized size fits the budget."""
    size = 0
    try:
        for chunk in json.JSONEncoder(ensure_ascii=True).iterencode(value):
            size += len(chunk)
            if size > limit:
                return None
        return deepcopy(value)
    except (TypeError, ValueError, RecursionError):
        return None


def event_frame(event: Event) -> dict:
    for part in event.parts:
        if part.kind == PartKind.JSON and isinstance(part.content, dict):
            return part.content
    return {}


_LIST_CHANGED = "notifications/tools/list_changed"

# Protocol era facts. 2026-07-28 removed the initialize handshake and made
# every request self-describing in _meta; anything older is the legacy wire.
MODERN_VERSION = "2026-07-28"
LEGACY_VERSIONS = frozenset({"2025-03-26", "2025-06-18", "2025-11-25"})
META_VERSION = "io.modelcontextprotocol/protocolVersion"
META_CLIENT_CAPS = "io.modelcontextprotocol/clientCapabilities"
META_CLIENT_INFO = "io.modelcontextprotocol/clientInfo"
META_SERVER_INFO = "io.modelcontextprotocol/serverInfo"
TASKS_EXTENSION = "io.modelcontextprotocol/tasks"
TASK_STATUSES = frozenset({"working", "input_required", "completed",
                           "cancelled", "failed"})
TERMINAL_TASK_STATUSES = frozenset({"completed", "cancelled", "failed"})
# Fixed caps, not SessionLimits fields: limits are serialized into traces and
# replay inputs, and adding a field there would change existing captures.
MAX_TRACKED_TASKS = 1024
MAX_TASK_ID_CHARS = 1024


def _wire_seconds(timestamp) -> float | None:
    """Epoch seconds of an ISO 8601 wire timestamp with a zone, else None.

    Declaration freshness is measured on the wire clock, never the local one,
    so a live pass and a replay of the same log reach the same answer.
    """
    if not isinstance(timestamp, str):
        return None
    try:
        parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.timestamp() if parsed.tzinfo is not None else None


class SessionState:
    """Facts after the most recently observed event; never retains event history.

    ``surface is None`` includes missing, malformed, incomplete, and oversized
    declarations. None must never be compared as an empty exclusion set.
    ``limit_reasons`` contains fixed diagnostic codes, not attacker-controlled
    values. Correlation remains in the protocol builder; normalized responses
    carry their request method and pagination cursor for deterministic replay.
    """

    def __init__(self, limits: SessionLimits | None = None):
        self.limits = limits or SessionLimits()
        self.initialized = False
        self.initialize_seen = False
        self.tools_list_requested = False
        # "legacy" | "modern" | None (unknown). None must stay unknown: a
        # missing version is not evidence that a session is legacy.
        self.protocol_era: str | None = None
        self.protocol_version: str | None = None
        self.modern_request_seen = False
        # Session usable for analysis: legacy = notifications/initialized;
        # modern = a request carrying 2026-07-28 _meta (no handshake exists).
        self.ready = False
        self.client_info: dict | None = None
        self.client_capabilities: dict | None = None
        self.server_capabilities: dict | None = None
        self.server_info: dict | None = None
        self.server_supported_versions: list[str] | None = None
        # Bounded task facts and outstanding MRTR requests (see the adapters
        # for wire-shape normalization; these are facts, not evidence).
        self.tasks: OrderedDict[str, dict] = OrderedDict()
        # interim event id -> {"count": int, "task_id": str | None}
        self.mrtr_pending: OrderedDict[str, dict] = OrderedDict()
        self.mrtr_rounds: dict[str, int] = {}
        self.surface: frozenset[str] | None = None
        self.first_surface: frozenset[str] | None = None
        self.tool_defs: dict[str, dict] = {}
        self.surface_event_id: str | None = None
        self.surface_seq: Any = None
        self.surface_updated = False
        self.surface_delta: list[str] = []
        self.limit_reasons: set[str] = set()
        self._pages: list[dict] | None = None
        self._next_cursor: str | None = None
        self.declaration_generation: int | None = None
        self._page_pending = False
        # Wire-clock second after which the surface stops being authority
        # (from ttlMs), and the earliest such bound across pending pages.
        self.surface_expires_at: float | None = None
        self._pages_expire_at: float | None = None

    @classmethod
    def from_trace(cls, trace):
        state = cls(SessionLimits(**trace.metadata.get("session_limits", {})))
        # Generic traces may declare a static actor surface. MCP metadata is
        # a final snapshot: only replayed events establish prior knowledge.
        initial = trace._initial_surface()
        if initial is not None:
            if len(initial) <= state.limits.max_tools and all(
                isinstance(n, str) and len(n) <= state.limits.max_name_chars for n in initial
            ):
                state.surface = state.first_surface = frozenset(initial)
            else:
                state.limit_reasons.add("tool_declaration")
        if trace.metadata.get("source") != "glassport_tap":
            for actor in trace.actors:
                if actor.kind.value == "agent" and "capabilities" in actor.metadata:
                    state.client_capabilities = state._dict(actor.metadata["capabilities"])
                if "server_info" in actor.metadata:
                    state.server_info = state._dict(actor.metadata["server_info"])
                for tool in actor.metadata.get("tools") or []:
                    if isinstance(tool, dict) and isinstance(tool.get("name"), str):
                        state.tool_defs[tool["name"]] = tool
            tools = state._bounded_tools(list(state.tool_defs.values()))
            state.tool_defs = {t["name"]: t for t in tools} if tools is not None else {}
        return state

    def _dict(self, value) -> dict | None:
        if not isinstance(value, dict):
            return None
        result = bounded_copy(value, self.limits.max_state_bytes)
        if result is None:
            self.limit_reasons.add("session_metadata")
        return result

    def _bounded_tools(self, tools: list[dict]) -> list[dict] | None:
        if len(tools) > self.limits.max_tools or any(
            len(t["name"]) > self.limits.max_name_chars for t in tools
        ):
            self.limit_reasons.add("tool_declaration")
            return None
        result = bounded_copy(tools, self.limits.max_state_bytes)
        if result is None:
            self.limit_reasons.add("tool_declaration")
        return result

    def _note_version(self, version) -> None:
        """Fold one claimed protocol version. Modern wins over legacy: a whole
        session is stateless if any request proves the modern era."""
        if not isinstance(version, str) or not (0 < len(version) <= 32):
            return
        if version == MODERN_VERSION:
            self.protocol_era = "modern"
            self.modern_request_seen = True
            self.protocol_version = version
            self.ready = True
        elif version in LEGACY_VERSIONS:
            if self.protocol_era is None:
                self.protocol_era = "legacy"
                self.protocol_version = version
            elif self.protocol_era == "legacy":
                self.protocol_version = version

    def _note_metadata(self, event: Event) -> None:
        """Fold adapter-stamped protocol facts (never raw peer payloads)."""
        md = event.metadata
        self._note_version(md.get("protocol_version"))
        caps = md.get("client_capabilities")
        if isinstance(caps, dict) and self.client_capabilities is None:
            self.client_capabilities = self._dict(caps)
        info = md.get("client_info")
        if isinstance(info, dict) and self.client_info is None:
            self.client_info = self._dict(info)
        self._note_mrtr(event)
        self._note_task(event)

    def _note_mrtr(self, event: Event) -> None:
        md = event.metadata
        if md.get("interim_result") is True:
            count = md.get("input_request_count")
            if type(count) is int and count > 0:
                if len(self.mrtr_pending) >= self.limits.max_pending:
                    self.mrtr_pending.popitem(last=False)
                    self.limit_reasons.add("mrtr_requests")
                task_id = md.get("task_id")
                self.mrtr_pending[event.id] = {
                    "count": count,
                    "task_id": task_id if isinstance(task_id, str) else None}
            call = event.parent_event_id
            if isinstance(call, str):
                stamped = md.get("mrtr_round")
                rounds = (stamped if type(stamped) is int and stamped > 0
                          else self.mrtr_rounds.get(call, 0) + 1)
                self.mrtr_rounds[call] = rounds
                while len(self.mrtr_rounds) > self.limits.max_pending:
                    self.mrtr_rounds.pop(next(iter(self.mrtr_rounds)))
        if "input_response_keys" in md:
            origin = md.get("mrtr_retry_of")
            if isinstance(origin, str):
                self.mrtr_pending.pop(origin, None)
            elif md.get("mrtr_correlation_deferred") is True:
                # Live gate has not yet admitted this retry. Builder resolves
                # the pending interim only after commit_correlation().
                pass
            elif md.get("task_method") == "tasks/update":
                # A task's input_required snapshot is answered by tasks/update,
                # not a retry of the original call. Retire the oldest snapshot
                # for this task; an unmatched update still records the limit.
                task_id = md.get("task_id")
                answered = None
                for key, info in list(self.mrtr_pending.items()):
                    if info.get("task_id") == task_id:
                        answered = key
                        break
                if answered is not None:
                    self.mrtr_pending.pop(answered, None)
                elif md.get("input_response_keys"):
                    self.limit_reasons.add("mrtr_correlation")
            elif md.get("input_response_keys"):
                # A retry answered something, but no interim result could be
                # tied to it. Record the limit; never invent the linkage.
                self.limit_reasons.add("mrtr_correlation")

    def _note_task(self, event: Event) -> None:
        md = event.metadata
        task_id = md.get("task_id")
        if not isinstance(task_id, str) or not (0 < len(task_id) <= MAX_TASK_ID_CHARS):
            return
        facts = self.tasks.get(task_id)
        if facts is None:
            if len(self.tasks) >= MAX_TRACKED_TASKS:
                self.tasks.popitem(last=False)
                self.limit_reasons.add("task_state")
            facts = {"status": None, "origins": [], "polls": 0,
                     "terminal_seen": False}
            self.tasks[task_id] = facts
        origin = md.get("task_origin")
        if isinstance(origin, str) and origin not in facts["origins"]:
            facts["origins"].append(origin)
        status = md.get("task_status")
        if status in TASK_STATUSES:
            facts["status"] = status
            facts["terminal_seen"] = status in TERMINAL_TASK_STATUSES
        if md.get("task_poll") is True:
            facts["polls"] += 1

    def _note_result(self, event: Event, result: dict) -> None:
        """Identity and version facts carried by a modern result."""
        meta = result.get("_meta")
        if isinstance(meta, dict):
            info = meta.get(META_SERVER_INFO)
            if isinstance(info, dict) and self.server_info is None:
                self.server_info = self._dict(info)
        md = event.metadata
        if md.get("method_replied_to") == "<server/discover>":
            caps = result.get("capabilities")
            if isinstance(caps, dict):
                self.server_capabilities = self._dict(caps)
            info = result.get("serverInfo")
            if isinstance(info, dict):
                self.server_info = self._dict(info)
            versions = result.get("supportedVersions")
            if not isinstance(versions, list):
                versions = result.get("protocolVersions")
            if isinstance(versions, list):
                clean = [v for v in versions[:16]
                         if isinstance(v, str) and 0 < len(v) <= 32]
                if clean:
                    self.server_supported_versions = clean
                    # An advertisement describes support, not the negotiated
                    # version. The request's _meta supplies that claim.
            self.ready = True

    def _unknown_surface(self):
        self.surface = None
        self.tool_defs = {}
        self.surface_event_id = self.surface_seq = None
        self.surface_expires_at = None

    def current_at(self, timestamp) -> bool:
        """Whether the surface's ttlMs promise still holds at this wire time.

        Stale strictly after the bound; an unreadable clock is stale. Pure:
        an enforcer may ask between events, and the next observed event is
        what retires the surface.
        """
        if self.surface_expires_at is None:
            return True
        now = _wire_seconds(timestamp)
        return now is not None and now <= self.surface_expires_at

    @property
    def listing_in_flight(self) -> bool:
        """A correlated tools/list request is awaiting its reply."""
        return self._page_pending

    def can_continue(self, cursor) -> bool:
        return (self.declaration_generation is not None and self._pages is not None
                and not self._page_pending and cursor == self._next_cursor)

    def _cancel_pending_declaration(self):
        """Abandon an in-progress listing without touching the current surface.

        Client-side events (a relist, a malformed cursor, a duplicated or
        evicted request id) only ever affect the *pending* declaration: the
        current one stays authority until a complete, correlated reply
        replaces it. Otherwise any caller could switch enforcement off by
        relisting and never finishing.
        """
        self._pages = self._next_cursor = self.declaration_generation = None
        self._page_pending = False
        self._pages_expire_at = None

    def _invalidate_declaration(self):
        self._unknown_surface()
        self._pages = self._next_cursor = self.declaration_generation = None
        self._page_pending = False
        self._pages_expire_at = None

    def observe(self, event: Event) -> None:
        """Fold one normalized event in wire order, without modifying evidence."""
        self.surface_updated = False
        self.surface_delta = []
        md = event.metadata
        if md.get("http_observation_loss") is True:
            self.__init__(self.limits)
            return
        self._note_metadata(event)
        if md.get("session_metadata_limited"):
            self.limit_reasons.add("session_metadata")
        if md.get("correlation_saturated"):
            self.limit_reasons.add("request_correlation_saturated")
        frame = event_frame(event)
        result = frame.get("result") if isinstance(frame, dict) else None
        if isinstance(result, dict):
            self._note_result(event, result)
        if md.get("declaration_correlation_lost"):
            self._cancel_pending_declaration()
        if not self.current_at(event.timestamp):
            # Stale: unknown, never empty. Retire only the current surface;
            # a refresh already requested may still land and restore it.
            self._unknown_surface()
        if (event.kind == EventKind.MESSAGE and md.get("server_initiated")
                and md.get("method") == _LIST_CHANGED):
            # Only the server can retract its declaration. Any reply still in
            # flight carries the old generation and is then ignored.
            self._invalidate_declaration()
        if event.kind == EventKind.MESSAGE and not md.get("server_initiated"):
            method = md.get("method")
            if method == "notifications/initialized":
                self.initialized = True
                self.ready = True
            elif method == "initialize":
                self.initialize_seen = True
                params = frame.get("params")
                if isinstance(params, dict):
                    self._note_version(params.get("protocolVersion"))
                    self.client_info = self._dict(params.get("clientInfo"))
                self.client_capabilities = self._dict(params.get("capabilities", {})) \
                    if isinstance(params, dict) else None
            elif method == "tools/list":
                self.tools_list_requested = True
                params = frame.get("params")
                cursor = params.get("cursor") if isinstance(params, dict) else None
                generation = md.get("declaration_generation")
                if cursor is None:
                    self._cancel_pending_declaration()
                    self.declaration_generation = generation
                    self._page_pending = generation is not None
                elif (generation is not None
                      and generation == self.declaration_generation
                      and self.can_continue(cursor)):
                    self._page_pending = True
                else:
                    self._cancel_pending_declaration()
        if md.get("method_replied_to") == "<initialize>":
            result = frame.get("result")
            if isinstance(result, dict) and "error" not in frame:
                self.server_capabilities = self._dict(result.get("capabilities", {}))
                self.server_info = self._dict(result.get("serverInfo"))

        if md.get("method_replied_to") != "<tools/list>":
            return
        generation = md.get("declaration_generation")
        if generation is None or generation != self.declaration_generation:
            return  # Superseded or ambiguous responses cannot establish facts.
        self.surface_updated = True
        self._page_pending = False
        tools = tool_declaration(event)
        request_cursor = md.get("request_cursor")
        result = frame.get("result")
        next_cursor = result.get("nextCursor") if isinstance(result, dict) else None
        if tools is None or (request_cursor is not None and (
            self._pages is None or request_cursor != self._next_cursor
        )):
            self._invalidate_declaration()
            return
        if request_cursor is None:
            self._pages = []
            self._pages_expire_at = None
        if isinstance(result, dict) and "ttlMs" in result:
            ttl, sent = result["ttlMs"], _wire_seconds(event.timestamp)
            if type(ttl) is not int or ttl < 0 or sent is None:
                self._invalidate_declaration()   # an unreadable promise proves nothing
                return
            expires = sent + ttl / 1000
            if self._pages_expire_at is None or expires < self._pages_expire_at:
                self._pages_expire_at = expires
        combined = (self._pages or []) + tools
        tools = self._bounded_tools(combined)
        if tools is None or (next_cursor is not None and (
            not isinstance(next_cursor, str) or not next_cursor
            or len(next_cursor) > self.limits.max_name_chars or next_cursor == request_cursor
        )):
            self._invalidate_declaration()
            return
        if next_cursor is not None:
            # An intermediate page: the current surface stays authority until
            # the chain completes (a client may never fetch the next page).
            self._pages, self._next_cursor = tools, next_cursor
            return
        self._pages = self._next_cursor = None
        self.tool_defs = {t["name"]: t for t in tools}
        self.surface = frozenset(self.tool_defs)
        self.surface_expires_at, self._pages_expire_at = self._pages_expire_at, None
        self.surface_event_id = event.id
        self.surface_seq = md.get("seq")
        if self.first_surface is None:
            self.first_surface = self.surface
        else:
            self.surface_delta = sorted(self.first_surface ^ self.surface)
