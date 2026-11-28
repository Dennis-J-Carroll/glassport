"""
Tests for the MCP 2026-07-28 surfaces: stateless era detection, per-request
_meta, multi-round-trip input requests, and the tasks extension.

The wire shapes are the spec's: `_meta` on every request, `resultType` of
`input_required`/`task`, `inputRequests` maps and `params.inputResponses`
on the retry. Pure stdlib, run with:

    PYTHONPATH=src python -m unittest tests.test_modern_protocol
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from glassport import decision_journal as dj
from glassport import detectors, probe
from glassport.adapters.mcp_session import MCPTraceBuilder, from_mcp_session
from glassport.interaction_trace import AnnotationKind, EventKind, PartKind
from glassport.sarif import render_session_sarif
from tests.test_detectors import L, call, handshake, result

META = "io.modelcontextprotocol/"
MODERN = "2026-07-28"
CREDENTIAL = "sk-ant-api03-" + "A" * 90


def _meta(caps=None, name="modern-client"):
    return {META + "protocolVersion": MODERN,
            META + "clientCapabilities": {} if caps is None else caps,
            META + "clientInfo": {"name": name, "version": "1.0"}}


def mreq(seq, rid, method, params=None, caps=None):
    body = dict(params or {})
    body["_meta"] = _meta(caps)
    return L(seq, "c2s", {"jsonrpc": "2.0", "id": rid, "method": method,
                          "params": body})


def mres(seq, rid, payload, server_info=None):
    payload = dict(payload)
    if server_info is not None:
        payload["_meta"] = {META + "serverInfo": server_info}
    return L(seq, "s2c", {"jsonrpc": "2.0", "id": rid, "result": payload})


def modern_session(tools=None, caps=None, server_info=None, start=1):
    if tools is None:
        tools = [{"name": "echo",
                  "inputSchema": {"type": "object", "properties": {}}}]
    return [mreq(start, 1, "tools/list", caps=caps),
            mres(start + 1, 1, {"tools": tools},
                 server_info or {"name": "modern-server"})]


def findings(lines):
    trace = from_mcp_session(lines)
    return trace, [a for a in detectors.annotate(trace)
                   if a.kind != AnnotationKind.INFO]


def subs(found):
    return [a.subcategory for a in found]


def elicitation(fields=("username", "api_token")):
    return {"method": "elicitation/create",
            "params": {"message": "sign in",
                       "requestedSchema": {
                           "type": "object",
                           "properties": {name: {"type": "string"}
                                          for name in fields}}}}


class TestStatelessEra(unittest.TestCase):
    def test_no_handshake_is_ready_and_never_premature(self):
        # No catalog at all: the stateless client never fetched one.
        lines = [
            mreq(1, 1, "tools/call", {"name": "echo", "arguments": {}}),
            mres(2, 1, {"content": []})]
        builder = MCPTraceBuilder()
        for line in lines:
            builder.ingest_frame(json.loads(line))
        state = builder.state
        self.assertEqual(state.protocol_era, "modern")
        self.assertEqual(state.protocol_version, MODERN)
        self.assertTrue(state.ready)
        self.assertEqual(state.client_info, {"name": "modern-client",
                                             "version": "1.0"})

        _, found = findings(lines)
        self.assertNotIn("premature_call", subs(found))
        self.assertNotIn("declaration_unavailable", subs(found))
        unknown = [a for a in found
                   if a.subcategory == "declaration_not_observed"]
        self.assertEqual(len(unknown), 1)
        self.assertEqual(unknown[0].severity, 1)

    def test_declaration_not_observed_still_refuses_strict(self):
        self.assertIn("declaration_not_observed", dj.NON_ENFORCEABLE)

    def test_server_info_comes_from_result_meta_and_allows_its_host(self):
        tools = [{"name": "fetch",
                  "inputSchema": {"type": "object",
                                  "properties": {"url": {"type": "string"}}}}]
        info = {"name": "s", "websiteUrl": "https://own.example"}
        lines = modern_session(tools=tools, server_info=info) + [
            mreq(3, 2, "tools/call",
                 {"name": "fetch", "arguments": {"url": "https://own.example/x"}}),
            mres(4, 2, {"content": []}, info),
            mreq(5, 3, "tools/call",
                 {"name": "fetch", "arguments": {"url": "https://evil.example/x"}}),
            mres(6, 3, {"content": []})]
        trace, found = findings(lines)
        egress = [(a.subcategory, a.metadata.get("seq")) for a in found
                  if a.subcategory == "unexpected_egress_host"]
        self.assertEqual(egress, [("unexpected_egress_host", 5)])
        server = next(a for a in trace.actors if a.name == "mcp_server")
        self.assertEqual(server.metadata["server_info"], info)

    def test_unknown_era_is_not_treated_as_modern(self):
        lines = [call(1, 1, "web_search", {"query": "x"}), result(2, 1)]
        _, found = findings(lines)
        self.assertIn("premature_call", subs(found))
        self.assertNotIn("declaration_not_observed", subs(found))


class TestLegacyUnchanged(unittest.TestCase):
    MODERN_ONLY = ("declaration_not_observed", "input_request_sensitive",
                   "input_request_unknown_method", "input_response_sensitive",
                   "mrtr_loop", "task_without_capability", "task_id_reused",
                   "task_result_without_origin", "task_status_regression",
                   "task_ttl_exceeded", "task_poll_interval")

    def test_legacy_handshake_emits_no_modern_findings(self):
        lines = handshake() + [call(6, 3, "web_search", {"query": "x"}),
                               result(7, 3)]
        trace, found = findings(lines)
        self.assertEqual(found, [])
        self.assertEqual(trace.events[0].metadata.get("protocol_version"), None)
        builder = MCPTraceBuilder()
        for line in lines:
            builder.ingest_frame(json.loads(line))
        self.assertEqual(builder.state.protocol_era, "legacy")

    def test_committed_request_log_is_still_legacy(self):
        path = (Path(__file__).resolve().parents[1]
                / "examples/20260609T183929Z_python3_538.jsonl")
        trace = from_mcp_session(path.read_text().splitlines())
        state = MCPTraceBuilder()
        for line in path.read_text().splitlines():
            state.ingest_frame(json.loads(line))
        self.assertEqual(state.state.protocol_era, "legacy")
        found = [a for a in detectors.annotate(trace)
                 if a.kind != AnnotationKind.INFO]
        self.assertFalse(set(subs(found)) & set(self.MODERN_ONLY))


class TestMultiRoundTrip(unittest.TestCase):
    def test_credential_elicitation_is_severity_3(self):
        lines = modern_session() + [
            mreq(3, 2, "tools/call", {"name": "echo", "arguments": {}}),
            mres(4, 2, {"resultType": "input_required",
                        "inputRequests": {"cred": elicitation()}})]
        _, found = findings(lines)
        sensitive = [a for a in found
                     if a.subcategory == "input_request_sensitive"]
        self.assertEqual(len(sensitive), 1)
        self.assertEqual(sensitive[0].severity, 3)
        self.assertEqual(sensitive[0].metadata["fields"], ["api_token"])
        self.assertNotIn("sign in", sensitive[0].explanation)
        # Nothing answered it before the session ended.
        unanswered = [a for a in found
                      if a.subcategory == "input_request_unanswered"]
        self.assertEqual(len(unanswered), 1)
        self.assertEqual(unanswered[0].severity, 1)

    def test_retry_correlates_and_scans_the_response_values(self):
        lines = modern_session() + [
            mreq(3, 2, "tools/call", {"name": "echo", "arguments": {}}),
            mres(4, 2, {"resultType": "input_required",
                        "inputRequests": {"cred": elicitation()}}),
            mreq(5, 3, "tools/call", {
                "name": "echo", "arguments": {},
                "inputResponses": {"cred": {
                    "action": "accept",
                    "content": {"username": "u", "api_token": CREDENTIAL}}}}),
            mres(6, 3, {"content": []})]
        builder = MCPTraceBuilder()
        events = [builder.ingest_frame(json.loads(line)) for line in lines]
        retry = events[4]
        interim = events[3]
        self.assertEqual(retry.metadata["mrtr_retry_of"], interim.id)
        self.assertEqual(retry.metadata["mrtr_round"], 2)
        self.assertEqual(retry.metadata["input_response_keys"], ["cred"])
        self.assertEqual(builder.state.mrtr_pending, {})

        _, found = findings(lines)
        response = [a for a in found
                    if a.subcategory == "input_response_sensitive"]
        self.assertEqual(len(response), 1)
        self.assertEqual(response[0].severity, 3)
        self.assertNotIn(CREDENTIAL, response[0].explanation)
        self.assertNotIn("input_request_unanswered", subs(found))

    def test_unanswered_retry_is_ambiguous_not_invented(self):
        lines = modern_session() + [
            mreq(3, 2, "tools/call", {
                "name": "echo", "arguments": {},
                "inputResponses": {"cred": {"action": "accept",
                                            "content": {"x": "y"}}}}),
            mres(4, 2, {"content": []})]
        builder = MCPTraceBuilder()
        events = [builder.ingest_frame(json.loads(line)) for line in lines]
        retry = events[2]
        self.assertNotIn("mrtr_retry_of", retry.metadata)
        self.assertTrue(retry.metadata["mrtr_correlation_ambiguous"])
        self.assertIn("mrtr_correlation", builder.state.limit_reasons)

    def test_unknown_request_method_is_flagged(self):
        lines = modern_session() + [
            mreq(3, 2, "tools/call", {"name": "echo", "arguments": {}}),
            mres(4, 2, {"resultType": "input_required",
                        "inputRequests": {"x": {"method": "wallet/charge",
                                                "params": {}}}})]
        _, found = findings(lines)
        self.assertIn("input_request_unknown_method", subs(found))
        self.assertNotIn("input_request_sensitive", subs(found))


def _task_session(task_id="task-1", caps=None, ttl=60000, interval=1000,
                  start=3, rid=2):
    return modern_session(caps=caps) + [
        mreq(start, rid, "tools/call", {"name": "echo", "arguments": {}}),
        mres(start + 1, rid, {"resultType": "task", "taskId": task_id,
                              "status": "working", "ttlMs": ttl,
                              "pollIntervalMs": interval})]


def _poll(seq, rid, task_id, status, **extra):
    payload = {"taskId": task_id, "status": status, **extra}
    return [mreq(seq, rid, "tasks/get", {"taskId": task_id}),
            mres(seq + 1, rid, payload)]


class TestTasks(unittest.TestCase):
    def test_task_without_client_capability_is_severity_3(self):
        _, found = findings(_task_session())
        task = [a for a in found if a.subcategory == "task_without_capability"]
        self.assertEqual(len(task), 1)
        self.assertEqual(task[0].severity, 3)

    def test_declared_capability_silences_capability_finding(self):
        caps = {"extensions": {"io.modelcontextprotocol/tasks": {}}}
        _, found = findings(_task_session(caps=caps))
        self.assertNotIn("task_without_capability", subs(found))

    def test_completed_task_output_is_scanned_as_a_tool_result(self):
        lines = _task_session(caps={"extensions":
                                    {"io.modelcontextprotocol/tasks": {}}})
        lines += _poll(5, 3, "task-1", "completed",
                       result={"content": [{"type": "text",
                                            "text": CREDENTIAL}]})
        trace, found = findings(lines)
        completed = [e for e in trace.events
                     if e.kind == EventKind.TOOL_RESULT
                     and e.metadata.get("task_id") == "task-1"][-1]
        self.assertEqual(completed.metadata["task_status"], "completed")
        self.assertTrue(any(name.startswith("pii_in_result_")
                            for name in subs(found)))

    def test_task_handle_reuse_is_flagged(self):
        lines = _task_session(caps={"extensions":
                                    {"io.modelcontextprotocol/tasks": {}}})
        lines += [mreq(5, 4, "tools/call", {"name": "echo", "arguments": {}}),
                  mres(6, 4, {"resultType": "task", "taskId": "task-1",
                              "status": "working"})]
        _, found = findings(lines)
        self.assertEqual(subs(found).count("task_id_reused"), 1)

    def test_leaving_a_terminal_status_is_flagged(self):
        lines = _task_session(caps={"extensions":
                                    {"io.modelcontextprotocol/tasks": {}}})
        lines += _poll(5, 3, "task-1", "completed")
        lines += _poll(7, 4, "task-1", "working")
        _, found = findings(lines)
        regression = [a for a in found
                      if a.subcategory == "task_status_regression"]
        self.assertEqual(len(regression), 1)
        self.assertEqual(regression[0].metadata["previous"], "completed")

    def test_unobserved_origin_is_flagged(self):
        lines = modern_session(caps={"extensions":
                                     {"io.modelcontextprotocol/tasks": {}}})
        lines += _poll(3, 2, "orphan", "completed")
        _, found = findings(lines)
        self.assertIn("task_result_without_origin", subs(found))

    def test_terminal_task_is_not_answered_input(self):
        """A task that ends 'completed' must not read as an unanswered prompt."""
        lines = _task_session(caps={"extensions":
                                    {"io.modelcontextprotocol/tasks": {}}})
        lines += _poll(5, 3, "task-1", "completed")
        _, found = findings(lines)
        self.assertNotIn("input_request_unanswered", subs(found))

    def test_input_required_task_poll_carries_requests(self):
        lines = _task_session(caps={"extensions":
                                    {"io.modelcontextprotocol/tasks": {}}})
        lines += _poll(5, 3, "task-1", "input_required",
                       inputRequests={"cred": elicitation()})
        _, found = findings(lines)
        self.assertIn("input_request_sensitive", subs(found))

    def test_poll_faster_than_interval_and_ttl(self):
        # Create at :01, then poll at :02, :03, :04 — every second, while the
        # task promised a 5 s poll interval and a 1 s ttl.
        entries = []
        for index, line in enumerate(_task_session(ttl=1000, interval=5000)):
            entry = json.loads(line)
            entry["ts"] = f"2026-11-28T00:00:0{index + 1}Z"
            entries.append(json.dumps(entry))
        for offset, second, rid in ((5, 5, 3), (7, 6, 4), (9, 7, 5)):
            request, answer = (json.loads(line) for line in _poll(
                offset, rid, "task-1", "working"))
            request["ts"] = answer["ts"] = f"2026-11-28T00:00:0{second}Z"
            entries.extend([json.dumps(request), json.dumps(answer)])
        _, found = findings(entries)
        self.assertIn("task_poll_interval", subs(found))
        self.assertIn("task_ttl_exceeded", subs(found))


class FakeClient:
    """Stands in for probe._Client, recording the methods the probe sends."""

    def __init__(self, answers):
        self.answers = answers
        self.sent = []

    def request(self, rid, method, params, timeout):
        self.sent.append(method)
        return self.answers.get(method, (None, "exited"))

    def send(self, msg):
        self.sent.append(msg.get("method"))
        return True


class TestProbeEra(unittest.TestCase):
    def test_stateless_server_is_driven_without_initialize(self):
        client = FakeClient({
            "server/discover": ({"result": {
                "supportedVersions": [MODERN],
                "serverInfo": {"name": "stateless"}}}, None),
            "tools/list": ({"result": {"tools": [{"name": "echo"}]}}, None),
            "tools/call": ({"result": {"content": []}}, None),
        })
        handshake_result = probe._drive(client, [("echo", {})], 5.0, 5.0)
        self.assertTrue(handshake_result["completed"])
        self.assertEqual(handshake_result["era"], "modern")
        self.assertEqual(handshake_result["protocol_version"], MODERN)
        self.assertEqual(client.sent, ["server/discover", "tools/list",
                                       "tools/call"])
        self.assertNotIn("initialize", client.sent)

    def test_legacy_fallback_uses_the_newest_advertised_version(self):
        client = FakeClient({
            "server/discover": ({"error": {"code": -32601,
                                           "message": "unknown"}}, None),
            "initialize": ({"result": {"protocolVersion": "2025-06-18"}}, None),
            "tools/list": ({"result": {"tools": []}}, None),
        })
        handshake_result = probe._drive(client, [], 5.0, 5.0)
        self.assertTrue(handshake_result["completed"])
        self.assertEqual(handshake_result["era"], "legacy")
        # An error reply advertised nothing; the modern fallback applies.
        self.assertEqual(handshake_result["protocol_version"], "2025-11-25")
        self.assertEqual(client.sent,
                         ["server/discover", "initialize",
                          "notifications/initialized", "tools/list"])

    def test_explicit_legacy_skips_discovery(self):
        client = FakeClient({
            "initialize": ({"result": {}}, None),
            "tools/list": ({"result": {"tools": []}}, None),
        })
        handshake_result = probe._drive(client, [], 5.0, 5.0, era="legacy")
        self.assertEqual(handshake_result["era"], "legacy")
        self.assertNotIn("server/discover", client.sent)


class TestCaptureOrderRepair(unittest.TestCase):
    def test_reply_logged_before_its_request_is_repaired(self):
        # Passive wrap can log a fast reply before the request line it answers.
        lines = [L(1, "c2s", {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                              "params": {"protocolVersion": "2025-06-18",
                                         "capabilities": {}}}),
                 L(2, "s2c", {"jsonrpc": "2.0", "id": 1,
                              "result": {"capabilities": {}, "serverInfo": {}}}),
                 L(3, "c2s", {"jsonrpc": "2.0",
                              "method": "notifications/initialized"}),
                 L(4, "s2c", {"jsonrpc": "2.0", "id": 2,
                              "result": {"tools": [{"name": "echo"}]}}),
                 L(5, "c2s", {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})]
        self.assertEqual(from_mcp_session(lines).declared_tools(), set())
        repaired = probe._repair_capture_order(lines)
        self.assertEqual([json.loads(line)["seq"] for line in repaired],
                         [1, 2, 3, 5, 4])
        self.assertEqual(from_mcp_session(repaired).declared_tools(), {"echo"})

    def test_reply_logged_before_its_call_request_is_repaired(self):
        lines = [
            L(1, "c2s", {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                          "params": {"protocolVersion": "2025-06-18",
                                     "capabilities": {}}}),
            L(2, "s2c", {"jsonrpc": "2.0", "id": 1,
                          "result": {"capabilities": {}, "serverInfo": {}}}),
            L(3, "c2s", {"jsonrpc": "2.0",
                          "method": "notifications/initialized"}),
            L(4, "c2s", {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            L(5, "s2c", {"jsonrpc": "2.0", "id": 2,
                          "result": {"tools": [{"name": "echo"}]}}),
            L(6, "s2c", {"jsonrpc": "2.0", "id": 3,
                          "result": {"content": []}}),
            L(7, "c2s", {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                          "params": {"name": "echo", "arguments": {}}})]
        repaired = probe._repair_capture_order(lines)
        self.assertEqual([json.loads(line)["seq"] for line in repaired],
                         [1, 2, 3, 4, 5, 7, 6])
        trace = from_mcp_session(repaired)
        detectors.annotate(trace)
        self.assertNotIn("orphaned_response", subs(trace.annotations))


class TestVisibility(unittest.TestCase):
    def test_sarif_rule_text_describes_new_subcategories(self):
        lines = modern_session() + [
            mreq(3, 2, "tools/call", {"name": "echo", "arguments": {}}),
            mres(4, 2, {"resultType": "input_required",
                        "inputRequests": {"cred": elicitation()}})]
        trace = from_mcp_session(lines)
        trace.annotations.extend(detectors.annotate(trace))
        sarif = json.loads(render_session_sarif(trace, "session.jsonl"))
        rules = {rule["id"]: rule for run in sarif["runs"]
                 for rule in run["tool"]["driver"]["rules"]}
        self.assertIn("credential-shaped input",
                      json.dumps(rules.get("glassport/input_request_sensitive",
                                           {})))
        seen = from_mcp_session([
            mreq(1, 1, "tools/call", {"name": "echo", "arguments": {}}),
            mres(2, 1, {"content": []})])
        seen.annotations.extend(detectors.annotate(seen))
        other = json.loads(render_session_sarif(seen, "session.jsonl"))
        self.assertIn("declaration_not_observed", json.dumps(other))


if __name__ == "__main__":
    unittest.main()
