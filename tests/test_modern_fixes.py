"""Regressions for explicit modern negotiation and bounded MRTR correlation."""
import json
import unittest

from glassport import probe
from glassport.adapters.mcp_session import MCPTraceBuilder
from tests.test_detectors import handshake
from tests.test_modern_protocol import (FakeClient, META, MODERN, elicitation,
                                        findings, modern_session, mreq, mres)


def _interim(seq, rid, key="cred"):
    return mres(seq, rid, {"resultType": "input_required",
                           "inputRequests": {key: elicitation()}})


class TestExplicitModernProbe(unittest.TestCase):
    def test_legacy_only_advertisement_stops_at_discovery(self):
        client = FakeClient({"server/discover": ({"result": {
            "supportedVersions": ["2025-06-18", "2025-11-25"]}}, None)})
        result = probe._drive(client, [], 5.0, 5.0, era="modern")
        self.assertFalse(result["completed"])
        self.assertEqual(result["failed_at"], "discover")
        self.assertEqual(result["reason"], "modern_version_not_advertised")
        self.assertEqual(client.sent, ["server/discover"])

    def test_missing_advertisement_cannot_establish_explicit_modern(self):
        client = FakeClient({"server/discover": ({"result": {}}, None)})
        result = probe._drive(client, [], 5.0, 5.0, era="modern")
        self.assertEqual(result["failed_at"], "discover")
        self.assertEqual(client.sent, ["server/discover"])


class TestMRTRRoundCorrelation(unittest.TestCase):
    def test_fourth_interim_result_reports_loop(self):
        lines = modern_session(caps={"elicitation": {}})
        for round_no in range(4):
            seq = 3 + 2 * round_no
            params = {"name": "echo", "arguments": {}}
            if round_no:
                params["inputResponses"] = {"cred": {"action": "decline"}}
            lines += [mreq(seq, round_no + 2, "tools/call", params,
                           caps={"elicitation": {}}),
                      _interim(seq + 1, round_no + 2)]
        trace, found = findings(lines)
        self.assertEqual([trace.events[i].metadata["mrtr_round"]
                          for i in (3, 5, 7, 9)], [1, 2, 3, 4])
        self.assertEqual([(a.severity, a.metadata["seq"], a.metadata["round"])
                          for a in found if a.subcategory == "mrtr_loop"],
                         [(2, 10, 4)])

    def test_interleaved_same_tool_matches_only_unique_key(self):
        lines = modern_session() + [
            mreq(3, 2, "tools/call", {"name": "echo", "arguments": {}}),
            mreq(4, 3, "tools/call", {"name": "echo", "arguments": {}}),
            _interim(5, 2, "first"), _interim(6, 3, "second"),
            mreq(7, 4, "tools/call", {"name": "echo", "arguments": {},
                                     "inputResponses": {"first": {"action": "decline"}}}),
            _interim(8, 4, "first-again")]
        builder = MCPTraceBuilder()
        events = [builder.ingest_frame(json.loads(line)) for line in lines]
        self.assertEqual(events[6].metadata["mrtr_retry_of"], events[4].id)
        self.assertEqual(events[7].metadata["mrtr_round"], 2)
        self.assertIn(events[5].id, builder.state.mrtr_pending)

    def test_duplicate_keys_are_ambiguous(self):
        lines = modern_session() + [
            mreq(3, 2, "tools/call", {"name": "echo", "arguments": {}}),
            mreq(4, 3, "tools/call", {"name": "echo", "arguments": {}}),
            _interim(5, 2), _interim(6, 3),
            mreq(7, 4, "tools/call", {"name": "echo", "arguments": {},
                                     "inputResponses": {"cred": {"action": "decline"}}})]
        builder = MCPTraceBuilder()
        events = [builder.ingest_frame(json.loads(line)) for line in lines]
        self.assertNotIn("mrtr_retry_of", events[6].metadata)
        self.assertTrue(events[6].metadata["mrtr_correlation_ambiguous"])
        self.assertEqual(len(builder.state.mrtr_pending), 2)

    def test_gate_admission_controls_interim_retirement(self):
        prefix = modern_session() + [
            mreq(3, 2, "tools/call", {"name": "echo", "arguments": {}}),
            _interim(4, 2)]
        retry = mreq(5, 3, "tools/call", {"name": "echo", "arguments": {},
                                        "inputResponses": {"cred": {"action": "decline"}}})
        for admitted in (False, True):
            builder = MCPTraceBuilder()
            events = [builder.ingest_frame(json.loads(line)) for line in prefix]
            event = builder.ingest_frame(json.loads(retry), defer_correlation=True)
            self.assertIn(events[3].id, builder.state.mrtr_pending)
            self.assertNotIn("mrtr_retry_of", event.metadata)
            if admitted:
                self.assertTrue(builder.commit_correlation())
                self.assertEqual(event.metadata["mrtr_retry_of"], events[3].id)
                self.assertNotIn(events[3].id, builder.state.mrtr_pending)
            else:
                self.assertTrue(builder.discard_correlation())
                self.assertNotIn("mrtr_retry_of", event.metadata)
                self.assertIn(events[3].id, builder.state.mrtr_pending)


class TestVersionConsistency(unittest.TestCase):
    def test_legacy_can_promote_to_modern_without_conflict(self):
        lines = handshake() + [
            mreq(6, 3, "tools/call", {"name": "web_search", "arguments": {}}),
            mres(7, 3, {"content": []})]
        builder = MCPTraceBuilder()
        for line in lines:
            builder.ingest_frame(json.loads(line))
        self.assertEqual((builder.state.protocol_era, builder.state.protocol_version),
                         ("modern", MODERN))
        _, found = findings(lines)
        self.assertFalse(any(a.subcategory == "protocol_version_conflict"
                             for a in found))

    def test_conflicting_request_reports_but_cannot_demote_modern(self):
        lines = modern_session()
        request = json.loads(mreq(3, 2, "tools/call",
                                  {"name": "echo", "arguments": {}}))
        request["frame"]["params"]["_meta"][META + "protocolVersion"] = "2025-11-25"
        lines += [json.dumps(request), mres(4, 2, {"content": []})]
        trace, found = findings(lines)
        builder = MCPTraceBuilder()
        for line in lines:
            builder.ingest_frame(json.loads(line))
        self.assertEqual((builder.state.protocol_era, builder.state.protocol_version),
                         ("modern", MODERN))
        self.assertEqual([(a.severity, a.metadata["seq"])
                          for a in found if a.subcategory == "protocol_version_conflict"],
                         [(2, 3)])

    def test_discovery_advertisement_does_not_change_claimed_version(self):
        lines = [mreq(1, 1, "server/discover"),
                 mres(2, 1, {"supportedVersions": [MODERN, "2025-11-25"]})]
        builder = MCPTraceBuilder()
        for line in lines:
            builder.ingest_frame(json.loads(line))
        self.assertEqual(builder.state.server_supported_versions,
                         [MODERN, "2025-11-25"])
        self.assertEqual((builder.state.protocol_era, builder.state.protocol_version),
                         ("modern", MODERN))
        _, found = findings(lines)
        self.assertFalse(any(a.subcategory == "protocol_version_conflict"
                             for a in found))


if __name__ == "__main__":
    unittest.main()
