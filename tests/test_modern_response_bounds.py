"""Wire-level regression tests for bounded MRTR response scanning."""
import unittest

from glassport import detectors
from tests.test_modern_protocol import CREDENTIAL, findings, modern_session, mreq, mres


class TestInputResponseBounds(unittest.TestCase):
    def test_key_65_is_scanned_without_expanding_metadata(self):
        responses = {f"k-{i:02}": {"action": "decline"} for i in range(64)}
        responses["tail"] = {"action": "accept", "content": {"api_token": CREDENTIAL}}
        lines = modern_session() + [
            mreq(3, 2, "tools/call", {"name": "echo", "arguments": {},
                                    "inputResponses": responses}),
            mres(4, 2, {"content": []})]
        trace, found = findings(lines)
        self.assertEqual(len(trace.events[2].metadata["input_response_keys"]), 64)
        hits = [a for a in found if a.subcategory == "input_response_sensitive"]
        self.assertEqual([(a.severity, a.metadata["seq"], a.metadata["response_key"])
                          for a in hits], [(3, 3, "tail")])
        self.assertFalse(any(a.subcategory == "analysis_limit"
                             and a.metadata.get("reason") == "input_response_scan"
                             for a in found))
        self.assertNotIn(CREDENTIAL[:12], str([(a.explanation, a.metadata) for a in found]))

    def test_unscanned_tail_is_explicit_limit(self):
        responses = {"padding": "x" * (detectors.MAX_SCAN_BYTES + 100),
                     "tail": {"api_token": CREDENTIAL}}
        lines = modern_session() + [
            mreq(3, 2, "tools/call", {"name": "echo", "arguments": {},
                                    "inputResponses": responses}),
            mres(4, 2, {"content": []})]
        _, found = findings(lines)
        limits = [a for a in found if a.subcategory == "analysis_limit"
                  and a.metadata.get("reason") == "input_response_scan"]
        self.assertEqual([(a.severity, a.metadata["seq"]) for a in limits], [(1, 3)])
        self.assertNotIn("input_response_sensitive", [a.subcategory for a in found])

    def test_unicode_budget_counts_encoded_bytes(self):
        lines = modern_session() + [
            mreq(3, 2, "tools/call", {"name": "echo", "arguments": {},
                                    "inputResponses": {
                                        "padding": "é" * (detectors.MAX_SCAN_BYTES // 2 + 10)}}),
            mres(4, 2, {"content": []})]
        _, found = findings(lines)
        limits = [a for a in found if a.subcategory == "analysis_limit"
                  and a.metadata.get("reason") == "input_response_scan"]
        self.assertEqual(len(limits), 1)
        self.assertLessEqual(limits[0].metadata["scanned_bytes"],
                             detectors.MAX_SCAN_BYTES)

    def test_invalid_metadata_key_does_not_hide_response_value(self):
        lines = modern_session() + [
            mreq(3, 2, "tools/call", {"name": "echo", "arguments": {},
                                    "inputResponses": {"k" * 1025: CREDENTIAL}}),
            mres(4, 2, {"content": []})]
        trace, found = findings(lines)
        self.assertEqual(trace.events[2].metadata["input_response_keys"], [])
        self.assertIn("input_response_sensitive", [a.subcategory for a in found])


if __name__ == "__main__":
    unittest.main()
