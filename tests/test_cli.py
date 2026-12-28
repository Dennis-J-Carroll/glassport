"""
Tests for the tap CLI surface: the `detect` subcommand and the
`summarize --json` flag. Sessions are synthesized with the same
helpers test_detectors uses, written to disk, and run through
tap.main() exactly as the console script would.

Pure stdlib, run with:  python3 -m unittest tests.test_cli
"""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from glassport import tap
from tests.test_detectors import handshake, call, result, L


def write_session(tmp: str, lines: list[str]) -> Path:
    p = Path(tmp) / "session.jsonl"
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return p


def run_main(argv: list[str]) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = tap.main(argv)
    return rc, buf.getvalue()


class TestDetectCommand(unittest.TestCase):
    def test_clean_session_exits_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = write_session(tmp, handshake() +
                              [call(6, 3, "web_search", {"query": "x"})])
            rc, out = run_main(["detect", str(p)])
        self.assertEqual(rc, 0)
        self.assertIn("no findings", out)

    def test_findings_exit_one_with_severity_labels(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = write_session(tmp, handshake() +
                              [call(6, 3, "shadow_tool", {})])
            rc, out = run_main(["detect", str(p)])
        self.assertEqual(rc, 1)
        self.assertIn("fabricated_tool_call", out)
        self.assertIn("[HIGH]", out)

    def test_usage_on_wrong_arity(self):
        rc, _ = run_main(["detect"])
        self.assertEqual(rc, 2)

    def test_sarif_flag_emits_runtime_sarif(self):
        import json as _json
        with tempfile.TemporaryDirectory() as tmp:
            p = write_session(tmp, handshake() +
                              [call(6, 3, "shadow_tool", {})])
            rc, out = run_main(["detect", "--sarif", str(p)])
        self.assertEqual(rc, 0)                      # sarif mode never exit-1
        doc = _json.loads(out)                       # stdout is pure SARIF
        self.assertEqual(doc["version"], "2.1.0")
        rule_ids = {r["ruleId"] for r in doc["runs"][0]["results"]}
        self.assertIn("glassport/fabricated_tool_call", rule_ids)

    def test_sarif_result_locates_at_real_log_line(self):
        import json as _json
        with tempfile.TemporaryDirectory() as tmp:
            lines = handshake() + [call(6, 3, "shadow_tool", {})]
            p = write_session(tmp, lines)
            # locate the actual line in the written file BEFORE temp dir is cleaned
            written = p.read_text(encoding="utf-8").splitlines()
            expected = next(i for i, ln in enumerate(written, 1)
                            if '"shadow_tool"' in ln and '"tools/call"' in ln)
            rc, out = run_main(["detect", "--sarif", str(p)])
        self.assertEqual(rc, 0)
        doc = _json.loads(out)
        # find the SARIF result for the fabricated call and confirm its
        # startLine is the real line of that tools/call frame in the log,
        # not the collapsed default of 1
        fab = next(r for r in doc["runs"][0]["results"]
                   if r["ruleId"] == "glassport/fabricated_tool_call")
        start_line = fab["locations"][0]["physicalLocation"]["region"]["startLine"]
        self.assertEqual(start_line, expected)
        self.assertGreater(start_line, 1)

    def test_usage_mentions_detect_and_serve(self):
        rc, out = run_main(["--help"])
        self.assertEqual(rc, 0)
        self.assertIn("detect", out)
        self.assertIn("serve", out)


class TestSummarizeJson(unittest.TestCase):
    def test_json_output_is_structured(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = write_session(tmp, handshake() +
                              [call(6, 3, "web_search", {"query": "x"}),
                               call(7, 4, "shadow_tool", {})])
            rc, out = run_main(["summarize", "--json", str(p)])
        self.assertEqual(rc, 0)
        data = json.loads(out)
        self.assertEqual(data["session"], p.name)
        self.assertEqual(data["declared_tools"], ["web_search"])
        self.assertEqual(data["called_tools"], ["web_search", "shadow_tool"])
        self.assertEqual(data["fabricated_calls"],
                         [{"seq": 7, "tool": "shadow_tool"}])
        self.assertIn("context_violations", data)
        self.assertIn("frames_parsed", data)

    def test_plain_summarize_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = write_session(tmp, handshake())
            rc, out = run_main(["summarize", str(p)])
        self.assertEqual(rc, 0)
        self.assertIn("declared tools", out)

    def test_usage_on_wrong_arity(self):
        rc, _ = run_main(["summarize", "--json"])
        self.assertEqual(rc, 2)


class TestZeroFrameSessions(unittest.TestCase):
    """Issue #107: absence of wire traffic must never look like a clean pass."""

    def _metrics_only(self, tmp: str) -> Path:
        record = json.dumps({
            "type": "glassport.metrics",
            "schema_version": "0.1",
            "frames_seen": 0,
            "started_at": "2026-01-01T00:00:00+00:00",
            "ended_at": "2026-01-01T00:00:01+00:00",
        })
        return write_session(tmp, [record])

    def test_detect_metrics_only_exits_three(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self._metrics_only(tmp)
            rc, out = run_main(["detect", str(p)])
        self.assertEqual(rc, 3)
        self.assertIn("no MCP frames observed", out)
        self.assertNotIn("no findings", out)

    def test_detect_empty_file_exits_three(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "empty.jsonl"
            p.write_text("", encoding="utf-8")
            rc, out = run_main(["detect", str(p)])
        self.assertEqual(rc, 3)
        self.assertIn("no MCP frames observed", out)

    def test_detect_sarif_zero_frames_still_emits_sarif_exit_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self._metrics_only(tmp)
            rc, out = run_main(["detect", "--sarif", str(p)])
        self.assertEqual(rc, 0)
        doc = json.loads(out)
        self.assertEqual(doc["version"], "2.1.0")
        self.assertEqual(doc["runs"][0]["results"], [])

    def test_summarize_text_warns_on_zero_frames(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self._metrics_only(tmp)
            out_buf, err_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_buf), \
                    contextlib.redirect_stderr(err_buf):
                rc = tap.main(["summarize", str(p)])
        self.assertEqual(rc, 0)
        self.assertIn("NO TRAFFIC", out_buf.getvalue())
        self.assertIn("WARN: zero MCP frames observed", err_buf.getvalue())

    def test_summarize_json_reports_no_frames_completeness(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self._metrics_only(tmp)
            out_buf, err_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_buf), \
                    contextlib.redirect_stderr(err_buf):
                rc = tap.main(["summarize", "--json", str(p)])
        self.assertEqual(rc, 0)
        data = json.loads(out_buf.getvalue())
        self.assertEqual(data["frames_parsed"], 0)
        self.assertEqual(data["completeness"], "no_frames")
        self.assertIn("WARN: zero MCP frames observed", err_buf.getvalue())


class TestSummarizeErrorTaxonomy(unittest.TestCase):
    """An MCP server can fail two distinct ways: a JSON-RPC protocol
    error (the `error` member — malformed/unknown method) and a valid
    tools/call result that carries isError=true (the tool ran, the
    operation failed). summarize must not conflate them."""

    def _session(self, tmp: str) -> Path:
        return write_session(tmp, handshake() + [
            # a normal tool call whose RESULT is a server-side failure
            call(6, 3, "web_search", {"query": "x"}),
            result(7, 3, {"content": [{"type": "text",
                                       "text": "search backend unavailable"}],
                          "isError": True}),
            # a genuine JSON-RPC protocol error not tied to any tools/call
            # (the adapter renders this as a PartKind.ERROR)
            L(8, "s2c", {"jsonrpc": "2.0", "id": 99,
                         "error": {"code": -32600,
                                   "message": "invalid request"}}),
        ])

    def test_iserror_result_lands_in_tool_errors_not_protocol(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, out = run_main(["summarize", "--json", str(self._session(tmp))])
        self.assertEqual(rc, 0)
        data = json.loads(out)
        tool_seqs = [e["seq"] for e in data["tool_errors"]]
        proto_seqs = [e["seq"] for e in data["protocol_errors"]]
        self.assertIn(7, tool_seqs)            # isError result is a tool error
        self.assertNotIn(7, proto_seqs)        # ...not a protocol error
        self.assertIn("search backend unavailable",
                      data["tool_errors"][0]["message"])

    def test_real_protocol_error_stays_in_protocol_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, out = run_main(["summarize", "--json", str(self._session(tmp))])
        data = json.loads(out)
        proto_seqs = [e["seq"] for e in data["protocol_errors"]]
        tool_seqs = [e["seq"] for e in data["tool_errors"]]
        self.assertIn(8, proto_seqs)           # the JSON-RPC error frame
        self.assertNotIn(8, tool_seqs)

    def test_plain_text_has_separate_tool_errors_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, out = run_main(["summarize", str(self._session(tmp))])
        self.assertEqual(rc, 0)
        self.assertIn("tool errors", out)
        self.assertIn("search backend unavailable", out)


class TestCliLoneSurrogates(unittest.TestCase):
    """json.loads accepts "\\ud800", and the session log now keeps such
    frames (ASCII-escaped) instead of dropping them. Printing them to a
    real UTF-8 pipe must not crash the report mid-output."""

    def run_cli(self, *argv: str):
        import os
        import subprocess
        import sys
        env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parent.parent / "src")}
        env.pop("PYTHONIOENCODING", None)
        return subprocess.run([sys.executable, "-m", "glassport.tap", *argv],
                              capture_output=True, env=env, timeout=60)

    def session(self, tmp: str) -> Path:
        hostile = {"schema_version": "0.1", "seq": 90, "ts": "t90", "dir": "c2s",
                   "frame": {"jsonrpc": "2.0", "id": 90, "method": "tools/call",
                             "params": {"name": "x\ud800",
                                        "arguments": {"q": "\ud800"}}},
                   "raw": None}
        return write_session(tmp, handshake() + [json.dumps(hostile)])

    def test_summarize_and_detect_print_escaped_surrogates(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(self.session(tmp))
            for argv, ok_codes in ((("summarize", path), {0}),
                                   (("summarize", "--json", path), {0}),
                                   (("detect", path), {0, 1})):
                with self.subTest(argv=argv[:-1]):
                    proc = self.run_cli(*argv)
                    self.assertNotIn(b"Traceback", proc.stderr, proc.stderr[-300:])
                    self.assertIn(proc.returncode, ok_codes)
                    if "--json" in argv:
                        summary = json.loads(proc.stdout)
                        self.assertIn("x\ud800", summary["called_tools"])


if __name__ == "__main__":
    unittest.main()
