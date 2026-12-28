"""Tests for MCP 2026-07-28 gate enforcement rules:
1. Mcp-Name == taskId header/body agreement on tasks/get, tasks/update, tasks/cancel.
2. Opt-in blocking of credential-shaped inputResponses (HTTP gate + replay + stdio Gate).

Pure stdlib, run with:  python3 -m unittest tests.test_modern_gate_rules
"""
from __future__ import annotations

import json
import threading
import unittest
from unittest import mock

from glassport import bundle, decision_journal as dj, decision_replay, policy, tap
from glassport.adapters.mcp_http import run_http_tap
from glassport.http_sessions import HTTPObserver
from glassport.interaction_trace import Annotation, AnnotationKind
from tests.test_http_modern_admission import MODERN, META_KEY, ModernCase, b64


SYNTHETIC_KEY = "sk-ant-api03-" + "A" * 40 + "1234567890"


class TestPolicySensitiveInputResponses(unittest.TestCase):
    def _ann(self, *, severity=3, kind=AnnotationKind.DIVERGENCE,
             sub="input_response_sensitive"):
        return Annotation(
            id="a1", event_id="ev1", kind=kind,
            subcategory=sub, severity=severity,
            explanation="sensitive input response",
        )

    def test_default_policy_warns_not_blocks(self):
        d = policy.decide("ev1", [self._ann()], block_fabricated=True)
        self.assertEqual(d.action, policy.Action.WARN)
        self.assertEqual(d.reason, "observed_findings")

    def test_opt_in_blocks_severity_3_sensitive_input_response(self):
        d = policy.decide("ev1", [self._ann()],
                          block_sensitive_input_responses=True)
        self.assertEqual(d.action, policy.Action.BLOCK)
        self.assertEqual(d.reason, "sensitive_input_response")

    def test_opt_in_ignores_lower_severity_or_other_subcategories(self):
        for ann in (
            self._ann(severity=2),
            self._ann(sub="pii_in_args"),
            self._ann(kind=AnnotationKind.INFO),
        ):
            d = policy.decide("ev1", [ann], block_sensitive_input_responses=True)
            self.assertNotEqual(d.action, policy.Action.BLOCK)

    def test_option_requires_boolean(self):
        with self.assertRaises(ValueError):
            policy.decide("ev1", [], block_sensitive_input_responses="yes")  # type: ignore[arg-type]


class TestModernTaskIdAdmission(ModernCase):
    """HTTP modern gate enforces Mcp-Name == taskId for tasks/get, tasks/update, tasks/cancel."""

    def setUp(self):
        super().setUp()
        self.proxy()

    def _task_frame(self, method: str, task_id="task-42", rid=10, extra=None):
        params = {"taskId": task_id, "_meta": {
            META_KEY: MODERN,
            "io.modelcontextprotocol/clientCapabilities": {},
        }}
        if extra:
            params.update(extra)
        return {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}

    def test_matching_task_id_forwards_for_all_task_methods(self):
        for method in ("tasks/get", "tasks/update", "tasks/cancel"):
            with self.subTest(method=method):
                status, _, reached = self.send(
                    self._task_frame(method, "task-42"),
                    self.headers(method=method, name="task-42"),
                )
                self.assertEqual((status, reached), (200, 1))

    def test_mismatched_or_missing_task_id_refused_without_upstream(self):
        for method in ("tasks/get", "tasks/update", "tasks/cancel"):
            with self.subTest(method=method, case="mismatch"):
                self.assert_refused(
                    self._task_frame(method, "task-real"),
                    self.headers(method=method, name="task-other"),
                    -32020,
                )
            with self.subTest(method=method, case="missing_header"):
                self.assert_refused(
                    self._task_frame(method, "task-real"),
                    self.headers(method=method, name=None),
                    -32020,
                )
            with self.subTest(method=method, case="base64_match"):
                status, _, reached = self.send(
                    self._task_frame(method, "task-real"),
                    self.headers(method=method, name=b64("task-real")),
                )
                self.assertEqual((status, reached), (200, 1))
            with self.subTest(method=method, case="non_string_task_id"):
                self.assert_refused(
                    self._task_frame(method, 42),
                    self.headers(method=method, name="42"),
                    -32020,
                )


class TestHttpSensitiveInputResponsesGate(ModernCase):
    """Opt-in HTTP gate blocking of credential-shaped inputResponses + replay/bundle parity."""

    def _start_proxy(self, *, block_ir: bool):
        remote = self.upstream()
        self.observer = HTTPObserver(self.root / "wire", public_surface=True)
        self.journal = dj.DecisionJournal(
            self.root / "decisions", self.observer, mode=dj.MODE_GATE,
            block_sensitive_input_responses=block_ir,
        )
        ready, box = threading.Event(), []
        threading.Thread(
            target=run_http_tap, args=(remote, self.root / "wire"),
            kwargs={"ready": ready, "server_box": box, "observer": self.observer,
                    "journal": self.journal, "endpoint_era": "auto"},
            daemon=True,
        ).start()
        self.assertTrue(ready.wait(5))
        self.addCleanup(self.journal.close)
        self.addCleanup(self.observer.close)
        self.addCleanup(box[0].shutdown)
        self.url = f"http://127.0.0.1:{box[0].server_address[1]}/mcp"

    def _tasks_update(self, value: str, rid: int = 11):
        frame = {
            "jsonrpc": "2.0", "id": rid, "method": "tasks/update",
            "params": {
                "taskId": "task-1",
                "inputResponses": {"api_token": value},
                "_meta": {META_KEY: MODERN,
                          "io.modelcontextprotocol/clientCapabilities": {}},
            },
        }
        headers = self.headers(method="tasks/update", name="task-1")
        return frame, headers

    def _tools_call_retry(self, value: str, rid: int = 12):
        frame = {
            "jsonrpc": "2.0", "id": rid, "method": "tools/call",
            "params": {
                "name": "search", "arguments": {},
                "inputResponses": {"api_token": value},
                "_meta": {META_KEY: MODERN,
                          "io.modelcontextprotocol/clientCapabilities": {}},
            },
        }
        headers = self.headers(method="tools/call", name="search")
        return frame, headers

    def test_default_http_gate_forwards_sensitive_input_responses(self):
        self._start_proxy(block_ir=False)
        frame, headers = self._tasks_update(SYNTHETIC_KEY)
        status, _, reached = self.send(frame, headers)
        self.assertEqual((status, reached), (200, 1))

    def test_opt_in_http_gate_blocks_tasks_update_and_tools_call_and_replays_cleanly(self):
        self._start_proxy(block_ir=True)

        # Benign value forwards
        ok_frame, ok_headers = self._tasks_update("plain-non-secret-value", rid=10)
        status, _, reached = self.send(ok_frame, ok_headers)
        self.assertEqual((status, reached), (200, 1))

        # Credential in tasks/update inputResponses is blocked before upstream
        bad_task, bad_task_h = self._tasks_update(SYNTHETIC_KEY, rid=11)
        status, body, reached = self.send(bad_task, bad_task_h)
        self.assertEqual((status, reached), (200, 0))
        payload = json.loads(body)
        self.assertEqual(payload["id"], 11)
        self.assertEqual(payload["error"]["code"], -32000)
        self.assertEqual(payload["error"]["data"]["glassport"], "http_gate_blocked")
        self.assertEqual(payload["error"]["data"]["reason"], "sensitive_input_response")
        self.assertNotIn(SYNTHETIC_KEY[:12], body.decode("utf-8"))

        # Credential in tools/call inputResponses is blocked before upstream
        bad_call, bad_call_h = self._tools_call_retry(SYNTHETIC_KEY, rid=12)
        status, body, reached = self.send(bad_call, bad_call_h)
        self.assertEqual((status, reached), (200, 0))
        payload = json.loads(body)
        self.assertEqual(payload["id"], 12)
        self.assertEqual(payload["error"]["data"]["reason"], "sensitive_input_response")

        # Close and verify full replay + bundle verification pass with exit 0
        self.observer.close()
        self.journal.close()
        wire_files = sorted((self.root / "wire").glob("*.jsonl"))
        journal_files = sorted((self.root / "decisions").glob("*.jsonl"))
        self.assertEqual(len(wire_files), 1)
        self.assertEqual(len(journal_files), 1)
        rep = decision_replay.verify_journal(journal_files[0], wire_files[0])
        self.assertEqual(rep.status, decision_replay.STATUS_EQUIVALENT, rep)

        out = self.root / "bundle"
        bundle.build_bundle(wire_files, self.root / "decisions", None, out)
        verified = bundle.verify_bundle(out)
        self.assertEqual(bundle.verify_exit_code(verified), 0, verified)


class TestStdioAndCliSensitiveInputResponses(unittest.TestCase):
    def _update_line(self, value: str) -> bytes:
        return (json.dumps({
            "jsonrpc": "2.0", "id": 7, "method": "tasks/update",
            "params": {"taskId": "t-1", "inputResponses": {"tok": value}},
        }) + "\n").encode("utf-8")

    def test_stdio_gate_blocks_tasks_update_only_when_opted_in(self):
        default_gate = tap.Gate()
        action, resp, info = default_gate.check_c2s(self._update_line(SYNTHETIC_KEY))
        self.assertEqual((action, resp, info), ("forward", None, None))

        strict_ir_gate = tap.Gate(block_sensitive_input_responses=True)
        action, resp, info = strict_ir_gate.check_c2s(self._update_line("harmless"))
        self.assertEqual((action, resp, info), ("forward", None, None))

        action, resp, info = strict_ir_gate.check_c2s(self._update_line(SYNTHETIC_KEY))
        self.assertEqual(action, "block")
        self.assertIsNotNone(resp)
        self.assertEqual(info["reason"], "sensitive_input_response")
        body = json.loads(resp.decode("utf-8"))
        self.assertEqual(body["id"], 7)
        self.assertEqual(body["error"]["data"]["reason"], "sensitive_input_response")
        self.assertNotIn(SYNTHETIC_KEY[:12], resp.decode("utf-8"))

    def test_cli_flag_forwards_to_http_gate(self):
        captured = {}

        def fake(url, log_dir, **kw):
            captured["url"] = url
            captured.update(kw)
            return 0

        with mock.patch.object(tap, "_run_http_gate", fake):
            rc = tap.main([
                "gate", "--block-sensitive-input-responses",
                "--transport", "http", "--url", "http://127.0.0.1:9999/mcp",
            ])
        self.assertEqual(rc, 0)
        self.assertTrue(captured.get("block_sensitive_input_responses"))


if __name__ == "__main__":
    unittest.main()
