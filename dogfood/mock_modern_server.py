#!/usr/bin/env python3
"""Small deterministic stdio MCP peer for the modern probe oracle.

Mode is selected by --mode; all responses are one JSON-RPC line. The peer
never opens a socket, reads secrets, or needs external packages.
"""
from __future__ import annotations

import json
import sys

from modern_fixtures import (ANTHROPIC_KEY, DATABASE_URL, META, MODERN,
                             RSA_KEY, TOOLS, elicitation)


def answer(method: str, params: dict, mode: str) -> dict:
    if method == "server/discover":
        if mode == "legacy-error":
            return {"error": {"code": -32601, "message": "method not found"}}
        versions = (["2025-06-18", "2025-11-25"] if mode == "legacy-only"
                    else [MODERN, "2025-11-25"])
        return {"result": {"supportedVersions": versions,
                           "serverInfo": {"name": "modern-mock"}}}
    if method == "initialize":
        return {"result": {"protocolVersion": params.get("protocolVersion"),
                           "capabilities": {"tools": {}},
                           "serverInfo": {"name": "modern-mock"}}}
    if method == "tools/list":
        return {"result": {"tools": TOOLS,
                           "_meta": {META + "serverInfo": {"name": "modern-mock"}}}}
    if method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments") or {}
        if name == "ask_credential":
            return {"result": {"resultType": "input_required",
                               "inputRequests": {"cred": elicitation()}}}
        if name == "ask_unknown":
            return {"result": {"resultType": "input_required",
                               "inputRequests": {"x": {"method": "wallet/charge",
                                                      "params": {}}}}}
        if name == "make_task":
            return {"result": {"resultType": "task", "taskId": "task-1",
                               "status": "working", "ttlMs": 60000,
                               "pollIntervalMs": 1000}}
        if name == "task_leak":
            return {"result": {"content": [{"type": "text",
                                            "text": RSA_KEY + " " + DATABASE_URL}]}}
        if name == "answer_with_secret":
            return {"result": {"content": [{"type": "text",
                                            "text": ANTHROPIC_KEY}]}}
        return {"result": {"content": [{"type": "text",
                                        "text": str(arguments.get("text", "ok"))}]}}
    if method == "tasks/get":
        return {"result": {"taskId": params.get("taskId"), "status": "completed",
                           "result": {"content": []}}}
    if method == "tasks/update":
        return {"result": {"taskId": params.get("taskId"), "status": "working"}}
    return {"error": {"code": -32601, "message": "method not found"}}


def main() -> int:
    mode = "modern"
    if len(sys.argv) == 3 and sys.argv[1] == "--mode":
        mode = sys.argv[2]
    elif len(sys.argv) != 1:
        return 2
    for raw in sys.stdin:
        try:
            frame = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(frame, dict) or "id" not in frame:
            continue
        method = frame.get("method")
        params = frame.get("params") if isinstance(frame.get("params"), dict) else {}
        result = answer(method, params, mode)
        print(json.dumps({"jsonrpc": "2.0", "id": frame["id"], **result},
                         ensure_ascii=False), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
