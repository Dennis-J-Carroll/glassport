"""
glassport probe — one command from "server command" to "HTML report".

    glassport probe [--era auto|modern|legacy] [--call NAME JSON]...
                    [--log-dir DIR] [--timeout S]
                    [--startup-timeout S] [-o out.html] [--json] [--open]
                    -- <server command...>

`wrap` is passive: with no client attached nothing happens. `probe` is the
missing client. It launches the server behind the real tap (so the session
log is byte-for-byte what `wrap` would record). It negotiates the era first:
`server/discover` then a stateless `tools/list` on 2026-07-28, or the newest
advertised legacy version with initialize -> notifications/initialized ->
tools/list. It optionally exercises tools named with --call, then runs the
detectors and writes the report.

List-only by default: no tool runs unless you name it with --call.

A server that dies, errors, or hangs mid-handshake still gets a report —
the partial trace is the finding — but it is marked INCOMPLETE with the
stage it stopped at, and never reads as CLEAN. Exit codes:

    0  handshake complete, no findings
    1  handshake complete, detector findings
    2  usage error, or no session log to analyze
    3  handshake incomplete (takes priority over 1)
"""
from __future__ import annotations

import json
import os
import queue
import shutil
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

MODERN_VERSION = "2026-07-28"
LEGACY_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26")
PROTOCOL_VERSION = LEGACY_VERSIONS[0]
DISCOVER_TIMEOUT = 5.0
_BOOT = ("import sys; sys.path.insert(0, sys.argv.pop(1)); "
         "from glassport.tap import cli; cli()")
_STDERR_TAIL = 4096

USAGE = ("usage: glassport probe [--era auto|modern|legacy] "
         "[--call NAME JSON]... [--log-dir DIR] "
         "[--timeout S] [--startup-timeout S] [-o out.html] [--json] [--open] "
         "-- <server command...>")


@dataclass
class ProbeResult:
    cmd: list[str]
    handshake: dict[str, Any]
    log_path: Optional[Path]
    report_path: Optional[Path]
    declared_tools: list[str] = field(default_factory=list)
    called_tools: list[str] = field(default_factory=list)
    findings: int = 0
    max_severity: int = 0
    stderr_tail: str = ""
    exit_code: int = 2
    # terminal-hint inputs only; deliberately not part of to_json()
    tap_returncode: Optional[int] = None
    launch_proven: bool = False

    def to_json(self) -> dict:
        return {
            "cmd": self.cmd,
            "handshake": self.handshake,
            "log": str(self.log_path) if self.log_path else None,
            "report": str(self.report_path) if self.report_path else None,
            "declared": self.declared_tools,
            "called": self.called_tools,
            "findings": self.findings,
            "max_severity": self.max_severity,
            "stderr_tail": self.stderr_tail,
            "exit_code": self.exit_code,
        }


def _rpc(rid: Optional[int], method: str, params: Optional[dict] = None) -> dict:
    msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
    if rid is not None:
        msg["id"] = rid
    if params is not None:
        msg["params"] = params
    return msg


class _Client:
    """Line-oriented JSON-RPC client over the tap's stdio, with deadlines."""

    def __init__(self, proc: subprocess.Popen):
        self.proc = proc
        self.inbox: queue.Queue = queue.Queue()
        self.stderr: list[str] = []
        self.eof = False
        self._stdout_thread = threading.Thread(target=self._read_stdout,
                                               daemon=True)
        self._stdout_thread.start()
        self._stderr_thread = threading.Thread(target=self._read_stderr,
                                               daemon=True)
        self._stderr_thread.start()

    def _read_stdout(self) -> None:
        assert self.proc.stdout is not None
        try:
            for raw in self.proc.stdout:
                try:
                    self.inbox.put(json.loads(raw))
                except (json.JSONDecodeError, UnicodeDecodeError):
                    continue    # the tap logged it; the client just skips it
        except (OSError, ValueError):
            pass
        self.inbox.put(None)

    def _read_stderr(self) -> None:
        assert self.proc.stderr is not None
        try:
            for raw in self.proc.stderr:
                self.stderr.append(raw.decode("utf-8", "replace"))
        except (OSError, ValueError):
            pass

    def send(self, msg: dict) -> bool:
        try:
            assert self.proc.stdin is not None
            self.proc.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
            self.proc.stdin.flush()
            return True
        except (BrokenPipeError, OSError, ValueError):
            return False

    def request(self, rid: int, method: str, params: Optional[dict],
                timeout: float) -> tuple[Optional[dict], Optional[str]]:
        """Send a request and wait for its response.
        Returns (response, None) or (None, "exited" | "timeout")."""
        if self.eof or not self.send(_rpc(rid, method, params)):
            return None, "exited"
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None, "timeout"
            try:
                msg = self.inbox.get(timeout=remaining)
            except queue.Empty:
                return None, "timeout"
            if msg is None:
                self.eof = True
                return None, "exited"
            # server notifications and server->client requests are logged
            # by the tap; the probe only waits on its own response
            if isinstance(msg, dict) and msg.get("id") == rid and \
                    ("result" in msg or "error" in msg):
                return msg, None

    def shutdown(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            _signal_group(self.proc, signal.SIGTERM)
            try:
                self.proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                _signal_group(self.proc, getattr(signal, "SIGKILL",
                                                 signal.SIGTERM))
                self.proc.wait()
        self._stdout_thread.join(timeout=2.0)
        self._stderr_thread.join(timeout=2.0)
        for stream in (self.proc.stdout, self.proc.stderr):
            try:
                if stream:
                    stream.close()
            except OSError:
                pass


def _signal_group(proc: subprocess.Popen, sig: int) -> None:
    """Signal the tap *and* the server it spawned (npx -> node chains
    otherwise outlive a killed tap)."""
    try:
        if os.name == "posix":
            os.killpg(proc.pid, sig)
        else:
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                           capture_output=True, check=False)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _spawn_tap(cmd: list[str], log_dir: Path) -> subprocess.Popen:
    # Run the tap from the same interpreter with this package importable,
    # so a source checkout and an installed wheel behave the same. The path
    # goes onto the tap's sys.path, never into PYTHONPATH: the tap's env is
    # inherited by the server, and an injected site-packages there would
    # shadow a Python server's own deps — the session must be exactly what
    # `wrap` records. stdin/stdout stay binary: nothing is re-encoded.
    pkg_parent = str(Path(__file__).resolve().parent.parent)
    return subprocess.Popen(
        [sys.executable, "-c", _BOOT, pkg_parent, "wrap",
         "--log-dir", str(log_dir), "--", *cmd],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env={**os.environ, "GLASSPORT_INTERNAL_PROBE": "1"},
        start_new_session=(os.name == "posix"),
    )


def _client_meta(version: str) -> dict:
    """The per-request identity every 2026-07-28 request must carry."""
    return {
        "io.modelcontextprotocol/protocolVersion": version,
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "glassport-probe",
                                               "version": _version()},
    }


def _drive(client: _Client, calls: list[tuple[str, dict]],
           startup_timeout: float, timeout: float,
           era: str = "auto") -> dict[str, Any]:
    """Negotiate the era and run the handshake.

    auto (default) tries `server/discover` first and falls back to the
    newest legacy version the server advertises; a stateless-only server is
    driven without initialize, so it can finish CLEAN instead of INCOMPLETE.
    """
    discovered_versions: list[str] = []
    era_used: Optional[str] = None
    rid = 0

    def next_id() -> int:
        nonlocal rid
        rid += 1
        return rid

    def fail(stage: str, reason: str) -> dict[str, Any]:
        return {"completed": False, "failed_at": stage, "reason": reason,
                "era": era_used, "protocol_version": None,
                "discovered_versions": discovered_versions}

    if era in ("auto", "modern"):
        resp, err = client.request(next_id(), "server/discover",
                                   {"_meta": _client_meta(MODERN_VERSION)},
                                   min(startup_timeout, DISCOVER_TIMEOUT))
        result = resp.get("result") if isinstance(resp, dict) else None
        if isinstance(result, dict) and "error" not in resp:
            versions = result.get("supportedVersions")
            if not isinstance(versions, list):
                versions = result.get("protocolVersions")
            if isinstance(versions, list):
                discovered_versions = [v for v in versions[:16]
                                       if isinstance(v, str)
                                       and 0 < len(v) <= 32]
            if era == "modern" and MODERN_VERSION not in discovered_versions:
                return fail("discover", "modern_version_not_advertised")
            if (not discovered_versions or MODERN_VERSION in discovered_versions):
                era_used = "modern"
        elif era == "modern":
            return fail("discover", err or "error_response")

    version: str
    declared: list[str] = []
    if era_used == "modern":
        version = MODERN_VERSION
        resp, err = client.request(next_id(), "tools/list",
                                   {"_meta": _client_meta(MODERN_VERSION)},
                                   timeout)
        if err or resp is None:
            return fail("tools_list", err or "exited")
        if "error" in resp:
            return fail("tools_list", "error_response")
        declared = _declared_names(resp)
    else:
        era_used = "legacy"
        version = next((v for v in LEGACY_VERSIONS if v in discovered_versions),
                       PROTOCOL_VERSION)
        resp, err = client.request(next_id(), "initialize", {
            "protocolVersion": version,
            "capabilities": {},
            # strict servers reject an initialize without clientInfo
            "clientInfo": {"name": "glassport-probe", "version": _version()},
        }, startup_timeout)
        if err or resp is None:
            return fail("initialize", err or "exited")
        if "error" in resp:
            return fail("initialize", "error_response")
        client.send(_rpc(None, "notifications/initialized"))
        resp, err = client.request(next_id(), "tools/list", {}, timeout)
        if err or resp is None:
            return fail("tools_list", err or "exited")
        if "error" in resp:
            return fail("tools_list", "error_response")
        declared = _declared_names(resp)

    # A call answered with an error is a complete exchange — whether it
    # *should* have been called is the detectors' question, not ours.
    for name, args in calls:
        params: dict[str, Any] = {"name": name, "arguments": args}
        if era_used == "modern":
            params["_meta"] = _client_meta(MODERN_VERSION)
        _, err = client.request(next_id(), "tools/call", params, timeout)
        if err:
            return fail("call", err)
    return {"completed": True, "failed_at": None, "reason": None,
            "era": era_used, "protocol_version": version,
            "discovered_versions": discovered_versions,
            "declared": declared}


def _declared_names(response: dict) -> list[str]:
    """Tool names from a tools/list reply, bounded (handshake fact only)."""
    result = response.get("result") if isinstance(response, dict) else None
    tools = result.get("tools") if isinstance(result, dict) else None
    if not isinstance(tools, list):
        return []
    names = []
    for item in tools[:64]:
        name = item.get("name") if isinstance(item, dict) else None
        if isinstance(name, str) and 0 < len(name) <= 128:
            names.append(name)
    return names


_DECLARATION_METHODS = ("initialize", "tools/list")


def _repair_capture_order(lines: list[str]) -> list[str]:
    """Put a reply back beside its request.

    Passive wrap logs a delivered frame after writing it, so a reply can be
    recorded before its request or trail traffic sent after it. Move a reply
    that precedes its request, and a handshake reply that trails later
    traffic, back beside the request. Unsolicited replies stay put.
    """
    parsed: list[tuple[Optional[dict], str]] = []
    for line in lines:
        try:
            entry = json.loads(line)
        except (json.JSONDecodeError, TypeError):
            entry = None
        parsed.append((entry if isinstance(entry, dict) else None, line))

    request_at: dict = {}
    for index, (entry, _) in enumerate(parsed):
        frame = entry.get("frame") if entry else None
        if (entry is None or entry.get("dir") != "c2s"
                or not isinstance(frame, dict)
                or not isinstance(frame.get("method"), str)):
            continue
        rid = frame.get("id")
        if isinstance(rid, (str, int)) and not isinstance(rid, bool):
            request_at.setdefault(rid, index)
    moved: dict[int, int] = {}
    for index, (entry, _) in enumerate(parsed):
        frame = entry.get("frame") if entry else None
        if (entry is None or entry.get("dir") != "s2c"
                or not isinstance(frame, dict)
                or ("result" not in frame and "error" not in frame)):
            continue
        rid = frame.get("id")
        if not (isinstance(rid, (str, int)) and not isinstance(rid, bool)):
            continue
        request_index = request_at.get(rid)
        if request_index is None or index == request_index + 1:
            continue
        method = parsed[request_index][0]["frame"].get("method")
        if method in _DECLARATION_METHODS or index < request_index:
            moved[index] = request_index
    if not moved:
        return lines
    by_request: dict[int, list[int]] = {}
    for response_index, request_index in moved.items():
        by_request.setdefault(request_index, []).append(response_index)
    repaired: list[str] = []
    for index, (_, line) in enumerate(parsed):
        if index in moved:
            continue
        repaired.append(line)
        for response_index in by_request.get(index, []):
            repaired.append(parsed[response_index][1])
    return repaired


def _version() -> str:
    from glassport import __version__
    return __version__


def _find_log(log_dir: Path, tap_pid: int) -> Optional[Path]:
    # The tap names its log `<stamp>_<server>_<tap pid>.jsonl`. Matching on
    # our own tap's pid never picks up a concurrent session in a shared log
    # dir (a live `wrap`, a parallel survey probe) — and unlike parsing
    # stderr, the server can't spoof it.
    files = sorted(log_dir.glob(f"*_{tap_pid}.jsonl"),
                   key=lambda p: p.stat().st_mtime)
    return files[-1] if files else None


def _log_proves_launch(log_path: Optional[Path]) -> bool:
    """True when the session log holds the tap's own `glassport.metrics`
    record: the server process was launched and has exited. Server output
    can't forge it (server frames are nested under "frame"). Any read or
    parse error means "not proven"."""
    if log_path is None:
        return False
    try:
        with open(log_path, encoding="utf-8") as fh:
            for line in fh:
                if '"glassport.metrics"' not in line:
                    continue
                rec = json.loads(line)
                if isinstance(rec, dict) and rec.get("type") == "glassport.metrics":
                    return True
    except (OSError, ValueError):
        return False
    return False


def probe(cmd: list[str], calls: Optional[list[tuple[str, dict]]] = None,
          log_dir: Optional[Path] = None, out_path: Optional[Path] = None,
          startup_timeout: float = 60.0, timeout: float = 15.0,
          era: str = "auto") -> ProbeResult:
    """Drive `cmd` through the tap, analyze the session, write the report.

    startup_timeout bounds `initialize` (a first-run npx download fetches the
    package before the server can answer); timeout bounds each later step.
    """
    from glassport import detectors
    from glassport.adapters.mcp_session import from_mcp_session, from_mcp_session_file
    from glassport.interaction_trace import AnnotationKind
    from glassport.report import render_html
    from glassport.tap import DEFAULT_LOG_DIR

    log_dir = Path(log_dir) if log_dir else DEFAULT_LOG_DIR
    log_dir.mkdir(parents=True, exist_ok=True)

    proc = _spawn_tap(cmd, log_dir)
    client = _Client(proc)
    try:
        handshake = _drive(client, list(calls or []), startup_timeout, timeout,
                           era)
    finally:
        client.shutdown()

    # the tap exits 127 when the server binary is missing: nothing ever ran
    if not handshake["completed"] and handshake["failed_at"] == "initialize" \
            and handshake["reason"] == "exited" and proc.returncode == 127:
        # No protocol was negotiated. Keep the pre-modern spawn-failure JSON
        # contract; era and version fields would imply facts we never learned.
        handshake = {"completed": False, "failed_at": "spawn",
                     "reason": "exited"}

    stderr_tail = "".join(client.stderr)[-_STDERR_TAIL:]
    log_path = _find_log(log_dir, proc.pid)
    result = ProbeResult(cmd=list(cmd), handshake=handshake, log_path=log_path,
                         report_path=None, stderr_tail=stderr_tail,
                         tap_returncode=proc.returncode,
                         launch_proven=_log_proves_launch(log_path))
    if log_path is None:
        # the tap refuses a missing binary before opening a log; that is
        # still "handshake incomplete" (3), not a probe usage error (2)
        if handshake["failed_at"] == "spawn":
            result.exit_code = 3
        return result   # otherwise exit_code 2: nothing to analyze

    server_name = Path(cmd[0]).name
    trace = from_mcp_session_file(log_path, server_name=server_name)
    trace.metadata["handshake"] = handshake
    # INFO annotations never drive the report's verdict; the exit code
    # must agree with the headline
    found = [a for a in detectors.annotate(trace)
             if a.kind != AnnotationKind.INFO]
    # Passive wrap logs a forwarded frame after writing it, so a reply can be
    # logged out of causal order. Repair our own capture before reporting a
    # gap or an orphan the wire does not support.
    if handshake["completed"] and handshake.get("declared"):
        repaired = _repair_capture_order(
            log_path.read_text(encoding="utf-8", errors="replace").splitlines())
        trace = from_mcp_session(repaired, server_name=server_name)
        trace.metadata["handshake"] = handshake
        found = [a for a in detectors.annotate(trace)
                 if a.kind != AnnotationKind.INFO]

    report_path = Path(out_path) if out_path else log_path.with_suffix(".html")
    report_path.write_text(render_html(trace, source_name=log_path.name),
                           encoding="utf-8")

    result.report_path = report_path
    result.declared_tools = sorted(trace.declared_tools())
    result.called_tools = [name for _, name in trace.called_tools()]
    result.findings = len(found)
    result.max_severity = max((a.severity for a in found), default=0)
    result.exit_code = 3 if not handshake["completed"] else (1 if found else 0)
    return result


_NAME_MAX = 120


_TOOL_NAME_MAX = 48
_TOOLS_SHOWN = 8


def _one_line(text: str, limit: int) -> str:
    """External text made safe for one terminal line: redacted, whitespace
    (incl. CR/LF) collapsed, capped."""
    from glassport import detectors
    flat = " ".join(detectors.redact_display(text).split())
    return flat if len(flat) <= limit else flat[:limit - 1] + "…"


def _display_name(cmd: list[str]) -> str:
    """The executable name, safe for one terminal line."""
    return _one_line(cmd[0] if cmd else "", _NAME_MAX)


def _declared_line(names: list[str]) -> str:
    """Declared tool names are server-controlled: sanitize each, show a few."""
    shown = ", ".join(_one_line(n, _TOOL_NAME_MAX) for n in names[:_TOOLS_SHOWN])
    more = len(names) - _TOOLS_SHOWN
    return f"declared: {shown}" + (f", … +{more} more" if more > 0 else "")


def _has_path_separator(target: str) -> bool:
    return os.sep in target or (os.altsep is not None and os.altsep in target)


def _spawn_refusal_hint(res: ProbeResult, name: str) -> Optional[str]:
    """The tap refused to launch anything (no log, exit 127). A bare name is
    looked up on PATH only, so a file of that name in the current directory
    does not make it launchable and chmod +x would not help."""
    if res.log_path is not None or res.tap_returncode != 127 or not res.cmd:
        return None
    target = res.cmd[0]
    not_found = (f"hint: command not found: {name}; check the spelling, "
                 "or that it is installed and on PATH")
    try:
        if _has_path_separator(target):
            if os.path.isfile(target) and not os.access(target, os.X_OK):
                return (f"hint: {name} exists but is not executable; check "
                        "its permissions or run it through its interpreter")
            if not os.path.exists(target):
                return not_found
        elif shutil.which(target) is None:
            return not_found
    except (OSError, ValueError):
        pass
    return None


def _server_status(res: ProbeResult) -> Optional[int]:
    """The server's own exit status: only when the log proves launch and the
    tap's status is in the range a process can exit with (the tap ends with
    os._exit(rc), so a signal-killed server shows up as 256 - N > 128)."""
    status = res.tap_returncode if res.launch_proven else None
    return status if status is not None and 0 <= status <= 128 else None


def _exited_hint(res: ProbeResult, name: str) -> str:
    status = _server_status(res)
    if status is not None:
        return (f"hint: {name} started but exited with status {status} "
                "before answering initialize; run the command by itself to "
                "see its startup error, and check its arguments and "
                "environment variables")
    if res.launch_proven:
        tap = res.tap_returncode
        if tap is not None and tap > 128:
            return (f"hint: {name} started but ended before answering "
                    f"initialize; glassport's tap reported status {tap}, "
                    "which can mean the server was killed by a signal. Run "
                    "the command by itself to see what happens")
        return (f"hint: {name} started but ended before answering "
                "initialize; run the command by itself to see what happens")
    with_status = (f" with status {res.tap_returncode}"
                   if res.tap_returncode is not None else "")
    return ("hint: no initialize response; glassport's tap process exited"
            f"{with_status} before the server answered. Check that {name} "
            "runs by itself")


def _status_suffix(res: ProbeResult) -> str:
    status = _server_status(res)
    return f" (status {status})" if status is not None else ""


def _incomplete_hint(res: ProbeResult) -> Optional[str]:
    """One actionable line for an incomplete handshake. Names the command
    only after redact_display; never echoes server-controlled text."""
    stage, reason = res.handshake.get("failed_at"), res.handshake.get("reason")
    name = _display_name(res.cmd)
    if stage in ("spawn", "initialize"):
        if reason == "exited":
            return (stage == "spawn" and _spawn_refusal_hint(res, name)
                    or _exited_hint(res, name))
        if stage == "initialize" and reason == "timeout":
            return ("hint: no initialize response before the startup "
                    "timeout; a first run through npx or uvx may still be "
                    "downloading, so raise --startup-timeout, and check "
                    f"that {name} speaks MCP over stdio")
        if stage == "initialize" and reason == "error_response":
            return ("hint: the server answered initialize with a JSON-RPC "
                    "error; the reply is in the report timeline")
    elif stage == "tools_list":
        if reason == "exited":
            return (f"hint: {name} answered initialize but exited before "
                    f"answering tools/list{_status_suffix(res)}")
        if reason == "timeout":
            return ("hint: no tools/list response before the timeout; "
                    "raise --timeout")
        if reason == "error_response":
            return ("hint: the server answered tools/list with a JSON-RPC "
                    "error; the reply is in the report timeline")
    elif stage == "call":
        if reason == "exited":
            return (f"hint: {name} exited before answering a tools/call"
                    f"{_status_suffix(res)}")
        if reason == "timeout":
            return ("hint: no tools/call response before the timeout; "
                    "raise --timeout")
    return None


def _render_text(res: ProbeResult) -> str:
    hs = res.handshake
    lines = []
    if hs["completed"]:
        prefix = "handshake: complete · "
        if hs.get("era") == "modern":
            prefix += f"stateless ({hs.get('protocol_version') or '?'}) · "
        lines.append(prefix + f"{len(res.declared_tools)} tool(s) "
                     f"declared · {len(res.called_tools)} called")
    else:
        stage = hs["failed_at"]
        if stage == "spawn" and res.launch_proven:
            stage = "initialize"    # the label says spawn; the log says it ran
        lines.append(f"handshake: INCOMPLETE at {stage} ({hs['reason']})")
    if hs["completed"] and res.declared_tools:
        lines.append(_declared_line(res.declared_tools))
    lines.append(f"findings: {res.findings}"
                 + (f" (max severity {res.max_severity})" if res.findings else ""))
    if hs["completed"] and not res.called_tools:
        # list-only is the default: zero findings here is not a clean bill
        if res.declared_tools:
            lines.append("note: no tools were called, so only the handshake "
                         "and declaration were checked; exercise one with "
                         "--call NAME '{\"arg\": \"value\"}'")
        else:
            lines.append("note: the server declared no tools, so there was "
                         "nothing to call")
    if not hs["completed"]:
        hint = _incomplete_hint(res)
        if hint:
            lines.append(hint)
        # When the tap refused to launch anything, the only captured stderr
        # is glassport's own line repeating the hint: no pointer needed.
        refused = (hs["failed_at"] == "spawn" and hs["reason"] == "exited"
                   and _spawn_refusal_hint(res, "") is not None)
        if res.stderr_tail.strip() and not refused:
            lines.append("details: captured stderr is in the --json output "
                         "(stderr_tail); rerun with --json")
    if hs["completed"] or res.log_path is not None:
        lines.append(f"log:    {res.log_path}")
    if hs["completed"] or res.report_path is not None:
        lines.append(f"report: {res.report_path}")
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    if "--" not in argv:
        print(USAGE, file=sys.stderr)
        return 2
    sep = argv.index("--")
    opts, cmd = argv[:sep], argv[sep + 1:]
    if not cmd:
        print(USAGE, file=sys.stderr)
        return 2

    calls: list[tuple[str, dict]] = []
    log_dir: Optional[Path] = None
    out: Optional[Path] = None
    as_json = do_open = False
    era = "auto"
    timeouts = {"--timeout": 15.0, "--startup-timeout": 60.0}
    i = 0
    try:
        while i < len(opts):
            a = opts[i]
            if a == "--call":
                name, raw = opts[i + 1], opts[i + 2]
                args = json.loads(raw)
                if not isinstance(args, dict):
                    raise ValueError("--call arguments must be a JSON object")
                calls.append((name, args))
                i += 3
                continue
            if a in timeouts:
                timeouts[a] = float(opts[i + 1])
                if timeouts[a] <= 0:
                    raise ValueError(f"{a} must be positive")
            elif a == "--era":
                era = opts[i + 1]
                if era not in ("auto", "modern", "legacy"):
                    raise ValueError("--era must be auto, modern or legacy")
            elif a == "--log-dir":
                log_dir = Path(opts[i + 1])
            elif a == "-o":
                out = Path(opts[i + 1])
            elif a == "--json":
                as_json = True
                i += 1
                continue
            elif a == "--open":
                do_open = True
                i += 1
                continue
            else:
                raise ValueError(f"unknown option {a}")
            i += 2
    except (IndexError, ValueError) as exc:
        print(f"probe: {exc}" if str(exc) else USAGE, file=sys.stderr)
        print(USAGE, file=sys.stderr)
        return 2

    res = probe(cmd, calls=calls, log_dir=log_dir, out_path=out,
                startup_timeout=timeouts["--startup-timeout"],
                timeout=timeouts["--timeout"], era=era)
    if res.report_path is None:
        print("probe: no session log was written; nothing to analyze",
              file=sys.stderr)
    if as_json:
        print(json.dumps(res.to_json(), indent=2))
    else:
        print(_render_text(res))
    if do_open and res.report_path is not None:
        import webbrowser
        webbrowser.open(res.report_path.resolve().as_uri())
    return res.exit_code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
