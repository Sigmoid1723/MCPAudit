"""Non-blocking stdio JSON-RPC 2.0 client for probing MCP servers."""

from __future__ import annotations

import json
import queue
import subprocess
import threading
import time
from typing import Any, Sequence

from mcp_audit.core.canonical import canonical_dumps


class StdioMcpClient:
    """Thread-backed stdio MCP client with strict timeout and notification-silence checks."""

    def __init__(self, command: Sequence[str], *, timeout_s: float = 5.0) -> None:
        if not command:
            raise ValueError("MCP server command must be non-empty")
        self._command = list(command)
        self._timeout_s = timeout_s
        self._proc: subprocess.Popen[str] | None = None
        self._lines: queue.Queue[str | None] = queue.Queue()
        self._stderr_lines: list[str] = []
        self._next_id = 1

    def start(self) -> None:
        if self._proc is not None:
            return
        self._proc = subprocess.Popen(
            self._command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        assert self._proc.stdout is not None and self._proc.stderr is not None

        def _read_stdout(stream: Any) -> None:
            try:
                for line in stream:
                    self._lines.put(line)
            finally:
                self._lines.put(None)

        def _read_stderr(stream: Any) -> None:
            for line in stream:
                self._stderr_lines.append(line.rstrip("\n"))

        threading.Thread(target=_read_stdout, args=(self._proc.stdout,), daemon=True).start()
        threading.Thread(target=_read_stderr, args=(self._proc.stderr,), daemon=True).start()

    def is_alive(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def send_raw(self, raw_line: str) -> None:
        if self._proc is None or self._proc.stdin is None:
            raise RuntimeError("StdioMcpClient is not started")
        self._proc.stdin.write(raw_line + "\n")
        self._proc.stdin.flush()

    def send_notification(self, method: str, params: dict[str, Any] | None = None) -> None:
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self.send_raw(canonical_dumps(msg))

    def read_next_json(self, timeout_s: float | None = None) -> tuple[bool, dict[str, Any] | None, str | None]:
        """Read next non-empty line; returns (ok, parsed_dict, error_reason)."""
        deadline = time.monotonic() + (self._timeout_s if timeout_s is None else timeout_s)
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return False, None, "Timed out waiting for MCP server response"
            try:
                line = self._lines.get(timeout=rem)
            except queue.Empty:
                return False, None, "Timed out waiting for MCP server response"
            if line is None:
                return False, None, "MCP server closed stdout unexpectedly"
            stripped = line.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError as exc:
                return False, None, f"Server emitted invalid JSON on stdout: {exc}"
            if not isinstance(parsed, dict):
                return False, None, "Server emitted non-object JSON-RPC message"
            return True, parsed, None

    def request(self, method: str, params: dict[str, Any] | None = None) -> tuple[bool, dict[str, Any] | None, str | None]:
        req_id = self._next_id
        self._next_id += 1
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        self.send_raw(canonical_dumps(msg))
        deadline = time.monotonic() + self._timeout_s
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return False, None, f"Timed out waiting for response to '{method}'"
            ok, resp, err = self.read_next_json(timeout_s=rem)
            if not ok or resp is None:
                return False, None, err
            if resp.get("id") == req_id:
                return True, resp, None

    def wait_silence(self, silence_ms: int = 120) -> list[dict[str, Any]]:
        """Wait briefly after sending a notification and collect any illegal replies."""
        unexpected: list[dict[str, Any]] = []
        deadline = time.monotonic() + (silence_ms / 1000.0)
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            try:
                line = self._lines.get(timeout=rem)
            except queue.Empty:
                break
            if line is None:
                break
            stripped = line.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, dict):
                    unexpected.append(parsed)
                else:
                    unexpected.append({"raw": stripped})
            except json.JSONDecodeError:
                unexpected.append({"raw": stripped})
        return unexpected

    def close_and_wait(self, timeout_s: float = 3.0) -> int | None:
        if self._proc is None:
            return None
        try:
            if self._proc.stdin is not None and not self._proc.stdin.closed:
                self._proc.stdin.close()
            rc = self._proc.wait(timeout=timeout_s)
            return rc
        except subprocess.TimeoutExpired:
            self._proc.kill()
            self._proc.wait(timeout=1.0)
            return None
        finally:
            self._proc = None

    def __enter__(self) -> "StdioMcpClient":
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close_and_wait()
