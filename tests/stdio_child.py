"""Drive `memory-gate --stdio` as a real child process, the way an MCP client does: newline-delimited JSON-RPC on
its standard input and output, its log on standard error.

Shared by tests/test_stdio.py (no database) and tests/db/test_server_stdio.py. Everything the child writes to
standard output is kept as raw bytes, so a test can check that nothing but protocol messages was ever written
there (protocol_only).
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
INIT = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}
COMMAND = (sys.executable, "-m", "memory_gate.server")


def clean_env(**extra: str) -> dict[str, str]:
    """The test's environment without any MG_* variable, plus `extra`."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("MG_")}
    env.update(extra)
    return env


def protocol_only(raw: bytes) -> list[dict[str, Any]]:
    """The messages in `raw`, after checking that it holds nothing else: every line is one JSON-RPC 2.0 message (a
    response with a result or an error, or a request or notification), with no blank line and no partial line."""
    assert raw == b"" or raw.endswith(b"\n"), "standard output ends in the middle of a line"
    messages = []
    for line in raw.split(b"\n")[:-1]:
        message = json.loads(line.decode("utf-8"))  # raises on anything that is not JSON
        assert isinstance(message, dict) and message.get("jsonrpc") == "2.0", line[:80]
        is_response = "id" in message and (("result" in message) != ("error" in message))
        assert is_response or isinstance(message.get("method"), str), line[:80]
        messages.append(message)
    return messages


class Child:
    """One `memory-gate` process with pipes on its three standard streams."""

    def __init__(self, env: dict[str, str], *args: str, command: tuple[str, ...] = COMMAND) -> None:
        self.proc = subprocess.Popen(
            [*command, *args], cwd=ROOT, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.raw_stdout = bytearray()
        self.raw_stderr = bytearray()
        self._lines: queue.Queue[bytes | None] = queue.Queue()
        self._next_id = 0
        self._pumps = [threading.Thread(target=self._pump_stdout, daemon=True),
                       threading.Thread(target=self._pump_stderr, daemon=True)]
        for pump in self._pumps:
            pump.start()

    def _pump_stdout(self) -> None:
        for line in iter(self.proc.stdout.readline, b""):
            self.raw_stdout += line
            self._lines.put(line)
        self._lines.put(None)

    def _pump_stderr(self) -> None:
        for chunk in iter(lambda: self.proc.stderr.read1(65536), b""):
            self.raw_stderr += chunk

    def send_raw(self, data: bytes) -> None:
        self.proc.stdin.write(data)
        self.proc.stdin.flush()

    def send(self, message: dict[str, Any]) -> None:
        self.send_raw(json.dumps(message).encode() + b"\n")

    def request(self, method: str, params: dict[str, Any] | None = None, timeout: float = 30, **extra: Any) -> dict:
        """Send a request and return the response with its id. `extra` adds members to the request object itself."""
        self._next_id += 1
        rid = self._next_id
        self.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}, **extra})
        while True:
            try:
                line = self._lines.get(timeout=timeout)
            except queue.Empty:
                raise AssertionError(f"no answer to {method} within {timeout}s; log: {self.log()[-2000:]}") from None
            if line is None:
                raise AssertionError(f"the server exited before answering {method}; log: {self.log()[-2000:]}")
            message = json.loads(line)
            if message.get("id") == rid and "method" not in message:
                return message

    def initialize(self, params: dict[str, Any] | None = None) -> dict:
        result = self.request("initialize", params or INIT)["result"]
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return result

    def tool(self, name: str, arguments: dict[str, Any] | None = None, **extra_params: Any) -> dict:
        """The result object of a tools/call (it carries isError when the tool refused)."""
        response = self.request("tools/call", {"name": name, "arguments": arguments or {}, **extra_params})
        assert "result" in response, response
        return response["result"]

    def payload(self, name: str, arguments: dict[str, Any] | None = None, **extra_params: Any) -> dict:
        result = self.tool(name, arguments, **extra_params)
        assert not result.get("isError"), result
        return json.loads(result["content"][0]["text"])

    def error(self, name: str, arguments: dict[str, Any] | None = None, **extra_params: Any) -> str:
        result = self.tool(name, arguments, **extra_params)
        assert result.get("isError") is True, result
        return result["content"][0]["text"]

    def log(self) -> str:
        return bytes(self.raw_stderr).decode("utf-8", "replace")

    def finish(self, timeout: float = 30) -> tuple[int, bytes, str]:
        """Close the child's standard input (how a client ends a stdio session) and wait: (exit code, everything
        it wrote to standard output, its log)."""
        if self.proc.stdin and not self.proc.stdin.closed:
            try:
                self.proc.stdin.close()
            except BrokenPipeError:
                pass
        try:
            code = self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            raise AssertionError(f"the server did not exit after its input closed; log: {self.log()[-2000:]}") from None
        for pump in self._pumps:
            pump.join(timeout=10)
        return code, bytes(self.raw_stdout), self.log()

    def kill(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=10)
        for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            try:
                stream.close()
            except OSError:
                pass
