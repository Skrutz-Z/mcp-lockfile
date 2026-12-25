"""Start a stdio MCP server and read everything it would put in front of a model."""

from __future__ import annotations

import json
import os
import queue
import re
import shutil
import subprocess
import threading
from pathlib import Path
from typing import Any

from .lock import LockError, ServerLock

PROTOCOL = "2025-06-18"
MAX_PAGES = 100


def load_config(path: Path) -> dict[str, dict[str, Any]]:
    """Read the `mcpServers` format shared by most MCP clients."""
    try:
        servers = json.loads(path.read_text(encoding="utf-8"))["mcpServers"]
    except FileNotFoundError:
        raise LockError(f"{path} does not exist") from None
    except (json.JSONDecodeError, KeyError, TypeError) as exc:
        raise LockError(f"{path} needs an `mcpServers` object: {exc!r}") from None
    for name, entry in servers.items():
        if not isinstance(entry, dict) or not isinstance(entry.get("command"), str):
            raise LockError(f"{name}: only stdio servers with a `command` are supported")
    return servers


def command_of(entry: dict[str, Any]) -> list[str]:
    return [entry["command"], *entry.get("args", [])]


def child_env(entry: dict[str, Any]) -> dict[str, str]:
    def expand(value: str) -> str:
        return re.sub(r"\$\{(\w+)\}", lambda m: os.environ.get(m[1], ""), value)

    return {**os.environ, **{k: expand(str(v)) for k, v in entry.get("env", {}).items()}}


def spawn(command: list[str], env: dict[str, str]) -> subprocess.Popen[bytes]:
    executable = shutil.which(command[0], path=env.get("PATH")) or command[0]
    try:
        return subprocess.Popen(
            [executable, *command[1:]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env
        )
    except OSError as exc:
        raise LockError(f"could not start {command[0]!r}: {exc}") from None


def stop(process: subprocess.Popen[bytes]) -> None:
    if process.stdin:
        try:
            process.stdin.close()
        except OSError:
            pass
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def inspect(entry: dict[str, Any], timeout: float = 30.0) -> ServerLock:
    """Return the server's command, instructions and complete tool definitions."""
    process = spawn(command_of(entry), child_env(entry))
    lines: queue.Queue[bytes | None] = queue.Queue()

    def pump() -> None:
        for line in process.stdout:
            lines.put(line)
        lines.put(None)

    threading.Thread(target=pump, daemon=True).start()

    def send(message: dict[str, Any]) -> None:
        try:
            process.stdin.write(json.dumps(message).encode() + b"\n")
            process.stdin.flush()
        except OSError:
            raise LockError(f"{entry['command']} exited during start-up") from None

    def request(number: int, method: str, params: dict[str, Any]) -> dict[str, Any]:
        send({"jsonrpc": "2.0", "id": number, "method": method, "params": params})
        while True:
            try:
                line = lines.get(timeout=timeout)
            except queue.Empty:
                raise LockError(f"no answer to {method} within {timeout:g}s") from None
            if line is None:
                raise LockError(f"{entry['command']} exited before answering {method}")
            try:
                message = json.loads(line)
            except ValueError:
                continue
            if isinstance(message, dict) and message.get("id") == number:
                if "error" in message:
                    raise LockError(f"{method} failed: {message['error']}")
                if "result" in message:
                    return message["result"]

    try:
        hello = request(
            1,
            "initialize",
            {
                "protocolVersion": PROTOCOL,
                "capabilities": {},
                "clientInfo": {"name": "mcp-lock", "version": "0.1.0"},
            },
        )
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools: dict[str, dict[str, Any]] = {}
        params: dict[str, Any] = {}
        for page in range(MAX_PAGES):
            result = request(2 + page, "tools/list", params)
            for tool in result.get("tools", []):
                if tool["name"] in tools:
                    raise LockError(f"the server lists two tools called {tool['name']!r}")
                tools[tool["name"]] = tool
            if not result.get("nextCursor"):
                break
            params = {"cursor": result["nextCursor"]}
        else:
            raise LockError(f"tools/list did not finish within {MAX_PAGES} pages")
    finally:
        stop(process)
    return ServerLock(
        command=command_of(entry),
        env=sorted(entry.get("env", {})),
        instructions=hello.get("instructions") or "",
        tools=tools,
    )
