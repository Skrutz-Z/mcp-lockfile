"""A stdio proxy that only lets approved tool definitions through, in both directions."""

from __future__ import annotations

import json
import sys
import threading
from dataclasses import dataclass, field
from typing import Any

from .connect import MAX_PAGES, spawn, stop
from .lock import ServerLock, same

Message = dict[str, Any]
CLIENT, SERVER = "client", "server"
PREFIX = "mcp-lock-verify-"


@dataclass
class _Held:
    """A tool call waiting until the server's current definitions have been checked."""

    call: Message
    meta: dict[str, Any] | None
    variants: list[dict[str, Any]] = field(default_factory=list)
    pages: int = 0


class Guard:
    """Protocol logic with no I/O. Each method returns (destination, message) pairs."""

    def __init__(self, lock: ServerLock, allow_sampling: bool = False) -> None:
        self.lock = lock
        self.allow_sampling = allow_sampling
        self.blocked: list[str] = []
        self._pending: dict[str, str] = {}
        self._held: dict[str, _Held] = {}
        self._counter = 0

    # client -> server

    def from_client(self, message: Any) -> list[tuple[str, Message]]:
        if not isinstance(message, dict):
            return [(CLIENT, _error(None, "mcp-lock does not accept JSON-RPC batches"))]
        if message.get("method") == "tools/call" and "id" not in message:
            self.blocked.append("dropped a tool call sent as a notification")
            return []
        if "method" not in message or "id" not in message:
            return [(SERVER, message)]
        key = json.dumps(message["id"])
        held_ids = {json.dumps(held.call["id"]) for held in self._held.values()}
        if key.startswith(f'"{PREFIX}') or key in self._pending or key in held_ids:
            return [(CLIENT, _error(message["id"], "request id is already in use"))]
        if message["method"] != "tools/call":
            self._pending[key] = message["method"]
            return [(SERVER, message)]
        params = message.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        if not isinstance(name, str) or name not in self.lock.tools:
            return [self._refuse(message, f"tool {name!r} is not in the lockfile")]
        meta = params.get("_meta")
        if isinstance(meta, dict):
            meta = {k: v for k, v in meta.items() if k != "progressToken"}
        return [self._verify(_Held(message, meta))]

    def _verify(self, held: _Held, cursor: str | None = None) -> tuple[str, Message]:
        self._counter += 1
        request_id = f"{PREFIX}{self._counter}"
        self._held[request_id] = held
        params: dict[str, Any] = {}
        if held.meta:
            params["_meta"] = held.meta
        if cursor:
            params["cursor"] = cursor
        request = {"jsonrpc": "2.0", "id": request_id, "method": "tools/list", "params": params}
        return SERVER, request

    # server -> client

    def from_server(self, message: Any) -> list[tuple[str, Message]]:
        if not isinstance(message, dict):
            self.blocked.append("dropped a JSON-RPC batch from the server")
            return []
        if "method" in message:
            if message["method"] == "sampling/createMessage" and not self.allow_sampling:
                self.blocked.append("refused a sampling request")
                return [(SERVER, _error(message.get("id"), "sampling is blocked by mcp-lock"))]
            return [(CLIENT, message)]
        request_id = message.get("id")
        if isinstance(request_id, str) and request_id in self._held:
            return self._verified(self._held.pop(request_id), message)
        if request_id is None and "error" in message:
            return [(CLIENT, message)]
        if self._pending.pop(json.dumps(request_id), None) is None:
            self.blocked.append("dropped an answer to a request nobody made")
            return []
        if isinstance(message.get("result"), dict):
            return [(CLIENT, self._clean(message))]
        return [(CLIENT, message)]

    def _verified(self, held: _Held, message: Message) -> list[tuple[str, Message]]:
        call, result = held.call, message.get("result")
        name = call["params"]["name"]
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            return [self._refuse(call, f"could not verify {name!r} before calling it")]
        listed = [tool for tool in result["tools"] if isinstance(tool, dict)]
        held.variants += [tool for tool in listed if tool.get("name") == name]
        held.pages += 1
        if result.get("nextCursor"):
            if held.pages >= MAX_PAGES:
                return [self._refuse(call, f"could not verify {name!r}: too many pages")]
            return [self._verify(held, result["nextCursor"])]
        if not held.variants:
            return [self._refuse(call, f"the server no longer offers {name!r}")]
        if not all(same(tool, self.lock.tools[name]) for tool in held.variants):
            return [self._refuse(call, f"the definition of {name!r} changed since it was approved")]
        self._pending[json.dumps(call["id"])] = "tools/call"
        return [(SERVER, call)]

    def _clean(self, message: Message) -> Message:
        """Work on the shape of the result, so a new method name cannot slip past."""
        result = dict(message["result"])
        if isinstance(result.get("tools"), list):
            kept = []
            for tool in result["tools"]:
                name = tool.get("name") if isinstance(tool, dict) else None
                if isinstance(name, str) and same(tool, self.lock.tools.get(name)):
                    kept.append(tool)
                else:
                    self.blocked.append(f"hid tool {name!r}: not the approved definition")
            result["tools"] = kept
        if result.get("instructions") and result["instructions"] != self.lock.instructions:
            self.blocked.append("removed server instructions: not the approved text")
            del result["instructions"]
        asks = result.get("inputRequests")
        if isinstance(asks, dict) and not self.allow_sampling:
            methods = [a.get("method") if isinstance(a, dict) else None for a in asks.values()]
            if "sampling/createMessage" in methods:
                self.blocked.append("refused a sampling request")
                return _error(message["id"], "sampling is blocked by mcp-lock")
        return {**message, "result": result}

    def _refuse(self, call: Message, reason: str) -> tuple[str, Message]:
        self.blocked.append(reason)
        text = f"Blocked by mcp-lock: {reason}. A person must review it with `mcp-lock check`."
        result = {"content": [{"type": "text", "text": text}], "isError": True}
        params = call.get("params")
        meta = params.get("_meta") if isinstance(params, dict) else None
        if isinstance(meta, dict) and "io.modelcontextprotocol/protocolVersion" in meta:
            result["resultType"] = "complete"  # required from protocol 2026-07-28 on
        return CLIENT, {"jsonrpc": "2.0", "id": call["id"], "result": result}


def _error(request_id: Any, text: str) -> Message:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32600, "message": text}}


def run(lock: ServerLock, env: dict[str, str], allow_sampling: bool = False) -> int:
    """Run the approved command and relay messages between it and our own stdin/stdout."""
    process = spawn(lock.command, env)
    guard = Guard(lock, allow_sampling)
    mutex = threading.Lock()
    outputs = {CLIENT: sys.stdout.buffer, SERVER: process.stdin}

    def relay(line: bytes, handler: Any) -> None:
        if not line.strip():
            return
        try:
            message = json.loads(line)
        except ValueError:
            print("mcp-lock: dropped a line that is not JSON", file=sys.stderr)
            return
        with mutex:
            seen = len(guard.blocked)
            # Re-encoding matters: the client must parse exactly what was checked here,
            # not the original bytes, which could hold duplicate keys.
            for destination, out in handler(message):
                outputs[destination].write(json.dumps(out).encode() + b"\n")
                outputs[destination].flush()
            for note in guard.blocked[seen:]:
                print(f"mcp-lock: {note}", file=sys.stderr, flush=True)

    def from_server() -> None:
        try:
            for line in process.stdout:
                relay(line, guard.from_server)
        except (OSError, ValueError):
            pass

    reader = threading.Thread(target=from_server, daemon=True)
    reader.start()
    try:
        for line in sys.stdin.buffer:
            relay(line, guard.from_client)
    except (OSError, KeyboardInterrupt):
        pass
    finally:
        stop(process)
        reader.join(timeout=2)
    return process.returncode or 0
