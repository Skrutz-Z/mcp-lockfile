"""The lockfile: what a person approved, and how that differs from what is there now."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

VERSION = 1
URL = re.compile(r"https?://[^\s)\"'<>\]]+")


class LockError(Exception):
    """The lockfile or config cannot be used."""


@dataclass(frozen=True)
class Change:
    where: str
    what: str
    before: Any = None
    after: Any = None


@dataclass
class ServerLock:
    command: list[str]
    env: list[str] = field(default_factory=list)
    instructions: str = ""
    tools: dict[str, dict[str, Any]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "command": self.command,
            "env": sorted(self.env),
            "instructions": self.instructions,
            "tools": dict(sorted(self.tools.items())),
        }


def canonical(definition: Any, key: str = "") -> str:
    """One stable string per meaning: key order and `required` order do not matter."""
    return json.dumps(_normalise(definition, key), sort_keys=True, ensure_ascii=True)


def _normalise(value: Any, key: str = "") -> Any:
    if isinstance(value, dict):
        return {k: _normalise(v, k) for k, v in value.items()}
    if isinstance(value, list):
        if key == "required" and all(isinstance(item, str) for item in value):
            return sorted(value)
        return [_normalise(item) for item in value]
    return value


def same(a: Any, b: Any) -> bool:
    return canonical(a) == canonical(b)


def diff_values(before: Any, after: Any, where: str, key: str = "") -> list[Change]:
    """Smallest readable list of changes between two JSON values."""
    if isinstance(before, dict) and isinstance(after, dict):
        out: list[Change] = []
        for name in sorted(before.keys() | after.keys()):
            path = f"{where}.{name}"
            if name not in after:
                out.append(Change(path, "removed", before=before[name]))
            elif name not in before:
                out.append(Change(path, "added", after=after[name]))
            else:
                out.extend(diff_values(before[name], after[name], path, name))
        return out
    if canonical(before, key) == canonical(after, key):
        return []
    return [Change(where, "changed", before=before, after=after)]


def diff_server(name: str, locked: ServerLock, live: ServerLock) -> list[Change]:
    return diff_values(locked.to_dict(), live.to_dict(), name)


def hash_skill(folder: Path) -> dict[str, Any]:
    """Fingerprint every file in a skill folder and list the remote pages it points to.

    A skill that says "follow the steps at https://..." can change without any file changing,
    so those links are recorded for a person to see. They cannot be pinned.
    """
    files: dict[str, str] = {}
    urls: set[str] = set()
    for path in sorted(folder.rglob("*")):
        relative = path.relative_to(folder).as_posix()
        if path.is_symlink():
            files[relative] = f"symlink:{path.readlink().as_posix()}"
            continue
        if not path.is_file():
            continue
        data = path.read_bytes()
        # Git may check text out with CRLF on Windows. That is not a change of content.
        if b"\0" not in data:
            data = data.replace(b"\r\n", b"\n")
            urls.update(URL.findall(data.decode("utf-8", errors="replace")))
        files[relative] = hashlib.sha256(data).hexdigest()
    return {"files": files, "remote_urls": sorted({url.rstrip(".,;:") for url in urls})}


def find_skills(root: Path) -> dict[str, Path]:
    return {p.parent.relative_to(root).as_posix(): p.parent for p in sorted(root.rglob("SKILL.md"))}


@dataclass
class Lockfile:
    servers: dict[str, ServerLock] = field(default_factory=dict)
    skills: dict[str, dict[str, Any]] = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path) -> Lockfile:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise LockError(f"{path} does not exist. Run `mcp-lock approve` first.") from None
        except json.JSONDecodeError as exc:
            raise LockError(f"{path} is not valid JSON: {exc}") from None
        if not isinstance(raw, dict) or raw.get("version") != VERSION:
            raise LockError(f"{path} is not a version {VERSION} lockfile")
        try:
            servers = {name: ServerLock(**entry) for name, entry in raw["servers"].items()}
            return cls(servers=servers, skills=raw["skills"])
        except (KeyError, TypeError, AttributeError) as exc:
            raise LockError(f"{path} is malformed: {exc}") from None

    def save(self, path: Path) -> None:
        data = {
            "version": VERSION,
            "servers": {name: s.to_dict() for name, s in sorted(self.servers.items())},
            "skills": dict(sorted(self.skills.items())),
        }
        # ASCII output on purpose: invisible characters show up as \uXXXX in code review.
        text = json.dumps(data, indent=2, ensure_ascii=True) + "\n"
        path.write_text(text, encoding="utf-8", newline="\n")


def diff_lockfiles(locked: Lockfile, live: Lockfile) -> list[Change]:
    out: list[Change] = []
    for name in sorted(locked.servers.keys() | live.servers.keys()):
        if name not in live.servers:
            out.append(Change(name, "server removed"))
        elif name not in locked.servers:
            out.append(Change(name, "server not approved", after=live.servers[name].command))
        else:
            out.extend(diff_server(name, locked.servers[name], live.servers[name]))
    out.extend(diff_values(locked.skills, live.skills, "skills"))
    return out
