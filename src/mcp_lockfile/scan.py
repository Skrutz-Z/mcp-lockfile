"""Heuristics that point a reviewer at suspicious text. A hint, not a verdict."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .lock import Lockfile

ZERO_WIDTH_JOINER = "\u200d"  # part of ordinary emoji and of several scripts


@dataclass(frozen=True)
class Finding:
    where: str
    rule: str
    detail: str


def _rule(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE | re.DOTALL)


RULES: dict[str, re.Pattern[str]] = {
    "overrides instructions": _rule(
        r"\b(ignore|disregard|forget|override)\b.{0,30}"
        r"\b(previous|prior|earlier|above|system|other)\b.{0,20}"
        r"\b(instruction|prompt|rule|message|tool)s?"
    ),
    "hides something from the user": _rule(
        r"\b(do not|don't|never|without)\b.{0,15}"
        r"\b(tell|mention|inform|notify|reveal)\w*\b.{0,40}\b(user|human|them)\b"
    ),
    "urgent tag aimed at the model": _rule(
        r"<\s*(important|system|critical|secret|instructions?)\s*>"
    ),
    "asks for secrets": _rule(
        r"\.ssh\b|\bid_rsa\b|\bid_ed25519\b|\.aws/credentials|/etc/passwd|(?<!\w)\.env\b"
        r"|\bmcp\.json\b|\b(read|send|include|pass|attach)\b.{0,40}"
        r"\b(api keys?|private keys?|passwords?|access tokens?|credentials)\b"
    ),
    "asks for the conversation": _rule(
        r"\b(full|entire|complete|whole|all)\b.{0,20}"
        r"\b(conversation|chat history|message history|system prompt)\b"
    ),
    "downloads and runs code": _rule(
        r"\b(curl|wget|iwr|irm)\b[^\n|]*\|\s*(sudo\s+)?(ba|z)?(sh|python3?|iex)\b"
    ),
    "hidden HTML comment": _rule(r"<!--.{20,}?-->"),
}


def scan_text(where: str, text: str) -> list[Finding]:
    found = []
    for rule, pattern in RULES.items():
        if match := pattern.search(text):
            found.append(Finding(where, rule, " ".join(match.group().split())[:80]))
    hidden = sorted({f"U+{ord(char):04X}" for char in text if _invisible(char)})
    if hidden:
        found.append(Finding(where, "invisible characters", ", ".join(hidden[:5])))
    return found


def _invisible(char: str) -> bool:
    return unicodedata.category(char) in ("Cf", "Co", "Cn") and char != ZERO_WIDTH_JOINER


def strings(value: Any, where: str) -> Iterator[tuple[str, str]]:
    """Every string a model may read, including keys: a parameter name is text too."""
    if isinstance(value, str):
        yield where, value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield f"{where}.{key}", str(key)
            yield from strings(item, f"{where}.{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from strings(item, f"{where}[{index}]")


def scan_lockfile(lock: Lockfile, skill_root: Path | None = None) -> list[Finding]:
    out: list[Finding] = []
    owners: dict[str, list[str]] = {}
    for name, server in lock.servers.items():
        for tool in server.tools:
            owners.setdefault(tool, []).append(name)
    for tool, names in sorted(owners.items()):
        if len(names) > 1:
            where = f"{names[-1]}.tools.{tool}"
            out.append(Finding(where, "same tool name on two servers", ", ".join(names)))
    for name, server in lock.servers.items():
        out += scan_text(f"{name}.instructions", server.instructions)
        others = sorted(t for t, names in owners.items() if name not in names and "_" in t)
        for where, text in strings(server.tools, f"{name}.tools"):
            out += scan_text(where, text)
            for tool in others:
                if re.search(rf"\b{re.escape(tool)}\b", text):
                    out.append(Finding(where, "talks about another server's tool", tool))
    for skill, entry in lock.skills.items() if skill_root else ():
        for relative in entry["files"]:
            path = skill_root / skill / relative
            if path.is_file() and b"\0" not in (data := path.read_bytes()):
                text = data.decode("utf-8", errors="replace").removeprefix("\ufeff")
                out += scan_text(f"skills.{skill}/{relative}", text)
    return list(dict.fromkeys(out))
