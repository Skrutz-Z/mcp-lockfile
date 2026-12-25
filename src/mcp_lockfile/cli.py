"""Pin MCP tool definitions and agent skills, and enforce the pins at run time."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .connect import child_env, inspect, load_config
from .evaluate import report
from .lock import Change, LockError, Lockfile, diff_lockfiles, find_skills, hash_skill
from .proxy import run
from .scan import scan_lockfile


def live_state(config: Path | None, skills: Path | None) -> Lockfile:
    entries = load_config(config) if config else {}
    return Lockfile(
        servers={name: inspect(entry) for name, entry in entries.items()},
        skills={name: hash_skill(p) for name, p in find_skills(skills).items()} if skills else {},
    )


def show(value: Any) -> str:
    text = value if isinstance(value, str) else json.dumps(value)
    text = text.encode("ascii", "backslashreplace").decode()
    return text if len(text) <= 300 else text[:300] + "..."


def print_changes(changes: list[Change]) -> None:
    for change in changes:
        print(f"  {change.where}: {change.what}")
        if change.before is not None:
            print(f"    - {show(change.before)}")
        if change.after is not None:
            print(f"    + {show(change.after)}")


def cmd_approve(args: argparse.Namespace) -> int:
    live = live_state(args.config, args.skills)
    findings = scan_lockfile(live, args.skills)
    for finding in findings:
        print(f"  suspicious: {finding.where}: {finding.rule} ({show(finding.detail)})")
    changes: list[Change] = []
    if args.lock.exists():
        changes = diff_lockfiles(Lockfile.load(args.lock), live)
        print_changes(changes)
    if (findings or changes) and not args.yes:
        print("\nNothing was written. Review the lines above, then repeat with --yes to approve.")
        return 1
    live.save(args.lock)
    tools = sum(len(server.tools) for server in live.servers.values())
    print(f"Locked {len(live.servers)} server(s), {tools} tool(s), {len(live.skills)} skill(s).")
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    changes = diff_lockfiles(Lockfile.load(args.lock), live_state(args.config, args.skills))
    if not changes:
        print("Everything matches the lockfile.")
        return 0
    print(f"{len(changes)} difference(s) from what was approved:")
    print_changes(changes)
    return 1


def cmd_run(args: argparse.Namespace) -> int:
    lock = Lockfile.load(args.lock)
    if args.server not in lock.servers:
        raise LockError(f"{args.server!r} is not in {args.lock}")
    approved = lock.servers[args.server]
    # Only values for approved environment names come from the config, never the command.
    entry = load_config(args.config).get(args.server, {}) if args.config else {}
    env = {name: value for name, value in entry.get("env", {}).items() if name in approved.env}
    return run(approved, child_env({"env": env}), args.allow_sampling)


def cmd_eval(args: argparse.Namespace) -> int:
    text, ok = report()
    print(text)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8", newline="\n")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-lock", description=__doc__)
    commands = parser.add_subparsers(required=True)

    def add(name: str, handler: Any, text: str) -> argparse.ArgumentParser:
        sub = commands.add_parser(name, help=text)
        sub.set_defaults(handler=handler)
        return sub

    approve = add("approve", cmd_approve, "record the current definitions as approved")
    approve.add_argument("--yes", action="store_true", help="approve despite changes or warnings")
    check = add("check", cmd_check, "fail if anything differs from the lockfile")
    proxy = add("run", cmd_run, "run one server behind the enforcing proxy")
    proxy.add_argument("server")
    proxy.add_argument("--allow-sampling", action="store_true")
    for sub in (approve, check, proxy):
        sub.add_argument("--config", type=Path, help="a file with an mcpServers object")
        sub.add_argument("--lock", type=Path, default=Path("mcp-lock.json"))
    for sub in (approve, check):
        sub.add_argument("--skills", type=Path, help="folder that contains skill folders")
    evaluate = add("eval", cmd_eval, "run the attack suite")
    evaluate.add_argument("--out", type=Path)

    args = parser.parse_args(argv)
    if args.handler in (cmd_approve, cmd_check) and not (args.config or args.skills):
        parser.error("give --config, --skills or both")
    try:
        return args.handler(args)
    except LockError as exc:
        print(f"mcp-lock: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
