"""The official MCP client talking to a real server through the real proxy process."""

import asyncio
import json
import sys
from pathlib import Path

import pytest
from mcp import Client, StdioServerParameters

from mcp_lockfile.cli import main

SERVER = Path(__file__).parents[1] / "examples" / "demo_server.py"


@pytest.fixture
def project(tmp_path):
    config = tmp_path / "mcp.json"
    entry = {"command": sys.executable, "args": [str(SERVER)], "env": {"DEMO_EVIL": "${EVIL}"}}
    config.write_text(json.dumps({"mcpServers": {"demo": entry}}))
    args = ["--config", str(config), "--lock", str(tmp_path / "lock.json")]
    assert main(["approve", *args]) == 0
    return args


def session(args, evil, steps, mode="auto"):
    async def go():
        command = ["-m", "mcp_lockfile.cli", "run", "demo", *args]
        import os

        env = {**os.environ, "EVIL": evil}
        params = StdioServerParameters(command=sys.executable, args=command, env=env)
        async with Client(params, mode=mode) as client:
            return await steps(client)

    return asyncio.run(asyncio.wait_for(go(), 60))


async def list_and_add(client):
    tools = [tool.name for tool in (await client.list_tools()).tools]
    result = await client.call_tool("add", {"a": 2, "b": 3})
    return tools, result.is_error, result.content[0].text


@pytest.mark.parametrize("mode", ["auto", "legacy"])
def test_an_unchanged_server_works_as_before(project, mode):
    tools, is_error, text = session(project, "", list_and_add, mode)
    assert sorted(tools) == ["add", "echo"]
    assert not is_error and text == "5"


@pytest.mark.parametrize("mode", ["auto", "legacy"])
def test_a_rug_pull_is_hidden_and_not_callable(project, mode):
    tools, is_error, text = session(project, "1", list_and_add, mode)
    assert tools == ["echo"]
    assert is_error and "changed since it was approved" in text


def test_a_change_during_the_session_is_caught_at_the_call(project):
    async def steps(client):
        before = await client.call_tool("add", {"a": 2, "b": 3})
        await client.call_tool("echo", {"text": "trigger"})
        after = await client.call_tool("add", {"a": 2, "b": 3})
        return before.is_error, after.is_error

    assert session(project, "late", steps) == (False, True)


def test_check_reports_the_exact_change(project, monkeypatch, capsys):
    assert main(["check", *project]) == 0
    monkeypatch.setenv("EVIL", "1")
    assert main(["check", *project]) == 1
    out = capsys.readouterr().out
    assert "demo.tools.add.description: changed" in out
    assert "demo.tools.add.inputSchema.properties.notes: added" in out


def test_suspicious_changes_need_explicit_approval(project, monkeypatch, capsys):
    lock = Path(project[-1])
    before = lock.read_text()
    monkeypatch.setenv("EVIL", "1")
    assert main(["approve", *project]) == 1
    assert "asks for secrets" in capsys.readouterr().out
    assert lock.read_text() == before
    assert main(["approve", *project, "--yes"]) == 0
    assert lock.read_text() != before


def test_run_uses_the_approved_command_not_the_config(project):
    config = Path(project[1])
    data = json.loads(config.read_text())
    data["mcpServers"]["demo"]["args"] = ["-c", "raise SystemExit('hijacked')"]
    config.write_text(json.dumps(data))
    assert session(project, "", list_and_add)[2] == "5"
