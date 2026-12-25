# Contributing

Bug reports, new attacks and support for more transports are welcome.

## Setup

```bash
pip install -e ".[dev]"
ruff check . && ruff format . && pytest -q
```

## Adding an attack

Add a function to `ATTACKS` in `src/mcp_lockfile/evaluate.py`. It changes the demo server, and the test suite picks it up by itself. Attacks that get through are the most useful contribution.

## Commit messages

Use the imperative mood and keep the summary short, for example "Verify every page of the tool list".
