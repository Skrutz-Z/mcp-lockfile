# Architecture

```text
approve / check:  config --> start each server --> list everything --> compare with mcp-lock.json

run:              client <--> Guard <--> server
                                |
                          mcp-lock.json
```

| Module | Job |
|---|---|
| `lock.py` | The file format, what counts as the same definition, and readable differences |
| `connect.py` | A minimal MCP client that reads what a server offers |
| `proxy.py` | `Guard` decides what passes. `run` moves the bytes. |
| `scan.py` | Hints for the reviewer |

## The lockfile holds definitions, not hashes

A hash tells you *that* something changed. The full definition tells you *what*, and a change shows up as a normal diff in a pull request. The file is written as pure ASCII, so invisible characters appear as `\u200b` instead of hiding in the review.

## What counts as the same

The whole tool object is compared, including fields this project has never heard of. Two things are ignored because they carry no meaning: the order of JSON keys and the order of names in `required`. The order of an `enum` is kept, since a model reads it.

## Every call is verified first

When the client calls a tool, the proxy holds the call and sends its own `tools/list` to the server. Only if the definition still matches is the call forwarded. This costs one extra local round trip per call. It also catches a server that changes without announcing it.

The check reads every page of the list. A server could otherwise put the approved definition on page one and a second tool with the same name on page two.

## Checks follow the shape of a message, not its method

Server instructions arrive in the answer to `initialize` in older protocol versions and to `server/discover` since 2026-07-28. Instead of knowing every method, `Guard` looks for `tools`, `instructions` and `inputRequests` in any result. A method added later cannot slip past.

## Messages are decoded and encoded again

JSON allows the same key twice, and parsers disagree about which one wins. If the proxy checked one reading and forwarded the original bytes, the client might see the other. So it always forwards its own encoding of what it checked.

Answers with an unknown id are dropped, and so are JSON-RPC batches, which the current protocol no longer has.

## No dependencies

The proxy speaks newline-separated JSON-RPC directly. A security tool with a large dependency tree would add to the supply chain it is meant to protect. The official SDK is used in the tests, where a real client talks to a real server through the real proxy in both protocol versions.
