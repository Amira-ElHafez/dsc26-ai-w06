# AI usage

## Tools I used, and for what

- **ChatGPT:** helped me understand the task and implement the four files I had to write: `retrieval.py`, `tools.py`, `server.py`, and `agent.py`.
- I used it to review the required edge cases, including runbook ranking, inclusive alert time windows, strict tool-argument validation, safe handling of untrusted alert text, and citation filtering.
- I reviewed the generated code and this documentation before including them in the submission.

## Whether my assistant produced MCP v1 code, and how I noticed

My assistant did **not** leave the implementation using the MCP v1 `FastMCP` import. The server uses `from mcp.server import MCPServer` and registers the tools with `@server.tool()`, as required for the MCP SDK v2 used by this task. I checked the import against the starter instructions, which explicitly warn that `FastMCP` is v1 code and is incompatible with `mcp 2.2.0`.

## One hostile model move I thought of that the spec does not mention

A model might try to smuggle an extra argument into an otherwise valid tool call, such as calling `lookup_asset` with both `host` and an unexpected `close_alert` field. The loop checks the arguments against the tool schema, rejects additional properties, returns an `invalid arguments` tool result, and does not execute the tool. This keeps an unexpected model instruction from becoming an unintended tool action.
