# LM Studio MCP Shell (Tool-based Approval)

A minimal **MCP (Model Context Protocol)** server for **LM Studio** that lets a local LLM:

- propose shell commands and run them **only after explicit approval** (two-step tool workflow)
- propose file edits and write them **only after explicit approval**
- read files and list directories (read-only)

It is designed to be auditable and conservative:

- **No interactive confirmation** in the server process: approvals happen via tools (`approve_*`).
- Command **risk analysis** is performed on every proposal.
- `sudo` is always flagged **critical**.
- Requests are **single-use** and **expire (TTL)**.
- Command execution has a **timeout** and **stdout/stderr truncation**.

## Security warning

This server can execute arbitrary commands and write arbitrary files **on your machine** once you approve them. Even with approvals and risk heuristics, this is powerful.

Recommendations:

- Run it as a normal user (not root).
- Keep your model and prompts conservative.
- Consider enabling hard-blocking for critical commands (see below).

## Requirements

- Node.js **>= 18**
- LM Studio with MCP support enabled

## Install

```bash
git clone https://github.com/hbastidas/lmstudio-mcp-shell-approval
cd lmstudio-mcp-shell-approval
npm install
```

## Run (stdio MCP server)

```bash
node mcp-shell-server.js
```

LM Studio will usually start it for you via `mcp.json` (next section), so you may not need to run it manually.

## LM Studio configuration (`mcp.json`)

In LM Studio, open/create `mcp.json` and add:

```json
{
  "mcpServers": {
    "shell-approval": {
      "command": "node",
      "args": ["/ABS/PATH/TO/lmstudio-mcp-shell-approval/mcp-shell-server.js"],
      "env": {
        "MCP_REQUEST_TTL_MS": "180000",
        "MCP_DEFAULT_TIMEOUT_S": "60",
        "MCP_MAX_STDOUT_BYTES": "524288",
        "MCP_MAX_STDERR_BYTES": "524288",
        "MCP_HARD_BLOCK_CRITICAL": "0"
      }
    }
  }
}
```

Replace `/ABS/PATH/TO/...` with the absolute path on your machine.

## Tools

### Commands (two-step approval)

1) `propose_command({ cmd, cwd?, timeout_s? })`
- Returns `request_id`, risk analysis, and an expiration time.

2) `approve_command({ request_id })`
- Executes **exactly** the previously proposed command.
- The command/cwd/timeout cannot be modified at approval time.

### File writing (two-step approval)

1) `propose_write_file({ path, content, mode })`

2) `approve_write_file({ request_id })`

### Read-only tools

- `read_file({ path })`
- `list_dir({ path })`

## Environment variables

- `MCP_REQUEST_TTL_MS` (default: 180000) — TTL for proposals
- `MCP_DEFAULT_TIMEOUT_S` (default: 60) — default command timeout
- `MCP_MAX_STDOUT_BYTES` (default: 524288)
- `MCP_MAX_STDERR_BYTES` (default: 524288)
- `MCP_HARD_BLOCK_CRITICAL` (default: 0) — if `1`, blocks execution of commands assessed as `critical` (even if approved)

## Suggested prompt/rules for your model

Use something like:

- For shell:
  1) call `propose_command`
  2) wait for my explicit approval of the returned `request_id`
  3) call `approve_command`

- For writing files:
  1) call `propose_write_file`
  2) wait for my explicit approval of the returned `request_id`
  3) call `approve_write_file`

## License

MIT
