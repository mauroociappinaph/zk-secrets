# zks v2.0.0: stdio MCP server

`zks mcp` exposes zks operations as Model Context Protocol tools over stdio, so any agent can call `plan`, `apply`, `capture`, `doctor`, etc. without a shell.

## Specs

**S1** — `zks mcp` starts a stdio MCP server that answers `initialize`, `tools/list` and `tools/call`. Quoted from the user's request: "zks mcp stdio server so any agent can call plan/apply/capture without a shell."

**S2** — The server exposes at least these tools, each mapping 1:1 to an existing zks command: `zks_init`, `zks_validate`, `zks_plan`, `zks_apply`, `zks_inventory`, `zks_where`, `zks_auth_status`, `zks_audit_list`, `zks_audit_verify`, `zks_doctor`, `zks_capture_recipes`, `zks_version`.

**S3** — Each tool accepts structured parameters (not a raw argv string) and returns structured JSON, never raw stdout.

**S4** — Operations that require a native approval dialog (`apply`, `rotate`, `capture login`, `capture read`, `capture fill`) return a structured `not_approved` result when run through the MCP server, because the server has no GUI. The error names the command and suggests running it in the terminal instead.

**S5** — Read-only operations (`validate`, `plan`, `inventory`, `where`, `auth_status`, `audit_list`, `audit_verify`, `doctor`, `capture_recipes`, `version`) work fully through the MCP server without a dialog.

**S6** — The server never prints secret values to stdout. All output is JSON metadata; the redactor scrubs any leaked value before it reaches the MCP response.

**S7** — The server uses the same `Deps` construction as `main.ts` (same keychain, same audit store, same tool pins, same trust store), so behavior is identical to the CLI.

## Tasks

T1 — Create `src/mcp/server.ts`: stdio MCP server with `initialize`, `tools/list`, `tools/call` (route: `src/mcp/server.ts`, commit)
T2 — Create `src/mcp/tools.ts`: tool registry mapping MCP tool names to `run()` calls with structured params (route: `src/mcp/tools.ts`, commit)
T3 — Create `src/mcp/deps.ts`: `Deps` builder for MCP context (no macOS dialogs; approvals return `not_approved`) (route: `src/mcp/deps.ts`, commit)
T4 — Add tests for MCP server (initialize, tools/list, tools/call for read-only tools) (route: `test/mcp.test.ts`, commit)
T5 — Add `zks mcp` command to `run.ts` dispatch and help text (route: `src/run.ts`, `src/help.ts`, commit)
T6 — Update README with `zks mcp` documentation (route: `README.md`, commit)
T7 — Update CHANGELOG with `[2.0.0]` entry (route: `CHANGELOG.md`, commit)
T8 — Bump version to 2.0.0, run `npm run check`, commit, push, tag `v2.0.0`, release, install (route: repo-wide, commit)

## Log

L1: hace el 1 solo para zks (user request: build the zks MCP server for v2.0.0)
