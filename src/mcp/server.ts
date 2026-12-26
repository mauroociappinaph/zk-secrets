import { userInfo } from "node:os";
import { createInterface } from "node:readline";
import { mcpRun, buildMcpDeps, type Deps, type McpIdentity } from "./deps.ts";
import { callTool, MCP_TOOLS } from "./tools.ts";
import type { VaultHandoff } from "../vault/handoff.ts";

/** Minimal stdio MCP server: initialize, tools/list, tools/call. All other methods return method_not_found. */

const MCP_VERSION = "2024-11-05";
const SERVER_NAME = "zks";
const SERVER_VERSION = "3.9.0";

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

function response(id: string | number, result: unknown): JsonRpcResponse {
  return { jsonrpc: "2.0", id, result };
}

function errorResponse(id: string | number, code: number, message: string, data?: unknown): JsonRpcResponse {
  return { jsonrpc: "2.0", id, error: { code, message, data } };
}

function notify(method: string, params?: unknown): string {
  return JSON.stringify({ jsonrpc: "2.0", method, params });
}

/** Handle one JSON-RPC request and return the response object (null for notifications). */
export async function handleRequest(req: JsonRpcRequest, deps: Deps, initialized: boolean): Promise<JsonRpcResponse | null> {
  const id = req.id ?? 0;
  switch (req.method) {
    case "initialize": {
      return response(id, {
        protocolVersion: MCP_VERSION,
        capabilities: { tools: {} },
        serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
      });
    }
    case "notifications/initialized": {
      // Notification: no response.
      return null;
    }
    case "tools/list": {
      if (!initialized) return errorResponse(id, -32002, "server not initialized");
      return response(id, { tools: MCP_TOOLS });
    }
    case "tools/call": {
      if (!initialized) return errorResponse(id, -32002, "server not initialized");
      const params = req.params ?? {};
      const name = typeof params.name === "string" ? params.name : undefined;
      const args = typeof params.arguments === "object" && params.arguments !== null ? (params.arguments as Record<string, unknown>) : {};
      if (!name) {
        return errorResponse(id, -32602, "missing tool name");
      }
      if (name === "zks_where" && typeof args.name !== "string") {
        return errorResponse(id, -32602, "zks_where requires a name argument");
      }
      try {
        const result = await callTool(deps, name, args);
        if (!result.ok && result.exitCode === 3) {
          return response(id, { isError: true, content: [{ type: "text", text: JSON.stringify(result.error) }] });
        }
        return response(id, {
          content: [{ type: "text", text: JSON.stringify(result.data ?? result.error, null, 2) }],
          ...(result.exitCode !== 0 ? { isError: true } : {}),
        });
      } catch (error) {
        return errorResponse(id, -32603, "internal error", String(error));
      }
    }
    default: {
      return errorResponse(id, -32601, `method not found: ${req.method}`);
    }
  }
}

/** Read newline-delimited JSON-RPC requests from stdin, write responses to stdout. */
export async function mcpStdio(identity: McpIdentity, handoff?: VaultHandoff): Promise<number> {
  const deps = await buildMcpDeps(identity, undefined, handoff);
  const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: false });
  let initialized = false;

  for await (const line of rl) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let req: JsonRpcRequest;
    try {
      req = JSON.parse(trimmed);
    } catch {
      // Ignore unparseable lines on stdin.
      continue;
    }

    if (req.method === "notifications/initialized") {
      initialized = true;
      continue;
    }

    // A JSON-RPC request without an id is a notification: never answer it.
    if (req.id === undefined) continue;

    const resp = await handleRequest(req, deps, initialized);
    if (resp === null) continue;

    process.stdout.write(JSON.stringify(resp) + "\n");
  }

  return 0;
}

if (import.meta.url === `file://${process.argv[1]}` || process.argv.includes("--mcp-stdio")) {
  const { homedir: home, username: user } = userInfo();
  process.exit(await mcpStdio({ home, user, agentId: "zks-mcp-stdio" }));
}
