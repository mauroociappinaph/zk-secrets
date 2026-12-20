import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { buildMcpDeps } from "../src/mcp/deps.ts";
import { handleRequest, type JsonRpcResponse } from "../src/mcp/server.ts";
import { callTool, MCP_TOOLS } from "../src/mcp/tools.ts";
import { run } from "../src/run.ts";
import { fakeKeychain, harness, parse } from "./helpers.ts";

test("MCP tools/list returns all expected tools", () => {
  const names: string[] = MCP_TOOLS.map((t) => t.name);
  for (const name of [
    "zks_version",
    "zks_init",
    "zks_validate",
    "zks_plan",
    "zks_apply",
    "zks_inventory",
    "zks_where",
    "zks_auth_status",
    "zks_audit_list",
    "zks_audit_verify",
    "zks_doctor",
    "zks_capture_recipes",
  ]) {
    assert.ok(names.includes(name), `missing tool ${name}`);
  }
});

test("MCP zks_version returns the zks version", async () => {
  const h = harness({});
  const deps = await buildMcpDeps({ home: h.dir, user: "tester", agentId: "test" });
  const result = await callTool(deps, "zks_version", {});
  assert.equal(result.ok, true);
  assert.equal((result.data as { version: string }).version, "3.3.0");
});

test("MCP zks_validate with missing policy file returns usage error", async () => {
  const h = harness({});
  const deps = await buildMcpDeps({ home: h.dir, user: "tester", agentId: "test" });
  const result = await callTool(deps, "zks_validate", { policy: `${h.dir}/nonexistent.json` });
  assert.equal(result.ok, false);
  assert.equal(result.exitCode, 2);
  assert.ok(result.error);
  assert.equal(result.error.code, "invalid_policy");
});

test("MCP zks_apply returns not_approved (no dialog in MCP)", async () => {
  const h = harness({});
  const deps = await buildMcpDeps({ home: h.dir, user: "tester", agentId: "test" });
  const result = await callTool(deps, "zks_apply", {});
  assert.equal(result.ok, false);
  assert.equal(result.exitCode, 3);
  assert.ok(result.error);
  assert.equal(result.error.code, "not_approved");
  assert.ok(result.error.message.includes("dialog"));
});

test("MCP zks_capture_login returns not_approved", async () => {
  const h = harness({});
  const deps = await buildMcpDeps({ home: h.dir, user: "tester", agentId: "test" });
  const result = await callTool(deps, "zks_capture_login", {});
  assert.equal(result.ok, false);
  assert.equal(result.exitCode, 3);
  assert.ok(result.error);
  assert.equal(result.error.code, "not_approved");
});

test("MCP zks_capture_recipes returns all recipes", async () => {
  const h = harness({});
  const deps = await buildMcpDeps({ home: h.dir, user: "tester", agentId: "test" });
  const result = await callTool(deps, "zks_capture_recipes", {});
  assert.equal(result.ok, true);
  const data = result.data as { recipes: Array<{ name: string }> };
  const recipes = data.recipes;
  assert.ok(Array.isArray(recipes));
  assert.ok(recipes.length >= 9);
  const names = recipes.map((r) => r.name);
  assert.ok(names.includes("hostgator"));
  assert.ok(names.includes("cpanel"));
  assert.ok(names.includes("github"));
  assert.ok(names.includes("vercel"));
  assert.ok(names.includes("railway"));
  assert.ok(names.includes("supabase"));
  assert.ok(names.includes("netlify"));
  assert.ok(names.includes("cloudflare"));
  assert.ok(names.includes("hostinger"));
});

test("MCP zks_doctor returns a report", async () => {
  const h = harness({});
  const deps = await buildMcpDeps({ home: h.dir, user: "tester", agentId: "test" }, fakeKeychain().keychain);
  const result = await callTool(deps, "zks_doctor", {});
  assert.equal(result.ok, true);
  const data = result.data as { version?: string; platform?: string };
  assert.equal(data.version, "3.3.0");
  assert.equal(data.platform, process.platform);
});

test("MCP zks_init --detect creates a policy file", async () => {
  const h = harness({ files: { "vercel.json": JSON.stringify({ projectId: "prj_abc", orgId: "team_xyz" }), ".env.example": "API_KEY=REPLACE_ME" } });
  const deps = await buildMcpDeps({ home: h.dir, user: "tester", agentId: "test", cwd: h.dir });
  const result = await callTool(deps, "zks_init", { detect: true, project: "test-project" });
  assert.equal(result.ok, true);
  const data = result.data as { created?: string; detected?: string[] };
  assert.ok(data.created);
  assert.ok(Array.isArray(data.detected));
});

test("MCP zks_plan with missing policy returns usage error", async () => {
  const h = harness({});
  const deps = await buildMcpDeps({ home: h.dir, user: "tester", agentId: "test" });
  const result = await callTool(deps, "zks_plan", { policy: `${h.dir}/nonexistent.json` });
  assert.equal(result.ok, false);
  assert.equal(result.exitCode, 2);
});

test("MCP zks_where with unknown variable returns ok", async () => {
  // Its own policy and cwd: without them the test read whatever zks.policy.json the repository root had.
  const policy = { version: 1, project: "acme", targets: { gh: { provider: "github", repo: "acme/web" } }, variables: { PLAIN: { sensitive: false, value: "x", targets: ["gh"] } } };
  const h = harness({});
  writeFileSync(join(h.dir, "zks.policy.json"), JSON.stringify(policy));
  const deps = await buildMcpDeps({ home: h.dir, user: "tester", agentId: "test", cwd: h.dir });
  const result = await callTool(deps, "zks_where", { name: "DOES_NOT_EXIST" });
  assert.equal(result.ok, true);
  const data = result.data as { name?: string; managed?: unknown[]; unmanaged?: unknown[]; consumers?: unknown[] };
  assert.equal(data.name, "DOES_NOT_EXIST");
});

test("MCP zks_auth_status returns token status", async () => {
  const h = harness({});
  const deps = await buildMcpDeps({ home: h.dir, user: "tester", agentId: "test" }, fakeKeychain().keychain);
  const result = await callTool(deps, "zks_auth_status", {});
  assert.equal(result.ok, true);
  const data = result.data as { ok?: boolean; tokens?: Record<string, boolean> };
  assert.equal(data.ok, true);
  assert.ok(data.tokens);
});

test("MCP protocol: initialize returns protocol version and server info", async () => {
  const h = harness({});
  const deps = await buildMcpDeps({ home: h.dir, user: "tester", agentId: "test" });
  const res = await handleRequest({ jsonrpc: "2.0", id: 1, method: "initialize" }, deps, false);
  assert.ok(res?.result);
  const result = res.result as { protocolVersion: string; capabilities: { tools: unknown }; serverInfo: { name: string; version: string } };
  assert.equal(result.protocolVersion, "2024-11-05");
  assert.ok(result.capabilities.tools);
  assert.equal(result.serverInfo.name, "zks");
  assert.equal(result.serverInfo.version, "3.3.0");
});

test("MCP protocol: tools/list before initialize is refused", async () => {
  const h = harness({});
  const deps = await buildMcpDeps({ home: h.dir, user: "tester", agentId: "test" });
  const res = await handleRequest({ jsonrpc: "2.0", id: 2, method: "tools/list" }, deps, false);
  assert.equal(res?.error?.code, -32002);
});

test("MCP protocol: tools/list after initialize returns the tool catalogue", async () => {
  const h = harness({});
  const deps = await buildMcpDeps({ home: h.dir, user: "tester", agentId: "test" });
  const res = await handleRequest({ jsonrpc: "2.0", id: 3, method: "tools/list" }, deps, true);
  const result = res?.result as { tools: Array<{ name: string; inputSchema: { type: string } }> };
  assert.equal(result.tools.length, MCP_TOOLS.length);
  for (const tool of result.tools) {
    assert.equal(tool.inputSchema.type, "object");
  }
});

test("MCP protocol: unknown method returns method_not_found", async () => {
  const h = harness({});
  const deps = await buildMcpDeps({ home: h.dir, user: "tester", agentId: "test" });
  const res = await handleRequest({ jsonrpc: "2.0", id: 4, method: "resources/list" }, deps, true);
  assert.equal(res?.error?.code, -32601);
});

test("MCP protocol: zks_where without a name returns invalid params", async () => {
  const h = harness({});
  const deps = await buildMcpDeps({ home: h.dir, user: "tester", agentId: "test" });
  const res = await handleRequest({ jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "zks_where", arguments: {} } }, deps, true);
  assert.equal(res?.error?.code, -32602);
});

test("MCP protocol: tools/call zks_apply returns an isError not_approved content", async () => {
  const h = harness({});
  const deps = await buildMcpDeps({ home: h.dir, user: "tester", agentId: "test" });
  const res = await handleRequest({ jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "zks_apply", arguments: {} } }, deps, true);
  assert.ok(res?.result);
  const result = res.result as { isError: boolean; content: Array<{ text: string }> };
  assert.ok(result.content);
  assert.equal(result.isError, true);
  assert.match(result.content[0]!.text, /not_approved/);
});

test("MCP stdio: the server answers initialize, tools/list and tools/call over stdin/stdout", async () => {
  const cli = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
  const child = spawn(process.execPath, [cli, "mcp"], { stdio: ["pipe", "pipe", "pipe"] });
  const responses: JsonRpcResponse[] = [];
  let buffer = "";
  child.stdout.on("data", (chunk: Buffer) => {
    buffer += chunk.toString("utf8");
    let index = buffer.indexOf("\n");
    while (index >= 0) {
      const line = buffer.slice(0, index).trim();
      buffer = buffer.slice(index + 1);
      if (line) responses.push(JSON.parse(line) as JsonRpcResponse);
      index = buffer.indexOf("\n");
    }
  });
  child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" })}\n`);
  child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);
  child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" })}\n`);
  child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "zks_version", arguments: {} } })}\n`);
  child.stdin.end();

  const exitCode = await new Promise<number>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("MCP server did not exit")), 15000);
    child.on("error", reject);
    child.on("exit", (code) => {
      clearTimeout(timer);
      resolve(code ?? -1);
    });
  });

  assert.equal(exitCode, 0);
  assert.equal(responses.length, 3);
  assert.ok(responses[0]);
  assert.ok(responses[1]);
  assert.ok(responses[2]);
  const init = responses[0].result as { protocolVersion: string; serverInfo: { name: string } };
  assert.equal(init.protocolVersion, "2024-11-05");
  assert.equal(init.serverInfo.name, "zks");
  const list = responses[1].result as { tools: Array<{ name: string }> };
  assert.ok(list);
  assert.ok(list.tools.some((t) => t.name === "zks_version"));
  const call = responses[2].result as { content: Array<{ text: string }> };
  assert.ok(call);
  assert.ok(call.content);
  assert.match(call.content[0]!.text, /"version"/);
});

test("zks mcp starts the injected MCP server with the caller's identity and returns its exit code", async () => {
  const h = harness();
  const seen: Array<{ home: string; user: string; agentId: string }> = [];
  const out = await run(["mcp"], {
    ...h.deps,
    mcpStdio: async (identity) => {
      seen.push(identity);
      return 7;
    },
  });
  assert.deepEqual(seen, [{ home: h.deps.home, user: h.deps.user, agentId: h.deps.agentId }]);
  assert.equal(out.exitCode, 7);
  assert.equal(out.stdout, "");
});

test("zks mcp without an injected server fails with a clear error, not a crash", async () => {
  const h = harness();
  const out = await run(["mcp"], { ...h.deps, mcpStdio: undefined });
  assert.equal(out.exitCode, 1);
  assert.deepEqual(parse(out.stdout), {
    ok: false,
    error: { code: "internal", message: "the MCP server is not available in this build" },
  });
});
