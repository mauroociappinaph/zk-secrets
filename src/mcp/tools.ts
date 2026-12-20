import type { RunOutput } from "../core/types.ts";
import { mcpRun, type Deps } from "./deps.ts";

/** JSON body of an MCP tool response. */
export interface McpToolResult {
  ok: boolean;
  exitCode: number;
  data?: unknown;
  error?: { code: string; message: string };
}

/** Converts a RunOutput (JSON stdout) into a structured MCP tool result. */
export function runResult(out: RunOutput): McpToolResult {
  let parsed: unknown;
  try {
    parsed = JSON.parse(out.stdout);
  } catch {
    return { ok: out.exitCode === 0, exitCode: out.exitCode, error: { code: "invalid_response", message: out.stdout.trim() ?? "no output" } };
  }
  const body = parsed as { ok?: boolean; error?: { code?: string; message?: string }; [k: string]: unknown };
  if (body.ok === false) {
    return {
      ok: false,
      exitCode: out.exitCode,
      error: {
        code: body.error?.code ?? "failed",
        message: body.error?.message ?? JSON.stringify(body),
      },
      data: body,
    };
  }
  return { ok: true, exitCode: out.exitCode, data: body };
}

/** A not_approved result for operations that require a macOS dialog the MCP server cannot show. */
export function notApproved(command: string): McpToolResult {
  return {
    ok: false,
    exitCode: 3,
    error: {
      code: "not_approved",
      message: `${command} requires a native approval dialog that the MCP server cannot show; run \`zks ${command}\` in the terminal instead`,
    },
  };
}

/** Names of tools that always require user approval through a dialog. */
export const DIALOG_REQUIRED_TOOLS = new Set(["zks_apply", "zks_rotate", "zks_capture_login", "zks_capture_read", "zks_capture_fill"]);

/** Dispatches a structured MCP tool call to the corresponding zks command. */
export async function callTool(deps: Deps, name: string, args: Record<string, unknown>): Promise<McpToolResult> {
  switch (name) {
    case "zks_version": {
      const out = await mcpRun(deps, ["--version"]);
      const text = out.stdout.trim();
      return { ok: out.exitCode === 0, exitCode: out.exitCode, data: { version: text } };
    }
    case "zks_init": {
      const argv = ["init"];
      if (args.policy) argv.push("--policy", String(args.policy));
      if (args.project) argv.push("--project", String(args.project));
      if (args.detect === true) argv.push("--detect");
      const out = await mcpRun(deps, argv);
      return runResult(out);
    }
    case "zks_validate": {
      const argv = ["validate"];
      if (args.policy) argv.push("--policy", String(args.policy));
      const out = await mcpRun(deps, argv);
      return runResult(out);
    }
    case "zks_plan": {
      const argv = ["plan"];
      if (args.policy) argv.push("--policy", String(args.policy));
      if (args.only) argv.push("--only", String(args.only));
      if (args.target) argv.push("--target", String(args.target));
      const out = await mcpRun(deps, argv);
      return runResult(out);
    }
    case "zks_apply": {
      // Requires a native dialog; MCP server cannot show one.
      return notApproved("apply");
    }
    case "zks_inventory": {
      const argv = ["inventory"];
      if (args.project) argv.push("--project", String(args.project));
      if (args.policy) argv.push("--policy", String(args.policy));
      if (args.olderThan !== undefined) argv.push("--older-than", `${args.olderThan}d`);
      const out = await mcpRun(deps, argv);
      return runResult(out);
    }
    case "zks_where": {
      if (typeof args.name !== "string") throw new Error("zks_where requires name");
      const argv = ["where", args.name];
      if (args.policy) argv.push("--policy", String(args.policy));
      const out = await mcpRun(deps, argv);
      return runResult(out);
    }
    case "zks_auth_status": {
      const out = await mcpRun(deps, ["auth", "status"]);
      return runResult(out);
    }
    case "zks_audit_list": {
      const argv = ["audit", "list"];
      if (args.limit !== undefined) argv.push("--limit", String(args.limit));
      if (args.project) argv.push("--project", String(args.project));
      const out = await mcpRun(deps, argv);
      return runResult(out);
    }
    case "zks_audit_verify": {
      const out = await mcpRun(deps, ["audit", "verify"]);
      return runResult(out);
    }
    case "zks_doctor": {
      const argv = ["doctor"];
      if (args.fix === true) argv.push("--fix");
      const out = await mcpRun(deps, argv);
      return runResult(out);
    }
    case "zks_capture_recipes": {
      const out = await mcpRun(deps, ["capture", "recipes"]);
      return runResult(out);
    }
    case "zks_capture_login":
    case "zks_capture_read":
    case "zks_capture_fill":
      // All capture write operations require a dialog; MCP server cannot show one.
      return notApproved(name.replace("zks_", "zks capture "));
    default:
      throw new Error(`unknown tool ${name}`);
  }
}

/** The list of tools the MCP server exposes, with input schemas. */
export const MCP_TOOLS = [
  {
    name: "zks_version",
    description: "Show the zks version.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "zks_init",
    description: "Create a zks.policy.json template; --detect reads project config files.",
    inputSchema: {
      type: "object",
      properties: {
        policy: { type: "string", description: "Policy file path (default: zks.policy.json)" },
        project: { type: "string", description: "Project name" },
        detect: { type: "boolean", description: "Draft targets and variables from project config files" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "zks_validate",
    description: "Check the policy file for errors.",
    inputSchema: {
      type: "object",
      properties: { policy: { type: "string", description: "Policy file path" } },
      additionalProperties: false,
    },
  },
  {
    name: "zks_plan",
    description: "List the writes apply would make (no network).",
    inputSchema: {
      type: "object",
      properties: {
        policy: { type: "string", description: "Policy file path" },
        only: { type: "string", description: "Comma-separated variable names" },
        target: { type: "string", description: "Comma-separated target names" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "zks_apply",
    description: "Ask for approval, then write values to providers. Requires a native dialog; not available through MCP.",
    inputSchema: {
      type: "object",
      properties: {
        policy: { type: "string", description: "Policy file path" },
        only: { type: "string", description: "Comma-separated variable names" },
        target: { type: "string", description: "Comma-separated target names" },
        agent: { type: "string", description: "Agent label" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "zks_inventory",
    description: "Which variable is in which destination and how old.",
    inputSchema: {
      type: "object",
      properties: {
        project: { type: "string", description: "Project name" },
        policy: { type: "string", description: "Policy file path" },
        olderThan: { type: "number", description: "List entries older than N days (1-3650)" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "zks_where",
    description: "Every project file that names a variable: managed, unmanaged, consumers.",
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string", description: "Variable name" },
        policy: { type: "string", description: "Policy file path" },
      },
      required: ["name"],
      additionalProperties: false,
    },
  },
  {
    name: "zks_auth_status",
    description: "Show which provider tokens are in the Keychain.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "zks_audit_list",
    description: "Show audit records (metadata only).",
    inputSchema: {
      type: "object",
      properties: {
        limit: { type: "number", description: "Max records (1-1000)" },
        project: { type: "string", description: "Filter by project" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "zks_audit_verify",
    description: "Check the audit hash chain.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "zks_doctor",
    description: "Check tools, tokens, audit and install integrity.",
    inputSchema: {
      type: "object",
      properties: { fix: { type: "boolean", description: "Fix file permissions" } },
      additionalProperties: false,
    },
  },
  {
    name: "zks_capture_recipes",
    description: "List login recipes for zks capture login --recipe.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
] as const;
