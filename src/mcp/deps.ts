import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { chmod, mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { openAuditStore } from "../audit/store.ts";
import { readAuditAnchor } from "../audit/anchor.ts";
import { createSheetsMirror } from "../audit/mirror.ts";
import { createExec, createSpawnInherited, isExecutableFile } from "../platform/exec.ts";
import { createFileIo } from "../platform/files.ts";
import { checkIntegrity, checkOwnership } from "../platform/integrity.ts";
import { ZKS_KEYCHAIN_SERVICE, createKeychain, type Keychain } from "../platform/keychain.ts";
import { SYSTEM_LIBEXEC, installLayout, zksPaths } from "../platform/paths.ts";
import { fixPermissions } from "../platform/permissions.ts";
import { NO_PINS, TOOLS_FILE, TOOL_NAMES, parseToolPins, pinnedExec, resolveTools, sha256File, type ToolPaths, type ToolPins } from "../platform/tools.ts";
import { isTrustActive, loadTrust, type TrustFile } from "../policy/trust.ts";
import { TokenBucketRateLimiter } from "../rate-limit/rate-limiter.ts";
import { TOKEN_ACCOUNTS, type Deps, type ZksConfig } from "../core/types.ts";
import { run } from "../run.ts";
import { createAwsClientFactory } from "../sinks/aws-clients.ts";
import { createSinks } from "../sinks/index.ts";

export type { Deps };

const appRoot = join(dirname(fileURLToPath(import.meta.url)), "..", "..");

function loadTools(): { tools: ToolPaths; pins: ToolPins; source: "tools.json" | "safe-path" } {
  let text: string | null = null;
  try {
    text = readFileSync(join(appRoot, TOOLS_FILE), "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") text = "";
  }
  return {
    tools: resolveTools(text, isExecutableFile),
    pins: text === null ? { ...NO_PINS } : parseToolPins(text),
    source: text === null ? "safe-path" : "tools.json",
  };
}

async function pinStatus(tools: ToolPaths, pins: ToolPins): Promise<Record<string, string>> {
  const names = TOOL_NAMES;
  const status: Record<string, string> = {};
  for (const key of Object.keys(names) as (keyof ToolPaths)[]) {
    const path = tools[key];
    const pin = pins[key];
    if (path === null) status[names[key]] = "missing";
    else if (pin === null) status[names[key]] = "unpinned";
    else status[names[key]] = (await sha256File(path).catch(() => null)) === pin ? "ok" : "changed";
  }
  return status;
}

export interface McpIdentity {
  home: string;
  user: string;
  agentId: string;
  cwd?: string;
}

/** Builds the same Deps as main.ts, but without macOS dialogs: human.approve always returns false,
 * so any operation requiring approval returns a structured not_approved result instead of a dialog. */
export async function buildMcpDeps(identity: McpIdentity, keychainOverride?: Keychain): Promise<Deps> {
  const paths = zksPaths(identity.home);
  const readConfig = async (): Promise<ZksConfig> => {
    try {
      return JSON.parse(await readFile(paths.configFile, "utf8")) as ZksConfig;
    } catch {
      return {};
    }
  };
  const readTrust = async (): Promise<TrustFile | null> => {
    let text: string;
    try {
      text = await readFile(paths.trustFile, "utf8");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw error;
    }
    try {
      return JSON.parse(text) as TrustFile;
    } catch {
      return { version: 1, destinations: [], mac: "" };
    }
  };
  const { tools, pins, source: toolsSource } = loadTools();
  const exec = pinnedExec(createExec({ home: identity.home, user: identity.user }), tools, pins, {
    hashFile: sha256File,
    warn: () => {},
  });
  // Tests pass their own Keychain: the real one needs macOS and would read the developer's items.
  const keychain = keychainOverride ?? createKeychain(exec);
  const pkg = JSON.parse(await readFile(join(appRoot, "package.json"), "utf8")) as { version: string };

  const deps: Deps = {
    version: pkg.version,
    cwd: identity.cwd ?? process.cwd(),
    user: identity.user,
    agentId: identity.agentId,
    now: () => new Date(),
    exec,
    tools,
    keychain,
    human: {
      unattended: true,
      // The MCP server has no GUI: every approval is refused. This matches the contract
      // that dialog-requiring operations return not_approved instead of showing a dialog.
      async approve() {
        return false;
      },
      async approveWithTrust() {
        return "deny";
      },
      async promptSecret() {
        return null;
      },
    },
    fetch: globalThis.fetch,
    aws: createAwsClientFactory(),
    sinks: createSinks(),
    openAudit: () => openAuditStore(paths.auditDb),
    rateLimiter: new TokenBucketRateLimiter(),
    mirror: createSheetsMirror({ fetch: globalThis.fetch, keychain, readConfig, now: () => new Date() }),
    readFile: (path) => readFile(path),
    createFile: async (path, data) => {
      try {
        await writeFile(path, data, { flag: "wx", mode: 0o644 });
        return true;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "EEXIST") return false;
        throw error;
      }
    },
    readConfig,
    writeConfig: async (config) => {
      await mkdir(paths.configDir, { recursive: true, mode: 0o700 });
      await writeFile(paths.configFile, `${JSON.stringify(config, null, 2)}\n`, { mode: 0o600 });
    },
    readTrust,
    writeTrust: async (file) => {
      await mkdir(paths.configDir, { recursive: true, mode: 0o700 });
      await writeFile(paths.trustFile, `${JSON.stringify(file, null, 2)}\n`, { mode: 0o600 });
      await chmod(paths.trustFile, 0o600);
    },
    doctor: async () => {
      const which = async (tool: string) => (await exec("/usr/bin/which", [tool]).catch(() => null))?.code === 0;
      const tokens: Record<string, boolean> = {};
      for (const account of TOKEN_ACCOUNTS) tokens[account] = await keychain.has(ZKS_KEYCHAIN_SERVICE, account);
      const anchor = await readAuditAnchor(keychain).catch(() => null);
      const store = openAuditStore(paths.auditDb);
      const audit = { ...store.verify(anchor ?? undefined), anchored: anchor !== null };
      store.close();
      const trust = await loadTrust({ keychain, readTrust, writeTrust: async () => undefined }).catch(() => ({ valid: false, destinations: [] }));
      return {
        version: pkg.version,
        platform: process.platform,
        node: process.versions.node,
        approvalDialog: "unavailable: every apply is denied",
        install: (() => {
          const layout = installLayout(appRoot, identity.home);
          const integrity = checkIntegrity(layout.integrityFile, appRoot);
          if (layout.mode === "user") return { root: appRoot, mode: layout.mode, ...integrity };
          const ownership = checkOwnership(SYSTEM_LIBEXEC);
          const status = integrity.status === "ok" && !ownership.ok ? "ownership" : integrity.status;
          return { root: appRoot, mode: layout.mode, ...integrity, status, ownership };
        })(),
        tools: {
          source: toolsSource,
          "ego-browser": tools.egoBrowser !== null && isExecutableFile(tools.egoBrowser),
          op: tools.op !== null && isExecutableFile(tools.op),
          gh: tools.gh !== null && isExecutableFile(tools.gh),
          docker: tools.docker !== null && isExecutableFile(tools.docker),
          aws: await which("aws"),
          pins: await pinStatus(tools, pins),
        },
        tokens,
        audit: { path: paths.auditDb, ...audit },
        mirror: { sheetsWebhook: Boolean((await readConfig()).sheets?.webhookUrl) },
        trust: trust.valid ? "ok" : "invalid",
        trustedDestinations: trust.destinations.filter((d) => isTrustActive(d, Date.now())).length,
      };
    },
    fixPermissions: () => fixPermissions(paths),
    spawnInherited: createSpawnInherited({ home: identity.home, user: identity.user }),
    randomBytes,
    home: identity.home,
    fileIo: createFileIo(),
  };

  return deps;
}

/** Runs one zks command against MCP-built deps and returns its stdout-parsed JSON result. */
export async function mcpRun(deps: Deps, argv: string[]): Promise<{ exitCode: number; stdout: string }> {
  return run(argv, deps);
}
