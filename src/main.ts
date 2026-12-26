import { randomBytes } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { readAuditAnchor } from "./audit/anchor.ts";
import { createSheetsMirror } from "./audit/mirror.ts";
import { openAuditStore } from "./audit/store.ts";
import { createMacDialogs } from "./gate/dialog.ts";
import { memoizedLanguage } from "./gate/messages.ts";
import { createExec, createSpawnInherited, isExecutableFile } from "./platform/exec.ts";
import { createFileIo } from "./platform/files.ts";
import { checkIntegrity, checkOwnership } from "./platform/integrity.ts";
import { ZKS_KEYCHAIN_SERVICE, createKeychain } from "./platform/keychain.ts";
import { SYSTEM_LIBEXEC, installLayout, zksPaths } from "./platform/paths.ts";
import { fixPermissions } from "./platform/permissions.ts";
import { NO_PINS, TOOLS_FILE, TOOL_NAMES, parseToolPins, pinnedExec, resolveTools, sha256File, type ToolPaths, type ToolPins } from "./platform/tools.ts";
import { createTrustFile, lockVaultFile } from "./policy/trust-file.ts";
import { installedFile, type VaultHandoff } from "./vault/handoff.ts";
import { launcherActions } from "./vault/launcher.ts";
import { createVault, isLocked, itemWasProtected, vaultWasOn } from "./vault/vault.ts";
import { coversNothing, isTrustActive, loadTrust } from "./policy/trust.ts";
import { TOKEN_ACCOUNTS, run, type Deps, type ZksConfig } from "./run.ts";
import { createAwsClientFactory } from "./sinks/aws-clients.ts";
import { createSinks } from "./sinks/index.ts";
import { TokenBucketRateLimiter } from "./rate-limit/rate-limiter.ts";

const appRoot = join(dirname(fileURLToPath(import.meta.url)), "..");

/** <install>/tools.json from install.sh; a development checkout has none and looks on SAFE_PATH. */
function loadTools(): { tools: ToolPaths; pins: ToolPins; source: "tools.json" | "safe-path" } {
  let text: string | null = null;
  try {
    text = installedFile(appRoot, TOOLS_FILE).toString("utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") text = "";
  }
  return {
    tools: resolveTools(text, isExecutableFile),
    pins: text === null ? { ...NO_PINS } : parseToolPins(text),
    source: text === null ? "safe-path" : "tools.json",
  };
}

/** Per tool: "ok" (hash matches), "changed", "unpinned" (legacy tools.json or dev run) or "missing". */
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

export interface Identity {
  /** Real home and user name from the OS user database, never from the environment. */
  home: string;
  user: string;
  agentId: string;
}

/** Runs zks after cli.ts has sanitized process.env. */
export async function main(identity: Identity, handoff: VaultHandoff): Promise<number> {
  process.umask(0o077);
  const paths = zksPaths(identity.home);
  const readConfig = async (): Promise<ZksConfig> => {
    try {
      return JSON.parse(await readFile(paths.configFile, "utf8")) as ZksConfig;
    } catch {
      return {};
    }
  };
  const trustFile = createTrustFile(paths);
  const { tools, pins, source: toolsSource } = loadTools();
  // gh, op and ego-browser run only while their binary keeps the sha256 install.sh pinned.
  const exec = pinnedExec(createExec({ home: identity.home, user: identity.user }), tools, pins, {
    hashFile: sha256File,
    warn: (line) => void process.stderr.write(line),
  });
  const vault = createVault(createKeychain(exec), handoff, {
    ...launcherActions(exec, installLayout(appRoot, identity.home).launcher, identity.agentId),
    lock: () => lockVaultFile(paths),
    used: () => vaultWasOn(() => openAuditStore(paths.auditDb)),
    recorded: (item) => itemWasProtected(() => openAuditStore(paths.auditDb), item),
  });
  const { keychain } = vault;
  // The launcher runs node with a clean environment, so the language comes from the Mac's preferences, read only when a dialog is about to be shown.
  const lang = process.platform === "darwin" ? memoizedLanguage(exec) : "en";
  const pkg = JSON.parse(installedFile(appRoot, "package.json").toString("utf8")) as { version: string };

  const deps: Deps = {
    version: pkg.version,
    cwd: process.cwd(),
    user: identity.user,
    agentId: identity.agentId,
    now: () => new Date(),
    exec,
    tools,
    keychain,
    vault,
    human: createMacDialogs(exec, process.platform, lang),
    lang,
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
    ...trustFile,
    doctor: async () => {
      const which = async (tool: string) => (await exec("/usr/bin/which", [tool]).catch(() => null))?.code === 0;
      const tokens: Record<string, boolean> = {};
      for (const account of TOKEN_ACCOUNTS) tokens[account] = await keychain.has(ZKS_KEYCHAIN_SERVICE, account);
      const anchor = await readAuditAnchor(keychain).catch(() => null);
      const store = openAuditStore(paths.auditDb);
      const audit = { ...store.verify(anchor ?? undefined), anchored: anchor !== null };
      store.close();
      const trust = await loadTrust({ keychain, ...trustFile }).catch((error: unknown) => ({ valid: false, destinations: [], locked: isLocked(error) }));
      return {
        version: pkg.version,
        platform: process.platform,
        node: process.versions.node,
        approvalDialog: process.platform === "darwin" ? "macOS osascript" : "unavailable: every apply is denied",
        install: (() => {
          const layout = installLayout(appRoot, identity.home);
          const integrity = checkIntegrity(layout.integrityFile, appRoot);
          if (layout.mode === "user") return { root: appRoot, mode: layout.mode, ...integrity };
          // A system install is only "ok" while the user cannot modify it: root-owned, read-only.
          // The whole prefix: every version, bin/zks (the launcher) and integrity.json.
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
        trust: trust.valid ? "ok" : "locked" in trust && trust.locked ? "locked" : "invalid",
        // Only once the vault was turned on, so the report of an install without it stays the same.
        ...(vault.state !== "off" && vault.state !== "unsupported" ? { vault: vault.state } : {}),
        // A place may have several entries, one per approval.
        trustedDestinations: new Set(trust.destinations.filter((d) => isTrustActive(d, Date.now()) && !coversNothing(d)).map((d) => d.key)).size,
      };
    },
    fixPermissions: () => fixPermissions(paths),
    spawnInherited: createSpawnInherited({ home: identity.home, user: identity.user }),
    randomBytes,
    home: identity.home,
    fileIo: createFileIo(),
    mcpStdio: async (mcpIdentity) => (await import("./mcp/server.ts")).mcpStdio(mcpIdentity, handoff),
  };

  const out = await run(process.argv.slice(2), deps);
  process.stdout.write(out.stdout);
  return out.exitCode;
}
