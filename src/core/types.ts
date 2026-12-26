import type { AuditStore, Mirror } from "../audit/types.ts";
import type { HumanChannel } from "../gate/dialog.ts";
import type { LangSource } from "../gate/messages.ts";
import { DIALOG_LINE_LIMIT, MAX_WRITES_PER_DIALOG } from "./limits.ts";
import type { Exec, SpawnInherited } from "../platform/exec.ts";
import type { FileIo } from "../platform/files.ts";
import type { Keychain } from "../platform/keychain.ts";
import type { PermissionFix } from "../platform/permissions.ts";
import type { StampLimits } from "../platform/stamp.ts";
import type { ToolPaths } from "../platform/tools.ts";
import type { TrustStore } from "../policy/trust.ts";
import type { Provider } from "../policy/types.ts";
import type { TokenBucketRateLimiter } from "../rate-limit/rate-limiter.ts";
import type { AwsClientFactory, Sink } from "../sinks/types.ts";
import type { DbConnect } from "../sources/db-credential.ts";
import type { Vault } from "../vault/vault.ts";

// Shared types and constants of the command layer. A leaf module: it imports nothing from run.ts,
// mcp/ or services/, so none of them can form an import cycle through it.

export const EXIT_OK = 0;
export const EXIT_FAILED = 1;
export const EXIT_USAGE = 2;
export const EXIT_DENIED = 3;

/** One dialog must show every write in full; larger applies are refused, never truncated. */
export const MAX_OPERATIONS_PER_APPROVAL = MAX_WRITES_PER_DIALOG;
export const MAX_DIALOG_LINE = DIALOG_LINE_LIMIT;
export const MAX_DIALOG_TEXT = 6000;

export const TOKEN_ACCOUNTS = ["vercel", "railway", "supabase", "netlify", "sheets-hmac"] as const;
export type TokenAccount = (typeof TOKEN_ACCOUNTS)[number];
/** The zks token accounts `auth set|delete` and `capture read` take, as their refusals name them. */
export const TOKEN_ACCOUNTS_TEXT = `${TOKEN_ACCOUNTS.join(", ")}, or a cPanel token account cpanel_<user>_<host>[_<port>]`;

export interface ZksConfig {
  sheets?: { webhookUrl?: string };
  /** ego-browser profile for `zks capture --isolated`; never the default profile. */
  capture?: { profileId?: string };
}

export interface Deps {
  /** Opens a database connection for db-credential; tests inject a fake. */
  dbConnect?: DbConnect;
  version: string;
  cwd: string;
  user: string;
  agentId: string;
  now(): Date;
  exec: Exec;
  /** Absolute paths of ego-browser, gh and op (tools.json of the install); never a PATH lookup. */
  tools: ToolPaths;
  /** Always the keychain of `vault`: it opens protected items and keeps them protected. */
  keychain: Keychain;
  vault: Vault;
  human: HumanChannel;
  /** Language of the approval dialogs (the Mac's language, found the first time a dialog is shown, see memoizedLanguage); English when absent. */
  lang?: LangSource;
  fetch: typeof fetch;
  aws: AwsClientFactory;
  sinks: Record<Provider, Sink>;
  openAudit(): AuditStore;
  rateLimiter: TokenBucketRateLimiter;
  mirror: Mirror;
  readFile(path: string): Promise<Buffer>;
  /** Writes a file only if it does not exist yet. */
  createFile(path: string, data: string): Promise<boolean>;
  readConfig(): Promise<ZksConfig>;
  writeConfig(config: ZksConfig): Promise<void>;
  /** ~/.config/zks/trust.json as stored, or null when it does not exist; verified by policy/trust.ts. */
  readTrust: TrustStore["readTrust"];
  /** Replaces it atomically, mode 600; only while lockTrust() is held. */
  writeTrust: TrustStore["writeTrust"];
  lockTrust: TrustStore["lockTrust"];
  doctor(): Promise<Record<string, unknown>>;
  /** `zks doctor --fix`: directory and file modes of ~/.config/zks and ~/.local/state/zks only. */
  fixPermissions(): Promise<PermissionFix>;
  /** `zks run`: starts the approved command with inherited stdio and childEnv plus the injected values. */
  spawnInherited: SpawnInherited;
  randomBytes?: (size: number) => Buffer;
  /** The real home directory (from the OS user database): `zks capture file` allows ~/Downloads. */
  home: string;
  /** `zks capture file`: lstat, realpath, no-follow read and unlink. */
  fileIo: FileIo;
  /** `zks mcp`: starts the MCP stdio server. main.ts injects it, so run.ts never imports mcp/ (mcp/deps.ts imports run()). */
  mcpStdio?: (identity: { home: string; user: string; agentId: string }) => Promise<number>;
  /** `zks where`: most files read (default WHERE_MAX_FILES); tests lower it. */
  whereMaxFiles?: number;
  /** Longest walk of a folder that is stamped (default STAMP_LIMITS); tests lower it. */
  stampLimits?: StampLimits;
  /** `zks deploy`: absolute path of git or vercel; default a lookup on the fixed system PATH. */
  findTool?: (name: "git" | "vercel") => string | null;
  /** `zks deploy`: milliseconds between two reads while it waits; tests lower it. */
  deployWaitMs?: number;
  /** `zks deploy`: longest time of the check of the build output (default CHECK_MS); tests lower it. */
  deployCheckMs?: number;
}

export interface RunOutput {
  exitCode: number;
  stdout: string;
}

export class UsageError extends Error {}
