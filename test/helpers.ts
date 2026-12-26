import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import sodium from "libsodium-wrappers";
import { openAuditStore } from "../src/audit/store.ts";
import type { Mirror } from "../src/audit/types.ts";
import { MAX_DIALOG_LINE, MAX_DIALOG_TEXT } from "../src/core/types.ts";
import { MAX_LINES, sanitizeLine, type HumanChannel, type TrustDecision } from "../src/gate/dialog.ts";
import type { Lang } from "../src/gate/messages.ts";
import { createSpawnInherited, type Exec, type ExecOptions, type ExecResult } from "../src/platform/exec.ts";
import { createFileIo } from "../src/platform/files.ts";
import type { Keychain } from "../src/platform/keychain.ts";
import type { ToolPaths } from "../src/platform/tools.ts";
import { zksPaths } from "../src/platform/paths.ts";
import { lockTrustFile, lockVaultFile } from "../src/policy/trust-file.ts";
import type { RememberKind, TrustFile } from "../src/policy/trust.ts";
import type { Deps, ZksConfig } from "../src/run.ts";
import { TokenBucketRateLimiter } from "../src/rate-limit/rate-limiter.ts";
import { SecretBuffer } from "../src/secret/secret-buffer.ts";
import { createSinks } from "../src/sinks/index.ts";
import type { VaultHandoff } from "../src/vault/handoff.ts";
import { createVault, itemWasProtected, vaultWasOn } from "../src/vault/vault.ts";
import type { AwsClient, AwsClientFactory } from "../src/sinks/types.ts";

export const CANARY = "zks-canary-7f3a9c2e51d4";

await sodium.ready;
/** Test keypair standing in for a GitHub repository's Actions public key. */
export const GITHUB_KEYPAIR = sodium.crypto_box_keypair();
export const GITHUB_KEY_ID = "568250167242549743";
export const GITHUB_PUBLIC_KEY = sodium.to_base64(GITHUB_KEYPAIR.publicKey, sodium.base64_variants.ORIGINAL);
export const GH_TOKEN = "gho_testtoken123";

/** Absolute tool paths the harness resolves, as install.sh writes them to tools.json. */
export const TEST_TOOLS: ToolPaths = { egoBrowser: "/test/bin/ego-browser", gh: "/test/bin/gh", op: "/test/bin/op", docker: "/test/bin/docker" };

/** Opens a GitHub sealed box with the test keypair. */
export function openSealed(encryptedValue: string): string {
  const sealed = sodium.from_base64(encryptedValue, sodium.base64_variants.ORIGINAL);
  return sodium.to_string(sodium.crypto_box_seal_open(sealed, GITHUB_KEYPAIR.publicKey, GITHUB_KEYPAIR.privateKey));
}

/** What a healthy provider answers: GitHub public key, 201/204 on writes, 200 {} elsewhere. */
export function providerResponse(call: FetchCall): { status?: number; body?: unknown } {
  if (call.url.startsWith("https://api.github.com/")) {
    if (call.url.endsWith("/public-key")) return { body: { key_id: GITHUB_KEY_ID, key: GITHUB_PUBLIC_KEY } };
    return { status: call.init.method === "PUT" || call.init.method === "POST" ? 201 : 204 };
  }
  return {};
}

/** `gh auth token` answers with a test token; every other command succeeds silently. */
export function ghTokenExec(call: ExecCall): Partial<ExecResult> {
  if (call.command === TEST_TOOLS.gh && call.args[0] === "auth" && call.args[1] === "token") return { stdout: Buffer.from(`${GH_TOKEN}\n`) };
  return {};
}

const tempDirs: string[] = [];
process.on("exit", () => {
  for (const dir of tempDirs) rmSync(dir, { recursive: true, force: true });
});

/** A fresh directory under the system temp dir, removed when the test process exits. */
export function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "zks-test-"));
  tempDirs.push(dir);
  return dir;
}

export interface ExecCall {
  command: string;
  args: string[];
  input: string;
  env?: Record<string, string>;
}

export function fakeExec(handler: (call: ExecCall) => Partial<ExecResult> = () => ({})) {
  const calls: ExecCall[] = [];
  const exec: Exec = async (command: string, args: string[], options: ExecOptions = {}) => {
    const input = options.input === undefined ? "" : Buffer.from(options.input).toString("utf8");
    const call: ExecCall = { command, args: [...args], input, ...(options.env ? { env: { ...options.env } } : {}) };
    calls.push(call);
    const res = handler(call);
    return { code: res.code ?? 0, stdout: res.stdout ?? Buffer.alloc(0), stderr: res.stderr ?? Buffer.alloc(0) };
  };
  return { exec, calls };
}

export function fakeKeychain(items: Record<string, string> = {}) {
  const store = new Map(Object.entries(items));
  // Pre-seeded items count as created long ago; set() stamps the current time.
  const modified = new Map<string, Date>([...store.keys()].map((k) => [k, new Date(0)]));
  const keychain: Keychain = {
    async modifiedAt(service, account) {
      return store.has(`${service}/${account}`) ? (modified.get(`${service}/${account}`) ?? null) : null;
    },
    async get(service, account) {
      const v = store.get(`${service}/${account}`);
      return v === undefined ? null : SecretBuffer.fromString(v);
    },
    async set(service, account, value) {
      store.set(`${service}/${account}`, value.reveal());
      modified.set(`${service}/${account}`, new Date());
    },
    async remove(service, account) {
      return store.delete(`${service}/${account}`);
    },
    async has(service, account) {
      return store.has(`${service}/${account}`);
    },
  };
  return { keychain, store, modified };
}

export interface FetchCall {
  url: string;
  init: RequestInit;
  body: string;
}

export function fakeFetch(respond: (call: FetchCall) => { status?: number; body?: unknown } = () => ({})) {
  const calls: FetchCall[] = [];
  const fetchFn = (async (url: string | URL, init: RequestInit = {}) => {
    const call = { url: String(url), init, body: typeof init.body === "string" ? init.body : "" };
    calls.push(call);
    const res = respond(call);
    const status = res.status ?? 200;
    const text = res.body === undefined ? "{}" : typeof res.body === "string" ? res.body : JSON.stringify(res.body);
    const nullBody = status === 204 || status === 205 || status === 304;
    return new Response(nullBody ? null : text, { status, headers: { "content-type": "application/json" } });
  }) as typeof fetch;
  return { fetch: fetchFn, calls };
}

export interface AwsCall {
  client: "ssm" | "sm";
  command: string;
  input: Record<string, unknown>;
}

export function fakeAws(respond: (call: AwsCall) => unknown = () => ({})) {
  const calls: AwsCall[] = [];
  const client = (kind: AwsCall["client"]): AwsClient => ({
    async send(command: unknown) {
      const c = command as { constructor: { name: string }; input: Record<string, unknown> };
      const call = { client: kind, command: c.constructor.name, input: c.input };
      calls.push(call);
      return respond(call);
    },
  });
  const aws: AwsClientFactory = { ssm: () => client("ssm"), secretsManager: () => client("sm") };
  return { aws, calls };
}

export function fakeHuman(options: { approve?: boolean; prompt?: string | null; decision?: TrustDecision } = {}) {
  const approvals: string[][] = [];
  const prompts: string[] = [];
  /** Every dialog in order: its kind, title and text (prompts hold their message in `lines`). */
  const dialogs: Array<{ kind: "approve" | "approveWithTrust" | "promptSecret"; title: string; lines: string[]; remember?: RememberKind }> = [];
  const human: HumanChannel = {
    async approve(title, lines) {
      approvals.push(lines);
      dialogs.push({ kind: "approve", title, lines });
      return options.approve ?? true;
    },
    async approveWithTrust(title, lines, remember) {
      approvals.push(lines);
      dialogs.push({ kind: "approveWithTrust", title, lines, remember });
      return options.decision ?? ((options.approve ?? true) ? "once" : "deny");
    },
    async promptSecret(title, message) {
      prompts.push(message);
      dialogs.push({ kind: "promptSecret", title, lines: [message] });
      const v = options.prompt === undefined ? null : options.prompt;
      return v === null ? null : SecretBuffer.fromString(v);
    },
  };
  return { human, approvals, prompts, dialogs };
}

export interface TestHarness {
  deps: Deps;
  dir: string;
  auditDb: string;
  files: Map<string, string>;
  config: ZksConfig;
  exec: ReturnType<typeof fakeExec>;
  fetch: ReturnType<typeof fakeFetch>;
  aws: ReturnType<typeof fakeAws>;
  keychain: ReturnType<typeof fakeKeychain>;
  human: ReturnType<typeof fakeHuman>;
  mirrorCalls: number;
  /** In-memory ~/.config/zks/trust.json; null when the file does not exist. */
  trust: TrustFile | null;
}

export function harness(
  options: {
    policy?: unknown;
    files?: Record<string, string>;
    keychain?: Record<string, string>;
    approve?: boolean;
    prompt?: string | null;
    decision?: TrustDecision;
    /** Language of the dialogs; English unless a test says otherwise. */
    lang?: Lang;
    fetch?: Parameters<typeof fakeFetch>[0];
    exec?: Parameters<typeof fakeExec>[0];
    aws?: Parameters<typeof fakeAws>[0];
    /** What the launcher handed over; by default no protected launcher started zks. */
    vault?: VaultHandoff;
  } = {},
): TestHarness {
  const dir = tempDir();
  // Outside the folder commands run in, as the real one is: a remembered command covers that folder.
  const home = tempDir();
  const auditDb = join(home, "state", "audit.db");
  const files = new Map(Object.entries(options.files ?? {}).map(([k, v]) => [join(dir, k), v]));
  if (options.policy !== undefined) files.set(join(dir, "zks.policy.json"), JSON.stringify(options.policy));
  const exec = fakeExec(options.exec ?? ghTokenExec);
  const fetch = fakeFetch(options.fetch ?? providerResponse);
  const aws = fakeAws(options.aws);
  const keychain = fakeKeychain(options.keychain);
  const vault = createVault(keychain.keychain, options.vault ?? { state: "unsupported", key: null }, {
    lock: () => lockVaultFile(zksPaths(home)),
    used: () => vaultWasOn(() => h.deps.openAudit()),
    recorded: (item) => itemWasProtected(() => h.deps.openAudit(), item),
  });
  const human = fakeHuman({ approve: options.approve, prompt: options.prompt, decision: options.decision });
  const h: TestHarness = {
    dir,
    auditDb,
    files,
    config: {},
    exec,
    fetch,
    aws,
    keychain,
    human,
    mirrorCalls: 0,
    trust: null,
    deps: undefined as unknown as Deps,
  };
  const mirror: Mirror = {
    async sync(store) {
      h.mirrorCalls++;
      return { configured: false, pushed: 0, pending: store.pendingMirror(1000).length };
    },
  };
  h.deps = {
    version: "0.0.0-test",
    cwd: dir,
    user: "tester",
    agentId: "pi:test-session",
    now: () => new Date("2026-11-04T12:00:00.000Z"),
    exec: exec.exec,
    tools: { ...TEST_TOOLS },
    keychain: vault.keychain,
    vault,
    human: human.human,
    lang: options.lang ?? "en",
    fetch: fetch.fetch,
    aws: aws.aws,
    sinks: createSinks(),
    openAudit: () => openAuditStore(auditDb),
    rateLimiter: new TokenBucketRateLimiter(),
    mirror,
    readFile: async (path) => {
      const content = files.get(path);
      if (content === undefined) throw new Error("ENOENT");
      return Buffer.from(content);
    },
    createFile: async (path, data) => {
      if (files.has(path)) return false;
      files.set(path, data);
      return true;
    },
    readConfig: async () => h.config,
    writeConfig: async (config) => {
      h.config = config;
    },
    readTrust: async () => (h.trust === null ? null : structuredClone(h.trust)),
    writeTrust: async (file) => {
      h.trust = structuredClone(file);
    },
    lockTrust: () => lockTrustFile(zksPaths(home)),
    doctor: async () => ({ doctor: "fake" }),
    // Never the real fixer: it would chmod the user's ~/.config/zks.
    fixPermissions: async () => ({ fixed: [], failed: [] }),
    // Real spawn, used only by `zks run` tests with a fake child script in the temp dir.
    spawnInherited: createSpawnInherited({ home: dir, user: "tester" }),
    randomBytes: (n) => Buffer.alloc(n, 7),
    // A separate temp dir, so ~/Downloads is never the cwd; the real fs calls only touch temp dirs.
    home,
    fileIo: createFileIo(),
  };
  return h;
}

/** Every byte the audit store wrote: DB plus WAL/SHM files. */
export async function auditBytes(auditDb: string): Promise<string> {
  const parts = await Promise.all(
    ["", "-wal", "-shm"].map((suffix) => readFile(auditDb + suffix).then((b) => b.toString("latin1"), () => "")),
  );
  return parts.join("");
}

export function parse(stdout: string): Record<string, any> {
  return JSON.parse(stdout) as Record<string, any>;
}

/** Words a non-developer does not know; no approval dialog may use them (README: "What the approval dialogs say"). */
export const DIALOG_JARGON = [
  "target key", "audit anchor", "trusted destination", "origin", "Keychain item", "ego-browser", "TaskSpace",
  "derived", "rewritten", "kms", "roleArn", "skipDeploys", "sink", "anchor", "HMAC", "urlParams", "hash chain",
  // The Spanish equivalents of the same jargon.
  "origen", "ancla", "derivad", "reescrit", "destino de confianza", "elemento del Llavero",
];

/**
 * What every approval dialog must satisfy in both languages: within the line caps, printable text only
 * (sanitizing it changes nothing), no jargon, no value of a variable, and the language the Mac asked for.
 */
export function assertPlainDialog(dialog: { kind: string; title: string; lines: string[] }, lang: Lang, values: string[] = []): void {
  const where = `${lang} ${dialog.kind} "${dialog.title}"`;
  const text = `${dialog.title}\n${dialog.lines.join("\n")}`;
  assert.ok(dialog.title.length > 0 && dialog.title.length <= MAX_DIALOG_LINE, `${where}: title`);
  assert.ok(dialog.lines.length > 0 && dialog.lines.length <= MAX_LINES, `${where}: ${dialog.lines.length} lines`);
  for (const line of dialog.lines) assert.ok(line.length <= MAX_DIALOG_LINE, `${where}: line of ${line.length} characters: ${line}`);
  assert.ok(dialog.lines.join("\n").length <= MAX_DIALOG_TEXT, `${where}: too many characters`);
  for (const line of [dialog.title, ...dialog.lines]) assert.equal(sanitizeLine(line), line, `${where}: not printable text: ${line}`);
  for (const word of DIALOG_JARGON) {
    const pattern = new RegExp(`(^|[^\\p{L}])${word.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`, "iu");
    assert.doesNotMatch(text, pattern, `${where}: jargon "${word}"`);
  }
  for (const value of values) assert.ok(!text.includes(value), `${where}: a value is shown`);
  const first = dialog.lines[0]!;
  assert.match(first, lang === "es" ? /^(zks quiere|Escriba|Pegue)/ : /^(zks wants|Type|Paste)/, `${where}: wrong language: ${first}`);
  assert.match(dialog.title, /^zks: /, `${where}: title`);
  if (lang === "es") assert.doesNotMatch(dialog.title, /\b(approve|saving|running|replacing|type|save)\b/i, `${where}: English title`);
}
