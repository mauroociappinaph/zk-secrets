import { AUDIT_ANCHOR_ACCOUNT, readAuditAnchor, writeAuditAnchor } from "./audit/anchor.ts";
import { SHEETS_WEBHOOK_URL } from "./audit/mirror.ts";
import { AuditChangedError, canonicalJson, openAuditStore, computeHash } from "./audit/store.ts";
import type {
  ApprovalMode,
  AuditEntryInput,
  AuditRecord,
  AuditResult,
  AuditStore,
  MirrorResult,
  WrittenDestination,
} from "./audit/types.ts";
import { MAX_LINES, sanitizeLine, type TrustDecision } from "./gate/dialog.ts";
import { resolveMessages, type ConfigChange, type Dialog } from "./gate/messages.ts";
import { SAFE_PATH, resolveExecutable, type SpawnedChild } from "./platform/exec.ts";
import { zksPaths } from "./platform/paths.ts";
import { ZKS_KEYCHAIN_SERVICE } from "./platform/keychain.ts";
import type { PermissionFix } from "./platform/permissions.ts";
import { secondLimits, stampTree, workTreeRoot, type StampLimits } from "./platform/stamp.ts";
import { pinCommandFiles } from "./platform/tools.ts";
import { describeDestination, describeEffect, summarizeEffects } from "./policy/describe.ts";
import {
  commandOfTrustKey,
  commandTrustKey,
  coversNothing,
  describeTrustKey,
  isTrustActive,
  loadTrust,
  loginOfTrustKey,
  REMEMBER_CHOICES,
  rememberTrust,
  saveTrust,
  trustKeyOf,
  updateTrust,
  valueDigest,
  type TrustDuration,
  type TrustedDestination,
  type TrustedValue,
  type TrustFile,
  type TrustStore,
} from "./policy/trust.ts";
import {
  PROJECT_NAME,
  PolicyError,
  dependenciesOf,
  dependentsOf,
  describeSource,
  generatedDependencies,
  usesClipboard,
  planOperations,
  sourceKindOf,
  validatePolicy,
  valueSpecs,
  VARIABLE_NAME,
} from "./policy/validate.ts";
import { WHERE_MAX_FILES, isDotenvTemplate, scanProject, type Reference } from "./where/scan.ts";
import type { Operation, Policy, Provider, SourceSpec, TargetConfig } from "./policy/types.ts";
import { Redactor } from "./secret/redactor.ts";
import { SecretBuffer } from "./secret/secret-buffer.ts";
import { cpanelTokenOrigin } from "./sinks/cpanel.ts";
import { SinkError } from "./sinks/types.ts";
import { checkRateLimit } from "./rate-limit/rate-limiter.ts";
import { detectPolicy } from "./init/detect.ts";
import { bashCompletion, zshCompletion, fishCompletion } from "./completions/index.ts";
import { SourceError, clearClipboard, createResolver, readCa } from "./sources/resolve.ts";
import { sweepDbCredentials } from "./sources/db-credential.ts";
import { CAPTURE_PROFILE, capture, captureLogin, checkLogins } from "./services/capture-service.ts";
import { deploy } from "./services/deploy-service.ts";
import { vault } from "./services/vault-service.ts";
import { VaultError, isLocked } from "./vault/vault.ts";

import {
  EXIT_OK,
  EXIT_FAILED,
  EXIT_USAGE,
  EXIT_DENIED,
  MAX_OPERATIONS_PER_APPROVAL,
  MAX_DIALOG_LINE,
  MAX_DIALOG_TEXT,
  TOKEN_ACCOUNTS,
  TOKEN_ACCOUNTS_TEXT,
  UsageError,
  type Deps,
  type RunOutput,
  type TokenAccount,
  type ZksConfig,
} from "./core/types.ts";
import { json, saveAnchor } from "./core/output.ts";
import { HELP_TEXT } from "./help.ts";
import { createHash } from "node:crypto";
import { chmodSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { constants as osConstants, tmpdir } from "node:os";
import { basename, dirname, join, resolve as resolvePath } from "node:path";

// run.ts re-exports the symbols that moved to core/types.ts to keep its public surface stable for existing importers.
export { PINNED_CAPTURE_ORIGINS } from "./services/capture-service.ts";
export {
  EXIT_OK,
  EXIT_FAILED,
  EXIT_USAGE,
  EXIT_DENIED,
  MAX_OPERATIONS_PER_APPROVAL,
  MAX_DIALOG_LINE,
  MAX_DIALOG_TEXT,
  TOKEN_ACCOUNTS,
  UsageError,
  type Deps,
  type RunOutput,
  type TokenAccount,
  type ZksConfig,
};


interface OperationResult {
  name: string;
  target: string;
  provider: Provider;
  environment: string;
  sensitive: boolean;
  source: string;
  result: "applied" | "denied" | "failed";
  version?: string;
  error?: { code: string; message: string };
  auditId: string;
}

/** A provider write succeeded but its audit record could not be appended. */
class AuditWriteError extends Error {
  readonly op: Operation;
  constructor(op: Operation) {
    super(`the provider write for ${op.name} -> ${op.targetKey} succeeded but its audit record could not be written`);
    this.op = op;
  }
}

const FORBIDDEN_FLAGS = ["--value", "--secret", "--token", "--password"];
const FLAGS_WITH_VALUE = [
  "--policy",
  "--only",
  "--target",
  "--env",
  "--group",
  "--agent",
  "--limit",
  "--project",
  "--space",
  "--page",
  "--selector",
  "--store",
  "--click",
  "--origin",
  "--generate",
  "--generate-password",
  "--symbols",
  "--from",
  "--url",
  "--user",
  "--user-selector",
  "--password-selector",
  "--submit-selector",
  "--success-selector",
  "--totp-from",
  "--code-selector",
  "--code-submit-selector",
  "--recipe",
  "--name",
  "--with",
  "--older-than",
  "--output",
  "--format",
  "--input",
  "--template",
  "--input",
  "--except",
];

/** Options each command uses; any other option is refused. --help and --version are global. */
const COMMAND_FLAGS: Record<string, string[]> = {
  init: ["--policy", "--project", "--detect", "--template"],
  validate: ["--policy"],
  plan: ["--policy", "--only", "--target", "--env", "--group"],
  apply: ["--policy", "--only", "--target", "--env", "--group", "--agent"],
  rotate: ["--policy", "--target", "--check", "--env", "--group"],
  run: ["--policy", "--only", "--agent"],
  dev: ["--policy"],
  deploy: ["--policy", "--agent"],
  check: ["--policy", "--project"],
  inventory: ["--policy", "--project", "--older-than", "--env", "--group"],
  where: ["--policy"],
  doctor: ["--fix"],
  "audit list": ["--limit", "--project"],
  "audit export": ["--output", "--project", "--format"],
  "audit import": ["--input", "--project"],
  "audit backup": ["--output"],
  "audit restore": ["--input"],
  "capture read": ["--space", "--page", "--selector", "--store", "--click", "--origin", "--isolated", "--url", "--plain"],
  "capture fill": [
    "--space",
    "--page",
    "--selector",
    "--store",
    "--generate",
    "--generate-password",
    "--symbols",
    "--from",
    "--origin",
    "--isolated",
    "--url",
    "--plain",
  ],
  "capture login": [
    "--name",
    "--with",
    "--policy",
    "--origin",
    "--url",
    "--user",
    "--user-selector",
    "--password-selector",
    "--submit-selector",
    "--success-selector",
    "--from",
    "--totp-from",
    "--code-selector",
    "--code-submit-selector",
    "--recipe",
    "--agent",
    "--isolated",
    "--space",
    "--page",
  ],
  "capture recipes": [],
  "capture clipboard": ["--store", "--plain"],
  "capture file": ["--store", "--plain"],
  "vault protect": ["--all", "--except"],
  "db-credential sweep": ["--policy", "--all"],
  mcp: [],
  completions: [],
};
const SUBCOMMANDS: Record<string, string[]> = {
  auth: ["status", "set", "delete"],
  audit: ["list", "verify", "sync", "export", "import", "backup", "restore"],
  config: ["show", "set", "unset"],
  trust: ["list", "remove"],
  capture: ["read", "fill", "login", "recipes", "clipboard", "file"],
  "db-credential": ["sweep"],
  vault: ["status", "on", "unlock", "protect", "unprotect"],
};
const COMMANDS = ["init", "validate", "plan", "apply", "rotate", "run", "dev", "deploy", "check", "inventory", "where", "doctor", "completions", "mcp", ...Object.keys(SUBCOMMANDS)];

interface ParsedArgs {
  positionals: string[];
  flags: Map<string, string>;
}

function parseArgs(argv: string[]): ParsedArgs {
  const positionals: string[] = [];
  const flags = new Map<string, string>();
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string;
    if (!arg.startsWith("-")) {
      positionals.push(arg);
      continue;
    }
    if (!arg.startsWith("--")) throw new UsageError(`unknown option ${arg}`);
    const [flag, inline] = arg.split(/=(.*)/s, 2) as [string, string | undefined];
    if (FORBIDDEN_FLAGS.includes(flag)) {
      throw new UsageError(
        "zks never accepts secret values on the command line; declare a source in zks.policy.json or use `zks auth set`",
      );
    }
    if (flag === "--detect" || flag === "--isolated" || flag === "--fix" || flag === "--check" || flag === "--all" || flag === "--plain") {
      if (inline !== undefined) throw new UsageError(`option ${flag} takes no value`);
      flags.set(flag, "true");
      continue;
    }
    if (flag === "--help" || flag === "--version") {
      flags.set(flag, "true");
      continue;
    }
    if (!FLAGS_WITH_VALUE.includes(flag)) throw new UsageError(`unknown option ${flag}`);
    const value = inline ?? argv[++i];
    if (value === undefined || value.startsWith("--")) throw new UsageError(`option ${flag} needs a value`);
    flags.set(flag, value);
  }
  return { positionals, flags };
}

/** Positionals each command accepts, including the command itself; undefined lets the command report usage. */
function positionalLimit(command: string, sub: string | undefined): number | undefined {
  switch (command) {
    case "init":
    case "validate":
    case "plan":
    case "apply":
    case "inventory":
    case "doctor":
    case "run":
    case "dev":
    case "deploy":
    case "check":
      return 1;
    case "rotate":
    case "where":
      return 2;
    case "audit":
      return sub === "export" || sub === "import" || sub === "backup" || sub === "restore" ? 3 : 2;
    case "auth":
      return sub === "status" ? 2 : sub === "set" || sub === "delete" ? 3 : undefined;
    case "config":
      return sub === "show" ? 2 : sub === "set" ? 4 : sub === "unset" ? 3 : undefined;
    case "trust":
      return sub === "list" ? 2 : sub === "remove" ? 3 : undefined;
    case "capture":
      if (sub === "file") return 3;
      return sub === "read" || sub === "fill" || sub === "login" || sub === "recipes" || sub === "clipboard" ? 2 : undefined;
    case "mcp":
      return 1;
    case "completions":
      return 2;
    case "db-credential":
      return sub === "sweep" ? 3 : undefined;
    case "vault":
      return sub === "status" || sub === "on" || sub === "unlock" ? 2 : undefined;
    default:
      return undefined;
  }
}

function list(value: string | undefined): string[] | undefined {
  return value === undefined ? undefined : value.split(",").map((s) => s.trim()).filter(Boolean);
}

export function environmentOf(target: TargetConfig): string {
  switch (target.provider) {
    case "vercel":
      return target.environments.join("+");
    case "github":
      return target.environment ?? "";
    case "railway":
      return target.environmentId;
    case "netlify":
      return target.context;
    default:
      return "";
  }
}

async function loadPolicy(deps: Deps, path: string | undefined): Promise<Policy> {
  const file = resolvePath(deps.cwd, path ?? "zks.policy.json");
  const bytes = await deps.readFile(file).catch(() => null);
  if (!bytes) throw new PolicyError([`policy: cannot read ${file}; run \`zks init\` first`]);
  let parsed: unknown;
  try {
    parsed = JSON.parse(bytes.toString("utf8"));
  } catch {
    throw new PolicyError([`policy: ${file} is not valid JSON`]);
  }
  const policy = validatePolicy(parsed);
  const issues = checkLogins(policy.logins ?? {});
  if (issues.length > 0) throw new PolicyError(issues);
  return withAbsolutePaths(policy, deps.cwd);
}

/** File targets are resolved against cwd once, so the dialog, trust key and sink use one absolute path. */
function withAbsolutePaths(policy: Policy, cwd: string): Policy {
  for (const target of Object.values(policy.targets)) {
    if (target.provider === "compose") target.dir = resolvePath(cwd, target.dir);
    if (target.provider === "dotenv") target.path = resolvePath(cwd, target.path);
  }
  return policy;
}

/** Refuses any option the command does not use. Only known command names are echoed. */
function checkFlags(command: string, sub: string | undefined, flags: Map<string, string>): void {
  if (!COMMANDS.includes(command)) return;
  const name = sub !== undefined && SUBCOMMANDS[command]?.includes(sub) ? `${command} ${sub}` : command;
  const allowed = COMMAND_FLAGS[name] ?? [];
  for (const flag of flags.keys()) {
    if (!allowed.includes(flag)) throw new UsageError(`option ${flag} is not valid for ${name}`);
  }
}

function describeOperation(op: Operation, cwd: string): Record<string, unknown> {
  return {
    name: op.name,
    target: op.targetKey,
    provider: op.target.provider,
    environment: environmentOf(op.target),
    destination: describeDestination(op),
    sensitive: op.variable.sensitive,
    source: describeSource(op.variable.source, cwd),
    effect: describeEffect(op),
  };
}

/** Every write in full, in plain words; the ones no remembered approval covers are marked NEW. */
async function approvalDialog(
  deps: Deps,
  policy: Policy,
  ops: Operation[],
  newOps: Operation[],
  knownPlaces: Set<string>,
  clipboard: string[],
  rotate?: { name: string; rebuilt: string[] },
): Promise<Dialog> {
  const m = await resolveMessages(deps.lang);
  return m.writes({
    project: policy.project,
    writes: ops.map((op) => ({
      name: op.name,
      secret: op.variable.sensitive,
      destination: m.destination(op),
      source: m.source(op.variable.source, deps.cwd),
      isNew: !newOps.includes(op) ? null : knownPlaces.has(trustKeyOf(op)) ? "value" : "place",
    })),
    rotate,
    clipboard,
    // One operation per place: the note under the writes names each place "Remember..." covers.
    newPlaces: [...new Map(newOps.map((op) => [trustKeyOf(op), op])).values()],
  });
}

function trustIo(deps: Deps): TrustStore {
  return { keychain: deps.keychain, readTrust: deps.readTrust, writeTrust: deps.writeTrust, lockTrust: deps.lockTrust, randomBytes: deps.randomBytes };
}

export async function run(argv: string[], deps: Deps): Promise<RunOutput> {
  const redactor = new Redactor();
  try {
    const out = await dispatch(argv, deps, redactor);
    return { exitCode: out.exitCode, stdout: redactor.scrub(out.stdout) };
  } catch (error) {
    if (error instanceof UsageError) return json(EXIT_USAGE, { ok: false, error: { code: "usage", message: error.message } });
    if (error instanceof PolicyError) {
      return json(EXIT_USAGE, { ok: false, error: { code: "invalid_policy", message: "invalid policy", issues: error.issues } });
    }
    const message = redactor.scrub(error instanceof Error ? error.message : String(error));
    return json(EXIT_FAILED, { ok: false, error: { code: error instanceof VaultError ? error.code : "internal", message } });
  } finally {
    redactor.clear();
  }
}

async function dispatch(argv: string[], deps: Deps, redactor: Redactor): Promise<RunOutput> {
  // `zks run [options] -- <command> [args...]`: nothing after the first -- is a zks option.
  // Every other command still parses the whole argv, where -- is an unknown option.
  const separator = argv.indexOf("--");
  let { positionals, flags } = parseArgs(separator < 0 ? argv : argv.slice(0, separator));
  const runArgv = (positionals[0] === "run" || positionals[0] === "dev") && separator >= 0 ? argv.slice(separator + 1) : null;
  if (positionals[0] !== "run" && positionals[0] !== "dev") ({ positionals, flags } = parseArgs(argv));
  const [command, sub, arg] = positionals;
  if (flags.has("--version")) return { exitCode: EXIT_OK, stdout: `${deps.version}\n` };
  if (flags.has("--help") || command === undefined || command === "help") return { exitCode: EXIT_OK, stdout: HELP_TEXT };
  // `zks run` without -- reports its usage, not the command it was given.
  const limit = command === "run" && runArgv === null ? undefined : positionalLimit(command, sub);
  // The extra argument is never echoed: it might be a pasted secret.
  if (limit !== undefined && positionals.length > limit) throw new UsageError("unexpected argument");
  checkFlags(command, sub, flags);

  switch (command) {
    case "init":
      return init(deps, flags.get("--policy"), flags.get("--project"), flags.has("--detect"), flags.get("--template"));
    case "validate": {
      const policy = await loadPolicy(deps, flags.get("--policy"));
      return json(EXIT_OK, {
        ok: true,
        project: policy.project,
        targets: Object.keys(policy.targets).length,
        variables: Object.keys(policy.variables).length,
      });
    }
    case "plan": {
      const policy = await loadPolicy(deps, flags.get("--policy"));
      const ops = planOperations(policy, selection(flags));
      return json(EXIT_OK, {
        ok: true,
        project: policy.project,
        operations: ops.map((op) => describeOperation(op, deps.cwd)),
        effects: summarizeEffects(ops),
      });
    }
    case "apply":
      return apply(deps, flags, redactor);
    case "rotate":
      return rotate(deps, sub, flags, redactor);
    case "run":
      return runCommand(deps, runArgv, flags, redactor);
    case "dev":
      return devCommand(deps, runArgv, flags, redactor);
    case "deploy":
      return deploy(deps, await loadPolicy(deps, flags.get("--policy")), flags.get("--agent") ?? deps.agentId, redactor);
    case "check":
      return checkCommand(deps, flags, redactor);
    case "inventory":
      return inventory(deps, flags);
    case "where":
      return where(deps, sub, flags);
    case "auth":
      return auth(deps, sub, arg);
    case "audit":
      return audit(deps, sub, flags);
    case "config":
      return config(deps, sub, arg, positionals[3]);
    case "trust":
      return trust(deps, sub, arg);
    case "capture":
      if (sub === "login") {
        // Only a login by name reads the policy.
        const policy = flags.has("--name") ? await loadPolicy(deps, flags.get("--policy")) : null;
        return captureLogin(deps, flags, policy?.logins);
      }
      return capture(deps, sub, flags, redactor, arg);
    case "vault":
      return vault(deps, sub, positionals.slice(2), flags);
    case "db-credential":
      return dbCredential(deps, sub, arg, flags);
    case "completions": {
      const shell = positionals[1] ?? "bash";
      if (shell === "bash") return { exitCode: 0, stdout: bashCompletion() };
      if (shell === "zsh") return { exitCode: 0, stdout: zshCompletion() };
      if (shell === "fish") return { exitCode: 0, stdout: fishCompletion() };
      throw new UsageError("usage: zks completions <bash|zsh|fish>");
    }
    case "mcp": {
      if (deps.mcpStdio === undefined) throw new Error("the MCP server is not available in this build");
      return { exitCode: await deps.mcpStdio({ home: deps.home, user: deps.user, agentId: deps.agentId }), stdout: "" };
    }
    case "doctor": {
      if (!flags.has("--fix")) return json(EXIT_OK, { ok: true, ...(await deps.doctor()) });
      // Fix first, so the report shows the repaired state.
      const fix = await deps.fixPermissions();
      const report = await deps.doctor();
      return json(EXIT_OK, { ok: true, ...report, fixed: fix.fixed, notFixable: notFixable(fix, report) });
    }
    default:
      throw new UsageError(`unknown command ${command}; run \`zks help\``);
  }
}

interface NotFixable {
  check: string;
  status: string;
  command: string;
}

const field = (value: unknown, key: string): unknown =>
  typeof value === "object" && value !== null ? (value as Record<string, unknown>)[key] : undefined;

/** What `doctor --fix` leaves alone (integrity, pins, trust, audit chain, Keychain), each with the command to run. */
function notFixable(fix: PermissionFix, report: Record<string, unknown>): NotFixable[] {
  const out: NotFixable[] = fix.failed.map((f) => ({ check: `permissions ${f.path}`, status: f.reason, command: `ls -l ${f.path}` }));
  const install = field(report, "install");
  const reinstall = field(install, "mode") === "system" ? "sudo ./install.sh --system" : "./install.sh";
  const installStatus = field(install, "status");
  if (typeof installStatus === "string" && installStatus !== "ok") out.push({ check: "install", status: installStatus, command: reinstall });
  const pins = field(field(report, "tools"), "pins");
  for (const [tool, status] of Object.entries(typeof pins === "object" && pins !== null ? pins : {})) {
    if (status === "changed") out.push({ check: `tools.pins.${tool}`, status, command: reinstall });
  }
  if (field(report, "trust") === "invalid") {
    out.push({ check: "trust", status: "invalid", command: "zks trust list, then choose \"Remember...\" in the next apply to sign trust.json again" });
  }
  if (field(report, "vault") === "locked") out.push({ check: "vault", status: "locked", command: "zks vault unlock" });
  if (field(field(report, "audit"), "ok") === false) out.push({ check: "audit", status: "broken", command: "zks audit verify" });
  const tokens = field(report, "tokens");
  for (const account of TOKEN_ACCOUNTS) {
    // The HMAC token only matters once a Sheets mirror is configured.
    if (account === "sheets-hmac" && field(field(report, "mirror"), "sheetsWebhook") !== true) continue;
    if (field(tokens, account) === false) out.push({ check: `tokens.${account}`, status: "missing", command: `zks auth set ${account}` });
  }
  return out;
}

function selection(flags: Map<string, string>) {
  return { only: list(flags.get("--only")), targets: list(flags.get("--target")), environment: flags.get("--env"), group: flags.get("--group") };
}

async function apply(deps: Deps, flags: Map<string, string>, redactor: Redactor): Promise<RunOutput> {
  const policy = await loadPolicy(deps, flags.get("--policy"));
  const ops = planOperations(policy, selection(flags));
  if (ops.length === 0) return json(EXIT_OK, { ok: true, project: policy.project, results: [] });
  return writeOperations(deps, redactor, policy, ops, {
    agent: flags.get("--agent") ?? deps.agentId,
    action: "set",
    alwaysAsk: false,
    extra: {},
  });
}

const ROTATE_USAGE = "usage: zks rotate NAME [--target t1,t2] [--policy FILE]";

/**
 * Writes a NEW value of a generated variable to its targets (or the --target subset) and rewrites
 * the variables derived from it, in one apply that always shows the approval dialog. Nothing is
 * revoked at the provider the old value came from.
 */
async function rotate(deps: Deps, name: string | undefined, flags: Map<string, string>, redactor: Redactor): Promise<RunOutput> {
  if (name === undefined) throw new UsageError(ROTATE_USAGE);
  const policy = await loadPolicy(deps, flags.get("--policy"));
  // The name is only echoed once it is known: it might be a pasted secret.
  if (!Object.hasOwn(policy.variables, name)) throw new UsageError("not a variable of the policy; see `zks plan`");
  const variable = policy.variables[name] as Policy["variables"][string];
  const subset = list(flags.get("--target"));
  if (subset) {
    const unknown = subset.filter((t) => !Object.hasOwn(policy.targets, t));
    if (unknown.length > 0) throw new PolicyError(unknown.map((t) => `--target: unknown target "${t}"`));
    const foreign = subset.find((t) => !variable.targets.includes(t));
    if (foreign !== undefined) throw new UsageError(`--target: "${foreign}" is not a target of ${name}`);
  }
  if (flags.has("--check")) return rotateCheck(deps, policy, name, subset, redactor);

  let refusal: string | null = null;
  if (variable.source?.kind !== "generate") {
    refusal = `${name} is not generated by zks; only variables with a generate source can be rotated`;
  }
  const dependents = refusal === null ? dependentsOf(policy, name) : [];
  for (const dependent of dependents) {
    const other = generatedDependencies(policy, dependent).find((dep) => dep !== name);
    if (other !== undefined && refusal === null) {
      refusal = `${dependent} also uses ${other}, another generated value; rotating ${name} alone would replace it too`;
    }
  }
  const agent = deps.agentId;
  // Nothing is resolved or written; every write the rotation would have made is audited failed.
  const refuse = async (refused: Operation[], error: { code: string; message: string; [k: string]: unknown }) => {
    const store = deps.openAudit();
    try {
      const results = refused.map((op) => {
        const entry = appendOperation(deps, store, { project: policy.project, agent, action: "rotate" }, op, "failed", {
          errorCode: error.code,
        });
        return toResult(op, entry, "failed", undefined, { code: error.code, message: error.message });
      });
      const anchorError = await saveAnchor(deps, store);
      const mirror = await deps.mirror.sync(store);
      return json(EXIT_USAGE, { ok: false, project: policy.project, error, results, mirror, ...anchorError });
    } finally {
      store.close();
    }
  };
  if (refusal !== null) {
    const refused: Operation[] = variable.targets
      .filter((targetKey) => !subset || subset.includes(targetKey))
      .map((targetKey) => ({ name, targetKey, target: policy.targets[targetKey] as TargetConfig, variable, sourceKind: sourceKindOf(variable) }));
    return refuse(refused, { code: "not_rotatable", message: refusal });
  }

  const ops = planOperations(policy, { only: [name, ...dependents], targets: subset, environment: flags.get("--env") });
  if (subset) {
    // A derived value written elsewhere would keep the old value there: rotate all of it or none.
    const outside = dependents
      .map((dependent) => ({
        dependent,
        targets: (policy.variables[dependent] as Policy["variables"][string]).targets.filter((t) => !subset.includes(t)),
      }))
      .filter((d) => d.targets.length > 0);
    if (outside.length > 0) {
      const shown = outside.map((d) => `${d.dependent} (${d.targets.join(", ")})`).join(", ");
      return refuse(ops, {
        code: "dependents_outside_selection",
        message:
          `rotating ${name} on --target ${subset.join(",")} would leave derived values stale on other targets: ${shown}; ` +
          "rerun without --target or include those targets",
        dependents: outside,
      });
    }
  }
  const written = [...new Set(ops.map((op) => op.name))].filter((n) => n !== name);
  return writeOperations(deps, redactor, policy, ops, {
    agent,
    action: "rotate",
    alwaysAsk: true,
    rotate: { name, rebuilt: written },
    extra: { rotated: name, dependents: written },
  });
}

/** A provider time this much before the audit write still counts as that write (clock skew). */
const CHECK_TOLERANCE_MS = 120_000;

interface RotateCheck {
  variable: string;
  target: string;
  provider: Provider;
  destination: string;
  status: "current" | "stale" | "missing" | "unknown";
  providerTime?: string;
  lastWrite?: string;
  /** The newest applied write of the variable anywhere, when this destination did not get it. */
  newestWrite?: string;
  reason?: string;
}

/**
 * `zks rotate NAME --check`: for every write the rotation would make (NAME and its derived
 * variables), asks the destination when it last changed (metadata only, never a value) and
 * compares it with the latest applied audit write. Read-only: no value, dialog, write or audit
 * record; any variable is accepted, generated or not.
 */
async function rotateCheck(
  deps: Deps,
  policy: Policy,
  name: string,
  subset: string[] | undefined,
  redactor: Redactor,
): Promise<RunOutput> {
  const ops = planOperations(policy, { only: [name, ...dependentsOf(policy, name)], targets: subset });
  const store = deps.openAudit();
  let rows: WrittenDestination[];
  try {
    rows = store.writtenDestinations(policy.project);
  } finally {
    store.close();
  }
  const key = (variable: string, target: string, provider: string) => `${variable}\u0000${target}\u0000${provider}`;
  const lastWrites = new Map(rows.map((row) => [key(row.variableName, row.target, row.provider), row.lastWrittenAt]));
  // The newest applied write of each variable to any destination: a destination it did not reach is stale,
  // even when its provider time matches that destination's own older write (a partial rotation or renew).
  const newest = new Map<string, number>();
  for (const row of rows) {
    const time = Date.parse(row.lastWrittenAt);
    if (Number.isFinite(time) && time > (newest.get(row.variableName) ?? Number.NEGATIVE_INFINITY)) newest.set(row.variableName, time);
  }
  const ctx = { fetch: deps.fetch, exec: deps.exec, keychain: deps.keychain, aws: deps.aws, tools: deps.tools };

  const checks: RotateCheck[] = [];
  for (const op of ops) {
    const provider = op.target.provider;
    const lastWrite = lastWrites.get(key(op.name, op.targetKey, provider));
    const own = lastWrite === undefined ? Number.NaN : Date.parse(lastWrite);
    const newestTime = newest.get(op.name);
    // Missed: the audit itself shows a newer write of this variable that did not reach this destination.
    const missed = newestTime !== undefined && (!Number.isFinite(own) || own < newestTime - CHECK_TOLERANCE_MS);
    const base = {
      variable: op.name,
      target: op.targetKey,
      provider,
      destination: describeDestination(op),
      ...(lastWrite ? { lastWrite } : {}),
      ...(missed ? { newestWrite: new Date(newestTime).toISOString() } : {}),
    };
    const missedReason = "the newest write of this variable did not reach this destination";
    const sink = deps.sinks[provider];
    if (!sink.lastModified) {
      checks.push(missed ? { ...base, status: "stale", reason: missedReason } : { ...base, status: "unknown", reason: `${provider} exposes no last-modified time` });
      continue;
    }
    let found: Date;
    try {
      const result = await sink.lastModified(op, ctx);
      if (result.status === "missing") {
        checks.push({ ...base, status: "missing" });
        continue;
      }
      if (result.status === "unsupported") {
        checks.push(missed ? { ...base, status: "stale", reason: missedReason } : { ...base, status: "unknown", reason: result.reason });
        continue;
      }
      found = result.time;
    } catch (error) {
      const reason = error instanceof SinkError || error instanceof VaultError ? error.message : "the provider check failed";
      checks.push({ ...base, status: "unknown", reason: redactor.scrub(reason).slice(0, 300) });
      continue;
    }
    const withTime = { ...base, providerTime: found.toISOString() };
    // Compared with the newest write of the variable anywhere, not only this destination's own.
    const reference = newestTime ?? own;
    if (!Number.isFinite(reference)) {
      checks.push({ ...withTime, status: "unknown", reason: "no applied zks write of this variable to this target in the audit log" });
      continue;
    }
    const current = !missed && found.getTime() >= reference - CHECK_TOLERANCE_MS;
    checks.push(current ? { ...withTime, status: "current" } : { ...withTime, status: "stale", ...(missed ? { reason: missedReason } : {}) });
  }
  const ok = checks.every((c) => c.status === "current");
  return json(ok ? EXIT_OK : EXIT_FAILED, { ok, name, checks });
}

const RUN_USAGE = "usage: zks run [--policy FILE] [--only A,B] [--agent LABEL] -- <command> [args...]";
const MAX_RUN_ARGUMENTS = 300;

/** Arguments as the dialog shows them, in full: shell-like quoting. runCommand refuses more than 300 characters. */
function describeArguments(args: string[]): string {
  if (args.length === 0) return "(none)";
  return args.map((a) => (/^[A-Za-z0-9_@%+=:,.\/-]+$/.test(a) ? a : JSON.stringify(a))).join(" ");
}

/**
 * Digest of everything a `zks run` command is made of: any change to it is another command. `readable` is
 * false when a file it names cannot be read, so a change to that file would go unseen. `stamps` are the ones of
 * the files it names: only a remembered command covers them, with its folder.
 */
async function commandDigest(
  policy: Policy,
  names: string[],
  command: { executable: string; args: string[]; cwd: string; searchPath: string },
): Promise<{ digest: string; readable: boolean; stamps: string[] }> {
  const pins = await pinCommandFiles(command.executable, command.args, command.cwd, command.searchPath);
  const files = pins.map(([path, real, sha256]) => [path, real, sha256]);
  const variables = valueSpecs(policy, names);
  const digest = createHash("sha256").update(canonicalJson({ ...command, project: policy.project, injected: names, variables, files })).digest("hex");
  return { digest, readable: pins.every(([, , sha256]) => sha256 !== null), stamps: pins.map(([, , , stamp]) => stamp) };
}

/**
 * `zks run -- <command>`: after the human approves the command in a dialog, or while this exact command
 * is remembered (15 minutes or 1 hour), resolves the selected variables in memory and starts the command with them as environment
 * variables of that child only. zks prints nothing on success and exits with the child's code.
 * Generated variables (and those derived from them) are skipped unless named, then refused: their
 * value exists only at its destinations, and run would create a new one.
 */
async function runCommand(
  deps: Deps,
  commandArgv: string[] | null,
  flags: Map<string, string>,
  redactor: Redactor,
): Promise<RunOutput> {
  if (commandArgv === null || commandArgv.length === 0) throw new UsageError(RUN_USAGE);
  const policy = await loadPolicy(deps, flags.get("--policy"));
  const only = list(flags.get("--only"));
  const unknown = (only ?? []).find((n) => !Object.hasOwn(policy.variables, n));
  // The name is not echoed: it might be a pasted secret (same rule as rotate).
  if (unknown !== undefined) throw new UsageError("--only: a name is not a variable of the policy; see `zks plan`");
  const generated = (n: string) => policy.variables[n]?.source?.kind === "generate" || generatedDependencies(policy, n).length > 0;
  const named = Object.keys(policy.variables).filter((n) => only?.includes(n) && generated(n));
  if (named.length > 0) {
    throw new UsageError(`run cannot inject generated values; they exist only at their destinations (${named.join(", ")})`);
  }
  const names = Object.keys(policy.variables).filter((n) => (only ? only.includes(n) : !generated(n)));
  if (names.length === 0) throw new UsageError("--only: select at least one variable");
  const spec = (name: string) => policy.variables[name] as Policy["variables"][string];

  const [command, ...args] = commandArgv as [string, ...string[]];
  const shownArguments = describeArguments(args);
  // The dialog shows the arguments whole: a cut line could hide the part that matters.
  if (shownArguments.length > MAX_RUN_ARGUMENTS) {
    return json(EXIT_USAGE, {
      ok: false,
      error: {
        code: "arguments_too_long",
        message: `the arguments are longer than ${MAX_RUN_ARGUMENTS} characters; the dialog shows them in full, so shorten them`,
      },
    });
  }
  // A cwd with ":" cannot be a PATH entry; the command then only searches the fixed system PATH.
  const searchPath = deps.cwd.includes(":") ? SAFE_PATH : `${join(deps.cwd, "node_modules", ".bin")}:${SAFE_PATH}`;
  const executable = resolveExecutable(command, deps.cwd, searchPath);
  if (executable === null) {
    return json(EXIT_FAILED, {
      ok: false,
      error: {
        code: "command_not_found",
        message: "the command is not an executable file (a bare name is looked up in ./node_modules/.bin and the fixed system PATH)",
      },
    });
  }

  const commandNow = () => commandDigest(policy, names, { executable, args, cwd: deps.cwd, searchPath });
  const { digest, readable, stamps } = await commandNow();
  const rememberable = readable && !names.some((n) => usesClipboard(policy, n));
  /**
   * The key that remembers this command with its folder as it is now: every entry of its Git work tree (.git
   * excluded), or of its folder without Git, and the stamps of the files it names. null when the folder cannot
   * be checked whole.
   */
  const keyNow = (fileStamps: string[], limits?: StampLimits): string | null => {
    const tree = stampTree(workTreeRoot(deps.cwd), limits, ".git");
    return tree === null ? null : commandTrustKey(digest, createHash("sha256").update(canonicalJson({ tree, stamps: fileStamps })).digest("hex"), executable);
  };
  // A trust.json that cannot be read or verified remembers nothing: the dialog opens.
  const active =
    rememberable && !deps.human.unattended
      ? (await loadTrust(trustIo(deps)).catch(() => ({ destinations: [] }))).destinations.filter((d) => isTrustActive(d, deps.now().getTime()))
      : [];
  // The folder is walked only when this command is remembered with some state of it: the same key but for the folder.
  const folderAt = `run:${digest}:`.length;
  const remembered = active.filter((d) => d.key === commandTrustKey(digest, d.key.slice(folderAt, folderAt + digest.length), executable));
  const trustKey = remembered.length > 0 ? keyNow(stamps, deps.stampLimits) : null;
  const trusted = trustKey !== null && remembered.some((d) => d.key === trustKey);
  const approval: ApprovalMode = trusted ? "trusted" : "dialog";

  let dialog: Dialog | null = null;
  if (!trusted) {
    const runMessages = await resolveMessages(deps.lang);
    dialog = runMessages.run({
      project: policy.project,
      command: executable,
      args: shownArguments,
      dir: deps.cwd,
      variables: names.map((n) => ({ name: n, secret: spec(n).sensitive, source: runMessages.source(spec(n).source, deps.cwd) })),
      rememberable,
    });
    const lines = dialog.lines;
    if (lines.length > MAX_LINES) {
      return json(EXIT_USAGE, {
        ok: false,
        error: { code: "too_many_operations", message: `${names.length} variables do not fit in one approval dialog; narrow with --only` },
      });
    }
    if (lines.some((line) => line.length > MAX_DIALOG_LINE) || lines.join("\n").length > MAX_DIALOG_TEXT) {
      return json(EXIT_USAGE, {
        ok: false,
        error: { code: "dialog_too_long", message: "the approval text is too long for one dialog (command path, directory or a source)" },
      });
    }
  }

  const agent = flags.get("--agent") ?? deps.agentId;
  const head = { ok: false, project: policy.project, command: executable, variables: names, approval };
  let child: SpawnedChild | null = null;
  const store = deps.openAudit();
  try {
    const record = (name: string, result: AuditResult, errorCode = "") =>
      store.append({
        ts: deps.now().toISOString(),
        actorHuman: deps.user,
        actorAgent: agent,
        project: policy.project,
        provider: "run",
        target: executable,
        environment: "",
        variableName: name,
        action: "run",
        sensitive: spec(name).sensitive,
        sourceKind: sourceKindOf(spec(name)),
        result,
        providerVersion: "",
        errorCode,
        approval,
      });
    const finish = async (exitCode: number, error: Record<string, unknown>): Promise<RunOutput> => {
      const anchorError = await saveAnchor(deps, store);
      const mirror = await deps.mirror.sync(store);
      return json(exitCode, { ...head, error, mirror, ...anchorError });
    };

    const changed = async (): Promise<RunOutput | null> => {
      const now = await commandNow();
      const key = trusted && now.digest === digest ? keyNow(now.stamps, secondLimits(deps.stampLimits)) : trustKey;
      if (now.digest === digest && key === trustKey) return null;
      const error =
        key === null && trusted
          ? { code: "folder_unchecked", message: "the folder of this remembered command could not be checked again before the start (too slow, too large or not readable); nothing was run; try again, or approve it when zks asks" }
          : { code: "command_changed", message: "the command, a file it names or, for a remembered command, its folder changed after it was approved; nothing was run" };
      for (const name of names) record(name, "failed", error.code);
      return finish(EXIT_FAILED, error);
    };

    // Approve before resolving: a denied run never reads a secret.
    if (dialog !== null) {
      const decision: TrustDecision = rememberable
        ? await deps.human.approveWithTrust(dialog.title, dialog.lines, "command")
        : (await deps.human.approve(dialog.title, dialog.lines))
          ? "once"
          : "deny";
      const time = REMEMBER_CHOICES.command.find((t) => t === decision);
      if (decision !== "once" && time === undefined) {
        for (const name of names) record(name, "denied", "not_approved");
        return await finish(EXIT_DENIED, { code: "not_approved", message: "denied or no answer in the approval dialog" });
      }
      const newKey = time === undefined ? null : keyNow((await commandNow()).stamps, deps.stampLimits);
      // Checked here too, so a command changed while the dialog was open reads no secret and is not remembered.
      const refused = await changed();
      if (refused !== null) return refused;
      if (time !== undefined) {
        let trustError = newKey === null ? "the command was not remembered: its folder is too large, too slow or not readable to check; this run was still approved" : "";
        if (newKey !== null) {
          await rememberTrust(trustIo(deps), [{ key: newKey }], time, agent, deps.now()).catch(() => (trustError = "could not remember the command; this run was still approved"));
        }
        // The child owns stdout, so this goes to stderr as one JSON line.
        if (trustError) process.stderr.write(`zks: ${JSON.stringify({ trustError })}\n`);
      }
    }

    const warnings: SourceWarning[] = [];
    const resolver = createResolver(
      policy.variables,
      {
        exec: deps.exec,
        tools: deps.tools,
        keychain: deps.keychain,
        human: deps.human,
        lang: deps.lang,
        cwd: deps.cwd,
        readFile: deps.readFile,
        dbConnect: deps.dbConnect,
        randomBytes: deps.randomBytes,
        warn: (variable, code, message) => warnings.push({ variable, code, message }),
      },
      (_name, variable, value) => {
        if (variable.sensitive) redactor.register(value);
      },
    );
    const env: Record<string, string> = {};
    try {
      for (const name of names) {
        try {
          env[name] = (await resolver.resolve(name)).reveal();
        } catch (error) {
          const code = error instanceof SourceError ? error.code : "source_failed";
          const message = redactor.scrub(error instanceof Error ? error.message : String(error)).slice(0, 300);
          for (const n of names) record(n, "failed", n === name ? code : "not_run");
          return await finish(EXIT_FAILED, { code, message, variable: name });
        }
      }
      // Last step before the start: reading the values may have taken minutes (a hidden prompt, 1Password).
      const refused = await changed();
      if (refused !== null) return refused;
      // spawn() copies the environment before it returns; the copy belongs to the child.
      try {
        // Nobody sees what a remembered run is fed: with an input, "node" or "bash" would run any program.
        child = deps.spawnInherited(executable, args, { cwd: deps.cwd, env: { PATH: searchPath, ...env }, noInput: trusted });
      } catch (error) {
        // A synchronous spawn failure takes the same audited run_failed path as an asynchronous one.
        const spawned = Promise.resolve(error instanceof Error ? error : new Error(String(error)));
        child = { spawned, exited: new Promise<never>(() => undefined), kill: () => undefined };
      }
    } finally {
      resolver.dispose();
      for (const name of Object.keys(env)) delete env[name];
      // The child owns stdout, so warnings go to stderr as one JSON line.
      if (warnings.length > 0) process.stderr.write(`zks: ${redactor.scrub(JSON.stringify({ warnings }))}\n`);
    }

    const spawnError = await child.spawned;
    if (spawnError !== null) {
      for (const name of names) record(name, "failed", "run_failed");
      child = null;
      return await finish(EXIT_FAILED, { code: "run_failed", message: redactor.scrub(spawnError.message).slice(0, 300) });
    }
    try {
      for (const name of names) record(name, "applied");
    } catch {
      // The values must not stay with a command whose run is not audited.
      child.kill("SIGTERM");
      await child.exited;
      child = null;
      await saveAnchor(deps, store);
      return json(EXIT_FAILED, { ...head, error: { code: "audit_failed", message: "the command was stopped: its audit record could not be written" } });
    }
  } finally {
    store.close();
  }

  // The child owns stdout from here on: zks prints nothing there and keeps the child's exit code.
  const exit = await (child as SpawnedChild).exited;
  await syncAfterRun(deps, redactor);
  if (exit.code !== null) return { exitCode: exit.code, stdout: "" };
  const number = exit.signal === null ? undefined : osConstants.signals[exit.signal];
  return { exitCode: number === undefined ? EXIT_FAILED : 128 + number, stdout: "" };
}

/**
 * zks dev -- <command>: finds the dotenv target in the policy and runs the command with
 * all variables that target it. Usage: zks dev -- pnpm dev
 */
async function devCommand(
  deps: Deps,
  commandArgv: string[] | null,
  flags: Map<string, string>,
  redactor: Redactor,
): Promise<RunOutput> {
  if (commandArgv === null || commandArgv.length === 0) {
    return json(EXIT_USAGE, { ok: false, error: { code: "usage", message: "usage: zks dev [--policy FILE] -- <command> [args...]" } });
  }

  const policy = await loadPolicy(deps, flags.get("--policy"));

  // Find dotenv targets
  const dotenvTargets = Object.entries(policy.targets)
    .filter(([, target]) => target.provider === "dotenv")
    .map(([key]) => key);

  if (dotenvTargets.length === 0) {
    return json(EXIT_FAILED, { ok: false, error: { code: "no_dotenv_target", message: 'no dotenv target in policy; add a target with provider "dotenv"' } });
  }

  // Prefer target named "dev" or "local", otherwise use the only one
  let dotenvTarget: string;
  if (dotenvTargets.includes("dev")) dotenvTarget = "dev";
  else if (dotenvTargets.includes("local")) dotenvTarget = "local";
  else if (dotenvTargets.length === 1) dotenvTarget = dotenvTargets[0]!;
  else {
    return json(EXIT_FAILED, {
      ok: false,
      error: { code: "ambiguous_dotenv_target", message: 'multiple dotenv targets (' + dotenvTargets.join(", ") + '); name one "dev" or "local", or use `zks run` directly' },
    });
  }

  // Find all variables that target this dotenv
  const names = Object.keys(policy.variables).filter((n) => policy.variables[n]!.targets.includes(dotenvTarget));
  if (names.length === 0) {
    return json(EXIT_FAILED, { ok: false, error: { code: "no_variables_for_target", message: 'no variables target dotenv "' + dotenvTarget + '"' } });
  }

  // Delegate to runCommand logic but with --only set to these names
  const runFlags = new Map(flags);
  runFlags.set("--only", names.join(","));

  // Reconstruct argv for runCommand: we need the command part after --
  // runCommand expects commandArgv (the part after --), so we pass it directly
  return runCommand(deps, commandArgv, runFlags, redactor);
}

/**
 * `zks check [--policy FILE] [--project P]`: validates that all variables in the policy
 * exist in all their target destinations (by checking the audit log).
 * Exits 0 if all variables are present in all targets, 1 otherwise.
 */
async function checkCommand(
  deps: Deps,
  flags: Map<string, string>,
  redactor: Redactor,
): Promise<RunOutput> {
  const project = flags.get("--project");
  if (project !== undefined && !PROJECT_NAME.test(project)) throw new UsageError(`--project must match ${PROJECT_NAME}`);
  const policyFlag = flags.get("--policy");
  const policyFile = resolvePath(deps.cwd, policyFlag ?? "zks.policy.json");
  const readPolicy =
    policyFlag !== undefined || project === undefined || (await deps.readFile(policyFile).then(() => true, () => false));
  const loaded = readPolicy ? await loadPolicy(deps, policyFlag) : null;
  const name = project ?? (loaded as Policy).project;
  const policy = loaded !== null && loaded.project === name ? loaded : null;

  if (!policy) {
    return json(EXIT_FAILED, { ok: false, error: { code: "no_policy", message: "no policy found; run `zks init` first" } });
  }

  const store = deps.openAudit();
  let rows: WrittenDestination[];
  try {
    rows = store.writtenDestinations(name);
  } finally {
    store.close();
  }

  const key = (variable: string, target: string, provider: string) => `${variable}\u0000${target}\u0000${provider}`;
  const written = new Map(rows.map((row) => [key(row.variableName, row.target, row.provider), row]));
  const planned = new Map((policy ? planOperations(policy) : []).map((op) => [key(op.name, op.targetKey, op.target.provider), op]));

  const missing: Array<{ variable: string; target: string; provider: string; destination: string }> = [];
  for (const op of planned.values()) {
    const k = key(op.name, op.targetKey, op.target.provider);
    if (!written.has(k)) {
      missing.push({
        variable: op.name,
        target: op.targetKey,
        provider: op.target.provider,
        destination: describeDestination(op),
      });
    }
  }

  if (missing.length === 0) {
    return json(EXIT_OK, { ok: true, project: name, message: "all variables present in all targets" });
  }

  return json(EXIT_FAILED, {
    ok: false,
    project: name,
    missing: missing.map((m) => ({
      variable: m.variable,
      target: m.target,
      provider: m.provider,
      destination: m.destination,
    })),
  });
}

/** Audit anchor and mirror after a run: a failure is one redacted stderr line, never the exit code or stdout. */
async function syncAfterRun(deps: Deps, redactor: Redactor): Promise<void> {
  const problems: string[] = [];
  const message = (error: unknown) => (error instanceof Error ? error.message : String(error));
  try {
    const store = deps.openAudit();
    try {
      const { anchorError } = await saveAnchor(deps, store);
      if (anchorError !== undefined) problems.push(anchorError);
      try {
        const mirror = await deps.mirror.sync(store);
        if (mirror.error !== undefined) problems.push(mirror.error);
      } catch (error) {
        problems.push(message(error));
      }
    } finally {
      store.close();
    }
  } catch (error) {
    problems.push(message(error));
  }
  if (problems.length > 0) {
    const line = redactor.scrub(problems.join("; ")).replace(/[\r\n]+/g, " ").slice(0, 300);
    process.stderr.write(`zks: audit anchor/mirror: ${line}\n`);
  }
}

/** A non-fatal problem a source reported while resolving a variable; never holds a value. */
interface SourceWarning {
  variable: string;
  code: string;
  message: string;
}

const DAY_MS = 86_400_000;
const OLDER_THAN_USAGE = "--older-than must be <N>d with N a whole number of days from 1 to 3650, e.g. 90d";

/** Days of `--older-than <N>d`: N an integer from 1 to 3650, no sign, leading zero or other unit. */
function parseOlderThan(value: string): number {
  const match = /^([1-9][0-9]{0,3})d$/.exec(value);
  const days = match ? Number(match[1]) : 0;
  if (days < 1 || days > 3650) throw new UsageError(OLDER_THAN_USAGE);
  return days;
}

interface InventoryEntry {
  variable: string;
  provider: string;
  target: string;
  environment: string;
  lastWrittenAt: string | null;
  ageDays: number | null;
  writes: number;
  status: "written" | "never_written" | "not_in_policy";
  renew?: Renew;
}

const REVOKE = "delete the old value at the provider yourself";
const EDIT_STEP = "change the value in the policy";

type Renew =
  | { how: "rotate"; command: string; also?: string[]; revoke: string }
  | { how: "source"; source: string; step: string; then: string; revoke: string }
  | { how: "source"; from: { variable: string; source: string; step: string }[]; then: string; revoke: string }
  | { how: "edit"; step: string; then: string };

/** What the human does to get a new value from a non-derived source (metadata only, never a value). */
function sourceStep(name: string, source: SourceSpec | undefined, cwd: string): { source: string; step: string } {
  switch (source?.kind) {
    case "keychain":
      return {
        source: "keychain",
        step: `replace the Keychain item ${source.service}/${source.account} with a new value from the provider (zks capture read or zks capture file)`,
      };
    case "op":
      return { source: "op", step: `update ${source.ref} in 1Password` };
    case "dotenv":
      return { source: "dotenv", step: `update ${source.key ?? name} in ${resolvePath(cwd, source.path)}` };
    case "prompt":
      return { source: "prompt", step: "get a new value from the provider; zks asks for it in a dialog" };
    case "clipboard":
      return { source: "clipboard", step: "copy a new value from the provider" };
    default:
      return { source: "literal", step: EDIT_STEP };
  }
}

/** How to replace the value of a policy variable: rotate its generated origin, renew its source, or edit the policy. */
function renewOf(policy: Policy, name: string, cwd: string): Renew {
  const order = Object.keys(policy.variables);
  const source = policy.variables[name]?.source;
  const then = `zks apply --only ${name}`;
  const derived = (s: SourceSpec | undefined) => s?.kind === "template" || s?.kind === "public-key";
  if (source?.kind === "generate") return { how: "rotate", command: `zks rotate ${name}`, revoke: REVOKE };
  if (!derived(source)) {
    if (source === undefined) return { how: "edit", step: EDIT_STEP, then };
    return { how: "source", ...sourceStep(name, source, cwd), then, revoke: REVOKE };
  }
  const generated = generatedDependencies(policy, name).sort((a, b) => order.indexOf(a) - order.indexOf(b));
  const [first, ...also] = generated;
  if (first !== undefined) {
    return { how: "rotate", command: `zks rotate ${first}`, ...(also.length > 0 ? { also } : {}), revoke: REVOKE };
  }
  // No generated origin: the value comes from the non-derived variables it reads, in policy order.
  const leaves = new Set<string>();
  const seen = new Set<string>([name]);
  const walk = (current: string): void => {
    for (const dep of dependenciesOf(policy.variables[current]?.source)) {
      if (seen.has(dep) || !Object.hasOwn(policy.variables, dep)) continue;
      seen.add(dep);
      if (derived(policy.variables[dep]?.source)) walk(dep);
      else leaves.add(dep);
    }
  };
  walk(name);
  const from = order.filter((n) => leaves.has(n)).map((n) => ({ variable: n, ...sourceStep(n, policy.variables[n]?.source, cwd) }));
  if (from.every((f) => f.source === "literal")) return { how: "edit", step: EDIT_STEP, then };
  return { how: "source", from, then, revoke: REVOKE };
}

/**
 * Which variable was written to which destination and when, from the local audit log only (no
 * network, no values). Compared with the policy of the same project when there is one.
 */
async function inventory(deps: Deps, flags: Map<string, string>): Promise<RunOutput> {
  const project = flags.get("--project");
  if (project !== undefined && !PROJECT_NAME.test(project)) throw new UsageError(`--project must match ${PROJECT_NAME}`);
  const olderThanFlag = flags.get("--older-than");
  const olderThanDays = olderThanFlag === undefined ? undefined : parseOlderThan(olderThanFlag);
  const policyFlag = flags.get("--policy");
  const policyFile = resolvePath(deps.cwd, policyFlag ?? "zks.policy.json");
  // With --project and no --policy, a missing default policy only means there is nothing to compare with.
  const readPolicy =
    policyFlag !== undefined || project === undefined || (await deps.readFile(policyFile).then(() => true, () => false));
  const loaded = readPolicy ? await loadPolicy(deps, policyFlag) : null;
  const name = project ?? (loaded as Policy).project;
  const policy = loaded !== null && loaded.project === name ? loaded : null;

  const store = deps.openAudit();
  let rows: WrittenDestination[];
  try {
    rows = store.writtenDestinations(name);
  } finally {
    store.close();
  }
  const now = deps.now().getTime();
  const key = (variable: string, target: string, provider: string) => `${variable}\u0000${target}\u0000${provider}`;
  const planned = new Map((policy ? planOperations(policy) : []).map((op) => [key(op.name, op.targetKey, op.target.provider), op]));
  const entries: InventoryEntry[] = rows.map((row) => {
    const age = Math.floor((now - Date.parse(row.lastWrittenAt)) / DAY_MS);
    const k = key(row.variableName, row.target, row.provider);
    const inPolicy = planned.delete(k) || policy === null;
    return {
      variable: row.variableName,
      provider: row.provider,
      target: row.target,
      environment: row.environment,
      lastWrittenAt: row.lastWrittenAt,
      ageDays: Number.isFinite(age) ? age : null,
      writes: row.writes,
      status: inPolicy ? "written" : "not_in_policy",
      ...(inPolicy && policy !== null ? { renew: renewOf(policy, row.variableName, deps.cwd) } : {}),
    };
  });
  for (const op of planned.values()) {
    entries.push({
      variable: op.name,
      provider: op.target.provider,
      target: op.targetKey,
      environment: environmentOf(op.target),
      lastWrittenAt: null,
      ageDays: null,
      writes: 0,
      status: "never_written",
      renew: renewOf(policy as Policy, op.name, deps.cwd),
    });
  }
  const order = (e: InventoryEntry) => [e.variable, e.target, e.provider];
  entries.sort((a, b) => {
    const [x, y] = [order(a), order(b)];
    for (let i = 0; i < x.length; i++) if (x[i] !== y[i]) return (x[i] as string) < (y[i] as string) ? -1 : 1;
    return 0;
  });
  if (olderThanDays === undefined) return json(EXIT_OK, { ok: true, project: name, policy: policy ? policyFile : null, entries });
  // Strictly older than N days; an entry never written (or with an unreadable date) has an unknown age and stays.
  const limit = olderThanDays * DAY_MS;
  const old = entries.filter((e) => {
    const written = e.lastWrittenAt === null ? Number.NaN : Date.parse(e.lastWrittenAt);
    return !Number.isFinite(written) || now - written > limit;
  });
  return json(EXIT_OK, { ok: true, project: name, policy: policy ? policyFile : null, olderThanDays, entries: old });
}

const WHERE_USAGE = "usage: zks where NAME [--policy FILE]";

/** Whether a policy target of the variable writes the place a reference points at. */
function coveredBy(ref: Reference, targets: TargetConfig[], cwd: string): boolean {
  const providers = new Set(targets.map((t) => t.provider));
  switch (ref.kind) {
    case "github-workflow":
      return providers.has("github");
    case "compose":
    case "dockerfile":
      return providers.has("compose") || providers.has("docker-swarm");
    case "railway":
    case "vercel":
    case "netlify":
      return providers.has(ref.kind);
    case "dotenv": {
      const path = resolvePath(cwd, ref.path);
      return targets.some((t) => t.provider === "dotenv" && t.path === path);
    }
    default:
      return false;
  }
}

/**
 * Every file of the project that names NAME (whole word), split into places a policy target of
 * NAME writes, places zks does not know and code or scripts that read it. Read-only, metadata
 * only: paths, line numbers and kinds, never a line of text; no dialog, no audit, no network.
 */
const DB_SWEEP_USAGE = "usage: zks db-credential sweep NAME [--all] [--policy FILE]";

/**
 * Drops the zks users a db-credential variable created: the expired ones, or with --all every one
 * (revoke now, after a dialog). Reports user names only; the admin password stays in the Keychain.
 */
async function dbCredential(deps: Deps, sub: string | undefined, name: string | undefined, flags: Map<string, string>): Promise<RunOutput> {
  if (sub !== "sweep" || name === undefined) throw new UsageError(DB_SWEEP_USAGE);
  // Never echoed when invalid: it might be a pasted secret.
  if (!VARIABLE_NAME.test(name)) throw new UsageError(`NAME must match ${VARIABLE_NAME}`);
  const policy = await loadPolicy(deps, flags.get("--policy"));
  const source = Object.hasOwn(policy.variables, name) ? policy.variables[name]?.source : undefined;
  if (source?.kind !== "db-credential") throw new UsageError(`${name} is not a db-credential variable in the policy`);
  const all = flags.has("--all");
  const engine = source.engine ?? "postgres";
  // Metadata only: never a password or URL; the zks user name goes in providerVersion as user=<name>. Housekeeping sweeps inside apply are not audited.
  const entry = (result: AuditResult, errorCode: string, user = ""): AuditEntryInput => ({
    ts: deps.now().toISOString(),
    actorHuman: deps.user,
    actorAgent: deps.agentId,
    project: policy.project,
    provider: "database",
    target: `${engine}:${source.database}@${source.host}`,
    environment: all ? "all" : "expired",
    variableName: name,
    action: "revoke",
    sensitive: false,
    sourceKind: "db-credential",
    result,
    // The generated zks user name (not a secret) the record is about; "" for a denied dialog.
    providerVersion: user ? `user=${user}` : "",
    errorCode,
    ...(all ? { approval: "dialog" as const } : {}),
  });
  // The language is looked up only when the sweep asks (--all).
  const revokeDialog = all ? (await resolveMessages(deps.lang)).revokeDatabaseCredentials({ name, engine, database: source.database, host: source.host }) : null;
  if (revokeDialog && !(await deps.human.approve(revokeDialog.title, revokeDialog.lines))) {
    let anchorError: { anchorError?: string } = {};
    let auditError: { code: string; message: string } | undefined;
    let store: AuditStore | undefined;
    try {
      store = deps.openAudit();
      store.append(entry("denied", "not_approved"));
      anchorError = await saveAnchor(deps, store);
    } catch {
      auditError = { code: "audit_failed", message: "the denial's audit record could not be written" };
    } finally {
      store?.close();
    }
    return json(EXIT_DENIED, { ok: false, error: { code: "not_approved", message: "denied or no answer in the approval dialog" }, ...(auditError ? { auditError } : {}), ...anchorError });
  }
  try {
    // Same CA as apply: a database behind a private CA must be reachable to be swept or revoked.
    const ca = source.ca ? await readCa(source.ca, name, { cwd: deps.cwd, readFile: deps.readFile }) : undefined;
    const { dropped, failed } = await sweepDbCredentials(source, { keychain: deps.keychain, connect: deps.dbConnect, scope: name, ca }, all);
    let auditError: { code: string; message: string } | undefined;
    let anchorError: { anchorError?: string } = {};
    if (dropped.length + failed.length > 0) {
      let store: AuditStore | undefined;
      try {
        store = deps.openAudit();
        for (const user of dropped) store.append(entry("applied", "", user));
        for (const f of failed) store.append(entry("failed", f.code, f.user));
        anchorError = await saveAnchor(deps, store);
      } catch {
        auditError = { code: "audit_failed", message: "the sweep ran but its audit records could not be written" };
      } finally {
        store?.close();
      }
    }
    // A user left behind is not a success: with --all it can still log in.
    const ok = failed.length === 0 && !auditError;
    return json(ok ? EXIT_OK : EXIT_FAILED, {
      ok,
      variable: name,
      engine,
      database: source.database,
      all,
      dropped,
      failed,
      ...(auditError ? { error: auditError } : {}),
      ...anchorError,
    });
  } catch (error) {
    if (!(error instanceof SourceError)) throw error;
    return json(EXIT_FAILED, { ok: false, error: { code: error.code, message: error.message } });
  }
}

async function where(deps: Deps, name: string | undefined, flags: Map<string, string>): Promise<RunOutput> {
  if (name === undefined) throw new UsageError(WHERE_USAGE);
  // Never echoed when invalid: it might be a pasted secret.
  if (!VARIABLE_NAME.test(name)) throw new UsageError(`NAME must match ${VARIABLE_NAME}`);
  const policyFlag = flags.get("--policy");
  const policy = await loadPolicy(deps, policyFlag);
  const inPolicy = Object.hasOwn(policy.variables, name);
  const keys = inPolicy ? (policy.variables[name] as Policy["variables"][string]).targets : [];
  const configs = keys.map((key) => policy.targets[key] as TargetConfig);
  const scan = await scanProject(deps.cwd, name, {
    exec: deps.exec,
    limit: deps.whereMaxFiles ?? WHERE_MAX_FILES,
    // The policy names every variable; it is zks's own file, not a reference.
    exclude: new Set([resolvePath(deps.cwd, policyFlag ?? "zks.policy.json")]),
  });
  const managed: Reference[] = [];
  const unmanaged: Reference[] = [];
  const consumers: Reference[] = [];
  for (const ref of scan.references) {
    if (ref.kind === "code" || ref.kind === "script") consumers.push(ref);
    // A dotenv template only documents the name: managed as soon as the policy has NAME.
    else if ((ref.kind === "dotenv" && isDotenvTemplate(ref.path)) ? inPolicy : coveredBy(ref, configs, deps.cwd)) managed.push(ref);
    else unmanaged.push(ref);
  }
  return json(EXIT_OK, {
    ok: true,
    name,
    inPolicy,
    targets: keys.map((key, i) => ({ target: key, provider: (configs[i] as TargetConfig).provider })),
    managed,
    unmanaged,
    consumers,
    scanned: scan.scanned,
    truncated: scan.truncated,
  });
}

interface AuditContext {
  project: string;
  agent: string;
  action: "set" | "rotate";
}

function appendOperation(
  deps: Deps,
  store: AuditStore,
  ctx: AuditContext,
  op: Operation,
  result: OperationResult["result"],
  extra: { version?: string; errorCode?: string },
  approval?: ApprovalMode,
): AuditRecord {
  return store.append({
    ts: deps.now().toISOString(),
    actorHuman: deps.user,
    actorAgent: ctx.agent,
    project: ctx.project,
    provider: op.target.provider,
    target: op.targetKey,
    environment: environmentOf(op.target),
    variableName: op.name,
    action: ctx.action,
    sensitive: op.variable.sensitive,
    sourceKind: op.sourceKind,
    result,
    providerVersion: extra.version ?? "",
    errorCode: extra.errorCode ?? "",
    ...(approval ? { approval } : {}),
  });
}

interface WriteOptions {
  agent: string;
  action: "set" | "rotate";
  /** Show the dialog even when every write is covered by a remembered approval. */
  alwaysAsk: boolean;
  /** Set for `zks rotate`: the dialog says a NEW value replaces the current one and names the values rebuilt from it. */
  rotate?: { name: string; rebuilt: string[] };
  /** Fields added to the JSON output. */
  extra: Record<string, unknown>;
}

/** Approves, resolves and writes ops in one apply; every write is audited with opts.action. */
async function writeOperations(
  deps: Deps,
  redactor: Redactor,
  policy: Policy,
  ops: Operation[],
  opts: WriteOptions,
): Promise<RunOutput> {
  if (ops.length > MAX_OPERATIONS_PER_APPROVAL) {
    return json(EXIT_USAGE, {
      ok: false,
      error: {
        code: "too_many_operations",
        message: `${ops.length} writes do not fit in one approval dialog (max ${MAX_OPERATIONS_PER_APPROVAL}); narrow with --only or --target`,
      },
    });
  }

  // Without the key of the vault nothing is remembered, and the human is asked.
  const trustState = await loadTrust(trustIo(deps)).catch((error: unknown) => {
    if (isLocked(error)) return { valid: false, destinations: [], locked: true };
    throw error;
  });
  // A timed trust that ran out counts as not trusted: its place is NEW again.
  const nowMs = deps.now().getTime();
  const active = trustState.destinations.filter((d) => isTrustActive(d, nowMs));
  const digests = new Map(ops.map((op) => [op.name, valueDigest(policy, op.name, deps.cwd)]));
  // Covered: an active entry has the place of the write and the digest of its exact value.
  const newOps = ops.filter((op) => !active.some((d) => d.key === trustKeyOf(op) && d.values?.some((v) => v.digest === digests.get(op.name))));
  const newKeys = [...new Set(newOps.map(trustKeyOf))];
  // A value read from the clipboard (directly or through a template/public key) always asks:
  // trust never lets clipboard content reach a destination without the human seeing it.
  const clipboardNames = [...new Set(ops.map((op) => op.name))].filter((name) => usesClipboard(policy, name));
  // Every write already covered: no dialog (unless the command always asks or the clipboard is read).
  // Otherwise the human sees every write. No dialog also means no language lookup.
  const approval: ApprovalMode = newKeys.length === 0 && !opts.alwaysAsk && clipboardNames.length === 0 ? "trusted" : "dialog";
  const dialog = approval === "trusted" ? null : await approvalDialog(deps, policy, ops, newOps, new Set(active.map((d) => d.key)), clipboardNames, opts.rotate);
  if (dialog) {
    const lines = dialog.lines;
    if (lines.length > MAX_LINES || lines.some((line) => line.length > MAX_DIALOG_LINE) || lines.join("\n").length > MAX_DIALOG_TEXT) {
      return json(EXIT_USAGE, {
        ok: false,
        error: { code: "dialog_too_long", message: "the approval text is too long for one dialog; narrow with --only or --target" },
      });
    }
  }
  const trustReport = trustState.valid ? {} : { trust: "locked" in trustState ? "locked" : "invalid" };

  const agent = opts.agent;
  const extra = opts.extra;
  const store = deps.openAudit();
  const results: OperationResult[] = [];
  try {
    const ctx: AuditContext = { project: policy.project, agent, action: opts.action };
    const record = (op: Operation, result: OperationResult["result"], extra: { version?: string; errorCode?: string }) =>
      appendOperation(deps, store, ctx, op, result, extra, approval);

    // With nothing new there is nothing to remember: only Deny / Approve.
    const decision =
      dialog === null
        ? "once"
        : newKeys.length > 0
          ? await deps.human.approveWithTrust(dialog.title, dialog.lines)
          : (await deps.human.approve(dialog.title, dialog.lines))
            ? "once"
            : "deny";
    if (decision === "deny") {
      for (const op of ops) {
        const entry = record(op, "denied", { errorCode: "not_approved" });
        results.push(toResult(op, entry, "denied", undefined, { code: "not_approved", message: "denied or no answer in the approval dialog" }));
      }
      const anchorError = await saveAnchor(deps, store);
      const mirror = await deps.mirror.sync(store);
      return json(EXIT_DENIED, { ok: false, project: policy.project, ...extra, approval, results, mirror, ...trustReport, ...anchorError });
    }

    let trustChange: { trusted?: string[]; trustedUntil?: string; trustError?: string } = {};
    if (decision !== "once") {
      try {
        const approved = newKeys.map((key) => {
          const names = new Set(newOps.filter((op) => trustKeyOf(op) === key).map((op) => op.name));
          return { key, values: [...names].map((name) => ({ name, digest: digests.get(name)! })) };
        });
        const trustedUntil = await rememberTrust(trustIo(deps), approved, decision, agent, deps.now());
        trustChange = { trusted: newKeys, ...(trustedUntil ? { trustedUntil } : {}) };
      } catch {
        trustChange = { trustError: "could not save the trusted destinations; this apply was still approved" };
      }
    }

    const byVariable = new Map<string, Operation[]>();
    for (const op of ops) byVariable.set(op.name, [...(byVariable.get(op.name) ?? []), op]);

    // One resolver per apply: each value is resolved once, in dependency order, and shared by the
    // templates and public keys derived from it. Every resolved value is zeroed in the finally below.
    // A clipboard value is cleared from the clipboard only once every write succeeded, and only if
    // the clipboard still holds it (see below). The reference is the resolver's: zeroed by dispose().
    let clipboardValue: SecretBuffer | null = null;
    let clipboard: { clipboardCleared?: boolean } = {};
    const warnings: SourceWarning[] = [];
    const warned = (): { warnings?: SourceWarning[] } => (warnings.length > 0 ? { warnings } : {});
    const resolver = createResolver(
      policy.variables,
      {
        exec: deps.exec,
        tools: deps.tools,
        keychain: deps.keychain,
        human: deps.human,
        lang: deps.lang,
        cwd: deps.cwd,
        readFile: deps.readFile,
        dbConnect: deps.dbConnect,
        randomBytes: deps.randomBytes,
        warn: (variable, code, message) => warnings.push({ variable, code, message }),
        keepClipboard: true,
      },
      (_name, spec, value) => {
        if (spec.sensitive) redactor.register(value);
        if (spec.source?.kind === "clipboard") clipboardValue = value;
      },
    );
    try {
      for (const [name, variableOps] of byVariable) {
        let value: SecretBuffer;
        try {
          value = await resolver.resolve(name);
        } catch (error) {
          const code = error instanceof SourceError ? error.code : "source_failed";
          const message = redactor.scrub(error instanceof Error ? error.message : String(error));
          for (const op of variableOps) {
            const entry = record(op, "failed", { errorCode: code });
            results.push(toResult(op, entry, "failed", undefined, { code, message }));
          }
          continue;
        }
        {
          for (const op of variableOps) {
            let version: string | undefined;
            try {
              checkRateLimit(deps.rateLimiter, `apply:${op.target.provider}`);
              const sink = deps.sinks[op.target.provider];
              ({ version } = await sink.apply(op, value, {
                fetch: deps.fetch,
                exec: deps.exec,
                keychain: deps.keychain,
                aws: deps.aws,
                tools: deps.tools,
              }));
            } catch (error) {
              const code = error instanceof SinkError || error instanceof VaultError ? error.code : "provider_error";
              const message = redactor.scrub(error instanceof Error ? error.message : String(error)).slice(0, 300);
              const entry = record(op, "failed", { errorCode: code });
              results.push(toResult(op, entry, "failed", undefined, { code, message }));
              continue;
            }
            let entry: AuditRecord;
            try {
              entry = record(op, "applied", { version });
            } catch {
              throw new AuditWriteError(op);
            }
            results.push(toResult(op, entry, "applied", version));
          }
        }
      }
      // Kept after a failed write, so a retry finds the value; cleared once it reached every destination.
      // Compared before resolver.dispose() zeroes the value.
      // Set by the onResolved callback, which TypeScript's narrowing does not see.
      const readValue = clipboardValue as SecretBuffer | null;
      if (readValue !== null) {
        const allApplied = results.every((r) => r.result === "applied");
        clipboard = { clipboardCleared: allApplied ? await clearClipboard(deps.exec, readValue) : false };
      }
    } catch (error) {
      if (!(error instanceof AuditWriteError)) throw error;
      // Stop: further writes would go unaudited.
      await saveAnchor(deps, store);
      return json(EXIT_FAILED, { ok: false, error: { code: "audit_failed", message: error.message }, ...extra, approval, results, ...warned(), ...trustChange });
    } finally {
      resolver.dispose();
    }

    const anchorError = await saveAnchor(deps, store);
    const mirror: MirrorResult = await deps.mirror.sync(store);
    const ok = results.every((r) => r.result === "applied");
    return json(ok ? EXIT_OK : EXIT_FAILED, {
      ok,
      project: policy.project,
      ...extra,
      approval,
      results,
      ...warned(),
      ...clipboard,
      mirror,
      ...trustChange,
      ...trustReport,
      ...anchorError,
    });
  } finally {
    store.close();
  }
}

function toResult(
  op: Operation,
  entry: AuditRecord,
  result: OperationResult["result"],
  version?: string,
  error?: { code: string; message: string },
): OperationResult {
  return {
    name: op.name,
    target: op.targetKey,
    provider: op.target.provider,
    environment: environmentOf(op.target),
    sensitive: op.variable.sensitive,
    source: op.sourceKind,
    result,
    ...(version ? { version } : {}),
    ...(error ? { error } : {}),
    auditId: entry.auditId,
  };
}

async function init(deps: Deps, path: string | undefined, project: string | undefined, detect: boolean | undefined, templateName: string | undefined): Promise<RunOutput> {
  const file = resolvePath(deps.cwd, path ?? "zks.policy.json");
  let template: Record<string, unknown>;
  let detected: string[] = [];
  if (detect) {
    const result = await detectPolicy(deps.cwd, project ?? "my-project");
    template = { version: 1, project: result.project, targets: result.targets, variables: result.variables };
    detected = result.detected;
  } else if (templateName) {
    const tpl = getTemplate(templateName);
    if (!tpl) throw new UsageError(`unknown template "${templateName}"; available: nextjs, rails, django, node, generic`);
    template = { version: 1, project: project ?? "my-project", ...tpl };
  } else {
    template = {
      version: 1,
      project: project ?? "my-project",
      targets: {
        "vercel-prod": { provider: "vercel", projectId: "prj_REPLACE_ME", teamId: "team_REPLACE_ME", environments: ["production", "preview"] },
        "aws-ssm-prod": { provider: "aws-ssm", region: "us-east-1", prefix: "/my-project/prod/" },
      },
      variables: {
        API_SIGNING_KEY: { sensitive: true, source: { kind: "generate", bytes: 32 }, targets: ["vercel-prod", "aws-ssm-prod"] },
        NEXT_PUBLIC_SITE_URL: { sensitive: false, value: "https://example.com", targets: ["vercel-prod"] },
      },
    };
  }
  const created = await deps.createFile(file, `${JSON.stringify(template, null, 2)}\n`);
  if (!created) throw new UsageError(`${file} already exists`);
  return json(EXIT_OK, { ok: true, created: file, detected: detect ? detected : undefined });
}

function getTemplate(name: string): Record<string, unknown> | null {
  switch (name) {
    case "nextjs":
      return {
        targets: {
          "vercel-prod": { provider: "vercel", projectId: "prj_REPLACE_ME", teamId: "team_REPLACE_ME", environments: ["production", "preview"] },
          dev: { provider: "dotenv", path: ".env.local" },
        },
        variables: {
          NEXT_PUBLIC_SITE_URL: { sensitive: false, value: "https://example.com", targets: ["vercel-prod"] },
          DATABASE_URL: { sensitive: true, source: { kind: "keychain", service: "db", account: "url" }, targets: ["dev"] },
          NEXTAUTH_SECRET: { sensitive: true, source: { kind: "generate", format: "jwt-secret" }, targets: ["vercel-prod", "dev"] },
        },
        environments: { dev: { targets: ["dev"] }, prod: { targets: ["vercel-prod"] } },
      };
    case "rails":
      return {
        targets: {
          "vercel-prod": { provider: "vercel", projectId: "prj_REPLACE_ME", teamId: "team_REPLACE_ME", environments: ["production", "preview"] },
          dev: { provider: "dotenv", path: ".env.local" },
        },
        variables: {
          DATABASE_URL: { sensitive: true, source: { kind: "keychain", service: "db", account: "url" }, targets: ["dev"] },
          RAILS_MASTER_KEY: { sensitive: true, source: { kind: "generate", format: "jwt-secret" }, targets: ["vercel-prod", "dev"] },
          SECRET_KEY_BASE: { sensitive: true, source: { kind: "generate", format: "jwt-secret" }, targets: ["vercel-prod"] },
        },
        environments: { dev: { targets: ["dev"] }, prod: { targets: ["vercel-prod"] } },
      };
    case "django":
      return {
        targets: {
          "vercel-prod": { provider: "vercel", projectId: "prj_REPLACE_ME", teamId: "team_REPLACE_ME", environments: ["production", "preview"] },
          dev: { provider: "dotenv", path: ".env.local" },
        },
        variables: {
          DATABASE_URL: { sensitive: true, source: { kind: "keychain", service: "db", account: "url" }, targets: ["dev"] },
          DJANGO_SECRET_KEY: { sensitive: true, source: { kind: "generate", format: "jwt-secret" }, targets: ["vercel-prod", "dev"] },
          ALLOWED_HOSTS: { sensitive: false, value: "localhost,127.0.0.1", targets: ["dev"] },
        },
        environments: { dev: { targets: ["dev"] }, prod: { targets: ["vercel-prod"] } },
      };
    case "node":
      return {
        targets: {
          "vercel-prod": { provider: "vercel", projectId: "prj_REPLACE_ME", teamId: "team_REPLACE_ME", environments: ["production", "preview"] },
          dev: { provider: "dotenv", path: ".env.local" },
        },
        variables: {
          DATABASE_URL: { sensitive: true, source: { kind: "keychain", service: "db", account: "url" }, targets: ["dev"] },
          JWT_SECRET: { sensitive: true, source: { kind: "generate", format: "jwt-secret" }, targets: ["vercel-prod", "dev"] },
          API_KEY: { sensitive: true, source: { kind: "keychain", service: "api", account: "key" }, targets: ["dev"] },
        },
        environments: { dev: { targets: ["dev"] }, prod: { targets: ["vercel-prod"] } },
      };
    case "generic":
      return {
        targets: {
          "vercel-prod": { provider: "vercel", projectId: "prj_REPLACE_ME", teamId: "team_REPLACE_ME", environments: ["production", "preview"] },
          dev: { provider: "dotenv", path: ".env.local" },
        },
        variables: {
          API_KEY: { sensitive: true, source: { kind: "generate", format: "jwt-secret" }, targets: ["vercel-prod", "dev"] },
          DATABASE_URL: { sensitive: true, source: { kind: "keychain", service: "db", account: "url" }, targets: ["dev"] },
        },
        environments: { dev: { targets: ["dev"] }, prod: { targets: ["vercel-prod"] } },
      };
    default:
      return null;
  }
}

function parseAccount(value: string | undefined): string {
  if (!value || (!(TOKEN_ACCOUNTS as readonly string[]).includes(value) && cpanelTokenOrigin(value) === null)) {
    throw new UsageError(`provider must be one of ${TOKEN_ACCOUNTS_TEXT}`);
  }
  return value;
}

async function auth(deps: Deps, sub: string | undefined, arg: string | undefined): Promise<RunOutput> {
  switch (sub) {
    case "status": {
      const status: Record<string, boolean> = {};
      for (const account of TOKEN_ACCOUNTS) status[account] = await deps.keychain.has(ZKS_KEYCHAIN_SERVICE, account);
      return json(EXIT_OK, { ok: true, keychainService: ZKS_KEYCHAIN_SERVICE, tokens: status });
    }
    case "set": {
      const account = parseAccount(arg);
      const prompt = (await resolveMessages(deps.lang)).promptToken(account);
      const value = await deps.human.promptSecret(prompt.title, prompt.lines.join("\n"));
      if (!value) return json(EXIT_DENIED, { ok: false, error: { code: "cancelled", message: "no token entered" } });
      try {
        await deps.keychain.set(ZKS_KEYCHAIN_SERVICE, account, value);
      } finally {
        value.dispose();
      }
      return json(EXIT_OK, { ok: true, stored: account });
    }
    case "delete": {
      const account = parseAccount(arg);
      const confirm = (await resolveMessages(deps.lang)).deleteToken(account);
      const approved = await deps.human.approve(confirm.title, confirm.lines);
      if (!approved) return json(EXIT_DENIED, { ok: false, error: { code: "not_approved", message: "deletion not approved" } });
      const removed = await deps.keychain.remove(ZKS_KEYCHAIN_SERVICE, account);
      return json(EXIT_OK, { ok: true, removed });
    }
    default:
      throw new UsageError("usage: zks auth status | zks auth set <provider> | zks auth delete <provider>");
  }
}

const ANCHOR_FILE = "zks-audit-anchor.json";

/** A value from a file or archive, safe for a dialog line: printable ASCII only, bounded. */
function shownText(value: string, max = 60): string {
  const clean = sanitizeLine(value);
  return clean.length > max ? `${clean.slice(0, max)}...` : clean;
}

/** Distinct values, sanitized, at most `limit` shown. */
function summarize(values: string[], limit: number, andMore: (n: number) => string): string {
  const distinct = [...new Set(values.map((v) => shownText(v)))];
  return distinct.slice(0, limit).join(", ") + (distinct.length > limit ? ` ${andMore(distinct.length - limit)}` : "");
}
const IMPORT_TEXT_FIELDS = [
  "auditId", "ts", "actorHuman", "actorAgent", "project", "provider", "target", "environment",
  "variableName", "action", "sourceKind", "result", "providerVersion", "errorCode", "prevHash", "hash",
] as const;
const IMPORT_REQUIRED = new Set<string>(["auditId", "ts", "project", "prevHash", "hash"]);

/** Keeps exactly the audit fields (anything else would change what the hash covers) and checks their types. */
function parseImportedRecords(raw: unknown[]): AuditRecord[] {
  return raw.map((item, i) => {
    const bad = (why: string): never => {
      throw new UsageError(`import: record ${i + 1} ${why}`);
    };
    if (typeof item !== "object" || item === null || Array.isArray(item)) return bad("is not an object");
    const r = item as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const field of IMPORT_TEXT_FIELDS) {
      const value = r[field];
      if (typeof value !== "string" || (value === "" && IMPORT_REQUIRED.has(field))) return bad(`has an invalid ${field}`);
      out[field] = value;
    }
    if (typeof r.sensitive !== "boolean") return bad("has an invalid sensitive");
    out.sensitive = r.sensitive;
    const approval = r.approval ?? "";
    if (approval !== "" && approval !== "dialog" && approval !== "trusted") return bad("has an invalid approval");
    out.approval = approval;
    out.mirroredAt = "";
    return out as unknown as AuditRecord;
  });
}

/** `zks audit export` lists newest first; a chain is appended oldest first. */
function chainOrder(records: AuditRecord[]): AuditRecord[] {
  return records.length > 1 && records[0]!.prevHash === records[1]!.hash ? [...records].reverse() : records;
}

/** Every hash must recompute from its prevHash and fields, and each record must follow the previous one. */
function checkImportedChain(records: AuditRecord[], headHash: string): void {
  let prev = headHash;
  records.forEach((record, i) => {
    const { hash: _hash, mirroredAt: _mirroredAt, ...rest } = record;
    if (record.prevHash !== prev) {
      throw new UsageError(
        i === 0
          ? "import: the first record does not continue the local audit chain (its prevHash is not the local head)"
          : `import: record ${i + 1} does not link to the previous record (broken prevHash)`,
      );
    }
    if (computeHash(prev, rest) !== record.hash) throw new UsageError(`import: record ${i + 1} has a hash that does not match its content`);
    prev = record.hash;
  });
}

function parseAnchorFile(text: string): { count: number; hash: string } {
  try {
    const a = JSON.parse(text) as { count?: unknown; hash?: unknown };
    if (Number.isInteger(a.count) && (a.count as number) >= 0 && typeof a.hash === "string" && /^[0-9a-f]{64}$/.test(a.hash)) {
      return { count: a.count as number, hash: a.hash };
    }
  } catch {
    // falls through to the error below
  }
  throw new UsageError("restore: the archive's audit anchor is missing or malformed");
}

/** A metadata-only record about `zks audit import/restore` itself. */
function auditMeta(deps: Deps, action: "import" | "restore", result: AuditResult, detail: string, errorCode: string, approval?: ApprovalMode, version = "") {
  return {
    ts: deps.now().toISOString(),
    actorHuman: deps.user,
    actorAgent: deps.agentId,
    project: "audit",
    provider: "audit" as const,
    target: "audit.db",
    environment: detail,
    variableName: "",
    action,
    sensitive: false,
    sourceKind: "literal" as const,
    result,
    providerVersion: version,
    errorCode,
    ...(approval ? { approval } : {}),
  };
}

async function audit(deps: Deps, sub: string | undefined, flags: Map<string, string>): Promise<RunOutput> {
  const store = deps.openAudit();
  try {
    switch (sub) {
      case "list": {
        const limitRaw = flags.get("--limit") ?? "50";
        const limit = Number(limitRaw);
        if (!Number.isInteger(limit) || limit < 1 || limit > 1000) throw new UsageError("--limit must be an integer between 1 and 1000");
        return json(EXIT_OK, { ok: true, records: store.list({ limit, project: flags.get("--project") }) });
      }
      case "verify": {
        let unchecked: { anchorError?: string } = {};
        const anchor = await readAuditAnchor(deps.keychain).catch((error: unknown) => {
          if (!isLocked(error)) throw error;
          unchecked = { anchorError: "the audit anchor could not be checked, so records missing from the end would not be noticed: it is protected and zks does not have the key of the vault; run `zks vault unlock`" };
          return null;
        });
        const result = store.verify(anchor ?? undefined);
        return json(result.ok ? EXIT_OK : EXIT_FAILED, { ...result, anchored: anchor !== null, ...unchecked });
      }
      case "sync": {
        const mirror = await deps.mirror.sync(store);
        return json(mirror.error ? EXIT_FAILED : EXIT_OK, { ok: !mirror.error, mirror });
      }
      case "export": {
        const output = flags.get("--output") ?? "-";
        const project = flags.get("--project");
        const format = flags.get("--format") ?? "json";
        if (format !== "json" && format !== "jsonl") throw new UsageError("--format must be json or jsonl");
        const records = store.list({ project });
        let content: string;
        if (format === "jsonl") {
          content = records.map((r) => JSON.stringify(r)).join("\n") + "\n";
        } else {
          content = JSON.stringify(records, null, 2) + "\n";
        }
        if (output === "-") {
          return { exitCode: EXIT_OK, stdout: content };
        }
        await deps.createFile(resolvePath(deps.cwd, output), content);
        return json(EXIT_OK, { ok: true, exported: records.length, file: output });
      }
      case "import": {
        const input = flags.get("--input");
        if (!input) throw new UsageError("zks audit import --input FILE");
        if (input === "-") throw new UsageError("stdin import not supported; use --input FILE");
        const project = flags.get("--project");
        const filePath = resolvePath(deps.cwd, input);
        const text = await deps.readFile(filePath).catch(() => null);
        if (!text) throw new UsageError("import: cannot read " + filePath);
        let parsed: unknown;
        try {
          parsed = JSON.parse(text.toString("utf8"));
        } catch {
          throw new UsageError("import: file must be valid JSON array of audit records");
        }
        if (!Array.isArray(parsed)) throw new UsageError("import: file must be a JSON array");
        const records = chainOrder(parseImportedRecords(parsed));
        if (records.length === 0) throw new UsageError("import: file has no records");
        // The file must continue the local chain exactly: fabricated or edited history is refused.
        checkImportedChain(records, store.head().hash);
        if (project && records.some((r) => r.project !== project)) {
          throw new UsageError("import: --project given but the file holds records of other projects");
        }
        const importMessages = (await resolveMessages(deps.lang));
        const more = importMessages.andMore;
        const dialog = importMessages.importAudit({
          count: records.length,
          projects: summarize(records.map((r) => r.project), 5, more),
          actors: summarize(records.map((r) => `${r.actorHuman}/${r.actorAgent}`), 5, more),
          from: shownText(records.map((r) => r.ts).sort()[0]!),
          to: shownText(records.map((r) => r.ts).sort().at(-1)!),
          actions: summarize(records.map((r) => r.action), 5, more),
          approvals: summarize(records.map((r) => r.approval || "none"), 3, more),
        });
        const approved = await deps.human.approve(dialog.title, dialog.lines);
        if (!approved) {
          store.append(auditMeta(deps, "import", "denied", `${records.length} records`, "not_approved"));
          const anchorError = await saveAnchor(deps, store);
          return json(EXIT_DENIED, { ok: false, error: { code: "not_approved", message: "import not approved" }, ...anchorError });
        }
        try {
          store.appendChain(records);
        } catch (error) {
          throw new UsageError("import: " + (error instanceof Error ? error.message : String(error)));
        }
        store.append(auditMeta(deps, "import", "applied", `${records.length} records`, "", "dialog"));
        const newAnchor = store.head();
        const anchorError = await saveAnchor(deps, store);
        return json(EXIT_OK, { ok: true, imported: records.length, newCount: newAnchor.count, newHash: newAnchor.hash, ...anchorError });
      }
      case "backup": {
        const output = flags.get("--output");
        if (!output) throw new UsageError("zks audit backup --output FILE");
        const filePath = resolvePath(deps.cwd, output);
        const paths = zksPaths(deps.home);
        const keychainAnchor = await readAuditAnchor(deps.keychain);
        // A backup without an anchor could never be restored (restore verifies the chain against it).
        if (!keychainAnchor) throw new UsageError("backup: no audit anchor in the Keychain; run an audit-writing command first");
        // An archive restore would always refuse (chain broken, or the anchor out of step) is never written.
        const verification = store.verify(keychainAnchor);
        const localHead = store.head();
        if (!verification.ok) throw new UsageError(`backup: the audit chain does not verify (${verification.brokenAt ?? "broken"}); nothing was written`);
        if (localHead.count !== keychainAnchor.count || localHead.hash !== keychainAnchor.hash) {
          throw new UsageError("backup: the audit log does not match the Keychain anchor; nothing was written");
        }
        // Fold the WAL into audit.db: tar copies the main file only.
        if (!store.checkpoint()) throw new UsageError("backup: the audit log could not be fully written to audit.db (busy); try again; nothing was written");
        // The anchor is staged in a private directory that only this process can read, never at a fixed path.
        const staging = mkdtempSync(join(tmpdir(), "zks-backup-"));
        try {
          chmodSync(staging, 0o700);
          const anchorPath = join(staging, ANCHOR_FILE);
          writeFileSync(anchorPath, JSON.stringify(keychainAnchor), { flag: "wx", mode: 0o600 });
          const tar = await deps.exec("tar", ["-czf", filePath, "-C", dirname(paths.auditDb), basename(paths.auditDb), "-C", dirname(paths.trustFile), basename(paths.trustFile), "-C", staging, ANCHOR_FILE]);
          if (tar.code !== 0) throw new UsageError("backup failed: " + tar.stderr.toString("utf8"));
        } finally {
          rmSync(staging, { recursive: true, force: true });
        }
        try {
          chmodSync(filePath, 0o600);
        } catch {
          // The archive is only guaranteed private where tar created it; nothing to do if it is absent.
        }
        return json(EXIT_OK, { ok: true, backup: filePath });
      }
      case "restore": {
        const input = flags.get("--input");
        if (!input) throw new UsageError("zks audit restore --input FILE");
        const filePath = resolvePath(deps.cwd, input);
        const paths = zksPaths(deps.home);
        // Everything extracted is untrusted and lives in a private directory removed on every exit.
        const work = mkdtempSync(join(tmpdir(), "zks-restore-"));
        try {
          chmodSync(work, 0o700);
          const extractDir = join(work, "extract");
          mkdirSync(extractDir, { mode: 0o700 });
          const tar = await deps.exec("tar", ["-xzf", filePath, "-C", extractDir]);
          if (tar.code !== 0) throw new UsageError("restore failed: " + tar.stderr.toString("utf8"));
          const dbPath = join(extractDir, "audit.db");
          const trustFilePath = join(extractDir, "trust.json");
          const anchorFilePath = join(extractDir, ANCHOR_FILE);
          for (const file of [dbPath, trustFilePath, anchorFilePath]) {
            const st = lstatSync(file, { throwIfNoEntry: false });
            if (!st || !st.isFile()) throw new UsageError("restore: the archive must hold audit.db, trust.json and " + ANCHOR_FILE + " as regular files");
          }
          const anchor = parseAnchorFile(readFileSync(anchorFilePath, "utf8"));
          // The chain is verified in the extracted copy; the real files are not touched yet.
          const extracted = (() => {
            try {
              return openAuditStore(dbPath);
            } catch {
              throw new UsageError("restore: audit.db is not a valid audit database");
            }
          })();
          let backupHead: { count: number; hash: string };
          let verified: AuditRecord[] = [];
          // The archive's own schema is never trusted: its records are replayed into a scratch database
          // created here, a dry run that refuses unstorable records before the dialog; the live log is
          // then replaced from these verified records (never from the archive's file).
          const rebuiltPath = join(work, "rebuilt.db");
          try {
            const verification = extracted.verify(anchor);
            if (!verification.ok) {
              throw new UsageError(`restore: the audit chain does not verify against the backup anchor (${verification.brokenAt ?? "broken"})`);
            }
            backupHead = extracted.head();
            if (backupHead.count !== anchor.count || backupHead.hash !== anchor.hash) {
              throw new UsageError("restore: the audit log holds records beyond the backup anchor");
            }
            verified = extracted.list({ limit: backupHead.count }).reverse();
            const rebuilt = openAuditStore(rebuiltPath);
            try {
              rebuilt.appendChain(verified);
              const rebuiltHead = rebuilt.head();
              if (rebuiltHead.count !== anchor.count || rebuiltHead.hash !== anchor.hash) {
                throw new UsageError("restore: the rebuilt audit log does not match the backup anchor");
              }
            } finally {
              rebuilt.close();
            }
          } catch (error) {
            if (error instanceof UsageError) throw error;
            throw new UsageError("restore: the audit database could not be read: " + (error instanceof Error ? error.message : String(error)));
          } finally {
            extracted.close();
          }
          let trustFile: TrustFile;
          try {
            trustFile = JSON.parse(readFileSync(trustFilePath, "utf8")) as TrustFile;
          } catch {
            throw new UsageError("restore: trust.json is not valid JSON");
          }
          const trustState = await loadTrust({ keychain: deps.keychain, readTrust: async () => trustFile, writeTrust: async () => undefined });
          if (!trustState.valid) throw new UsageError("restore: trust.json signature does not verify with this machine's Keychain key");

          const current = store.head();
          // Where the backup's history departs from the local log (null: one is a prefix of the other).
          let divergenceAt: { record: number; lost: number; total: number } | null = null;
          let compareFailed = false;
          try {
            const local = store.list({ limit: current.count }).reverse();
            const shared = Math.min(local.length, verified.length);
            for (let i = 0; i < shared; i++) {
              if (local[i]!.hash !== verified[i]!.hash) {
                divergenceAt = { record: i + 1, lost: local.length - i, total: local.length };
                break;
              }
            }
          } catch {
            compareFailed = true;
          }
          // A timed trust that already ran out grants nothing, so it is not announced.
          // A place may have several entries, one per approval: it is named once.
          const places = [...new Set(trustState.destinations.filter((d) => isTrustActive(d, deps.now().getTime())).map((d) => d.key))];
          const restoreMessages = (await resolveMessages(deps.lang));
          const dialog = restoreMessages.restoreAudit({
            divergenceAt,
            compareFailed,
            backupOlder: backupHead.count < current.count,
            backupRecords: backupHead.count,
            currentRecords: current.count,
            // A command or login key starts with a 64-character digest that would hide what it is.
            places: places.slice(0, 15).map((key) => shownText(commandOfTrustKey(key) ?? loginOfTrustKey(key) ?? key, 80)),
            morePlaces: Math.max(0, places.length - 15),
            placesCount: places.length,
          });
          const previousTrust = await deps.readTrust();
          if (!(await deps.human.approve(dialog.title, dialog.lines))) {
            return json(EXIT_DENIED, { ok: false, error: { code: "not_approved", message: "restore not approved" } });
          }

          const previousAnchor = await readAuditAnchor(deps.keychain);
          // No file is swapped: the rows are replaced inside one write transaction on the live database, so
          // another zks process with audit.db open keeps writing to the same database and waits for the lock.
          // The Keychain anchor and trust.json are written while that transaction is still open and COMMIT
          // comes last: if either write (or the COMMIT) fails, the transaction rolls back, the old rows and
          // triggers (and anything other processes appended meanwhile) stay exactly as they were, and only
          // the anchor/trust already written are put back.
          let previousHead: { count: number; hash: string } = current;
          let anchorVerified = false;
          let anchorTouched = false;
          let trustTouched = false;
          // Held from the check below until trust.json is written or put back.
          const releaseTrust = deps.lockTrust();
          try {
            await store.replaceChain(verified, {
              expectedHead: anchor,
              anchor: previousAnchor ?? undefined,
              beforeCommit: async (info) => {
                previousHead = info.previousHead;
                anchorVerified = info.anchorVerified;
                // The lock is held: what is replaced must be exactly what the human saw in the dialog.
                if (previousHead.count !== current.count || previousHead.hash !== current.hash) {
                  throw new UsageError("restore: the audit log changed after you approved; nothing was changed, run restore again");
                }
                // The same for the remembered places: a `zks trust remove` made meanwhile is not undone.
                if (JSON.stringify(await deps.readTrust()) !== JSON.stringify(previousTrust)) {
                  throw new UsageError("restore: the remembered places changed after you approved; nothing was changed, run restore again");
                }
                // The flags are set before each write: a write that persisted and then threw is still rolled back.
                // trust.json goes last: it cannot be removed through deps, so nothing may fail after it is written.
                anchorTouched = true;
                await writeAuditAnchor(deps.keychain, anchor);
                trustTouched = true;
                await deps.writeTrust(trustFile);
              },
            });
          } catch (error) {
            // Every rollback step runs on its own; the original error is kept and the leftovers are named.
            const notRolledBack: string[] = [];
            const step = async (name: string, undo: () => void | Promise<unknown>) => {
              try {
                await undo();
              } catch {
                notRolledBack.push(name);
              }
            };
            // With no previous trust.json there is nothing to put back and deps cannot remove the file: write a
            // validly signed empty one instead, so the backup's destinations are never left trusted.
            if (trustTouched) await step("trust.json", () => (previousTrust ? deps.writeTrust(previousTrust) : saveTrust(trustIo(deps), [])));
            if (anchorTouched) {
              await step(
                "Keychain anchor",
                // Back to the old anchor exactly. It advances to the live head only when the live chain verified against
                // that anchor inside the transaction (records were appended after it): a log that had already diverged
                // from its anchor is never re-anchored, which would erase the tamper evidence.
                () =>
                  previousAnchor
                    ? writeAuditAnchor(deps.keychain, anchorVerified ? previousHead : previousAnchor)
                    : deps.keychain.remove(ZKS_KEYCHAIN_SERVICE, AUDIT_ANCHOR_ACCOUNT),
              );
            }
            if (error instanceof AuditChangedError && notRolledBack.length === 0) {
              throw new UsageError("restore: the audit log changed after you approved; nothing was changed, run restore again");
            }
            const message = error instanceof Error ? error.message : String(error);
            if (notRolledBack.length > 0) throw new Error(`${message}; could not be rolled back: ${notRolledBack.join(", ")}`, { cause: error });
            if (!anchorTouched && /locked|busy/i.test(message)) throw new UsageError("restore: the local audit log is busy; nothing was changed, try again");
            throw error;
          } finally {
            releaseTrust();
          }
          // The restore is committed. The full check runs here, outside the lock: the inserts above were not re-hashed.
          const committed = store.verify(anchor);
          if (!committed.ok) {
            return json(EXIT_FAILED, {
              ok: false,
              restored: true,
              error: {
                code: "restore_unverified",
                message: `the restored log does not verify: ${committed.brokenAt ?? "broken"}; run zks audit verify and restore the backup again`,
              },
            });
          }
          // From here on problems are warnings, never a failed restore.
          let count = backupHead.count;
          let warning: string | undefined;
          let anchorError: { anchorError?: string } = {};
          try {
            store.append(auditMeta(deps, "restore", "applied", `${backupHead.count} records`, "", "dialog", `previous ${previousHead.count}:${previousHead.hash}`));
            anchorError = await saveAnchor(deps, store);
            count = store.head().count;
          } catch (error) {
            warning = "restored, but the restore record could not be written: " + (error instanceof Error ? error.message : String(error));
          }
          return json(EXIT_OK, { ok: true, restored: true, count, ...(warning ? { warning } : {}), ...anchorError });
        } finally {
          rmSync(work, { recursive: true, force: true });
        }
      }
      default:
        throw new UsageError("usage: zks audit list [--limit N] [--project P] | zks audit verify | zks audit sync | zks audit export [--output FILE] [--format json|jsonl] [--project P] | zks audit import --input FILE [--project P] | zks audit backup --output FILE | zks audit restore --input FILE");
    }
  } finally {
    store.close();
  }
}

async function trust(deps: Deps, sub: string | undefined, key: string | undefined): Promise<RunOutput> {
  const io = trustIo(deps);
  switch (sub) {
    case "list": {
      const state = await loadTrust(io);
      return json(EXIT_OK, {
        ok: true,
        valid: state.valid,
        destinations: state.destinations.map((d) => ({
          ...d,
          // The names only; a command or a login has none (its digest covers them).
          ...(commandOfTrustKey(d.key) === null && loginOfTrustKey(d.key) === null ? { values: d.values?.map((v) => v.name) ?? [] } : {}),
          ...(d.expiresAt === undefined ? {} : { expired: !isTrustActive(d, deps.now().getTime()) }),
          description: describeTrustKey(d.key) + (coversNothing(d) ? "; saved by an older zks, it covers no value: every write there asks again" : ""),
        })),
      });
    }
    case "remove": {
      // Reducing trust is always safe, so it needs no dialog. The key is only echoed once it is known.
      if (key === undefined) throw new UsageError("usage: zks trust remove <key>");
      await updateTrust(io, (destinations) => {
        const kept = destinations.filter((d) => d.key !== key);
        if (kept.length === destinations.length) throw new UsageError("not a trusted destination; see `zks trust list`");
        return kept;
      });
      return json(EXIT_OK, { ok: true, removed: key });
    }
    default:
      throw new UsageError("usage: zks trust list | zks trust remove <key>");
  }
}

async function config(deps: Deps, sub: string | undefined, key: string | undefined, value: string | undefined): Promise<RunOutput> {
  const current = await deps.readConfig();
  switch (sub) {
    case "show":
      return json(EXIT_OK, { ok: true, config: current });
    case "set": {
      if (key === "capture-profile") {
        if (value === undefined || !CAPTURE_PROFILE.test(value)) {
          throw new UsageError("capture-profile must be an ego-browser profile id (letters, digits, space, _ . -; at most 64)");
        }
        if (!(await approveConfig(deps, { kind: "set-capture-profile", value }))) {
          return configNotApproved();
        }
        const next = { ...current, capture: { ...current.capture, profileId: value } };
        await deps.writeConfig(next);
        return json(EXIT_OK, { ok: true, config: next });
      }
      if (key !== "sheets-webhook") {
        throw new UsageError(
          "usage: zks config set sheets-webhook <https://script.google.com/macros/s/.../exec> | zks config set capture-profile <profileId>",
        );
      }
      if (!value || !SHEETS_WEBHOOK_URL.test(value)) throw new UsageError("sheets-webhook must be a deployed Apps Script URL ending in /exec");
      if (!(await approveConfig(deps, { kind: "set-sheets-webhook", value }))) {
        return configNotApproved();
      }
      const next = { ...current, sheets: { ...current.sheets, webhookUrl: value } };
      await deps.writeConfig(next);
      return json(EXIT_OK, { ok: true, config: next });
    }
    case "unset": {
      if (key === "capture-profile") {
        if (!(await approveConfig(deps, { kind: "unset-capture-profile" }))) {
          return configNotApproved();
        }
        const next = { ...current, capture: {} };
        await deps.writeConfig(next);
        return json(EXIT_OK, { ok: true, config: next });
      }
      if (key !== "sheets-webhook") throw new UsageError("usage: zks config unset sheets-webhook | zks config unset capture-profile");
      if (!(await approveConfig(deps, { kind: "unset-sheets-webhook" }))) {
        return configNotApproved();
      }
      const next = { ...current, sheets: {} };
      await deps.writeConfig(next);
      return json(EXIT_OK, { ok: true, config: next });
    }
    default:
      throw new UsageError(
        "usage: zks config show | zks config set sheets-webhook <url> | zks config set capture-profile <profileId> | " +
          "zks config unset sheets-webhook | zks config unset capture-profile",
      );
  }
}

async function approveConfig(deps: Deps, change: ConfigChange): Promise<boolean> {
  const dialog = (await resolveMessages(deps.lang)).configChange(change);
  return deps.human.approve(dialog.title, dialog.lines);
}

function configNotApproved(): RunOutput {
  return json(EXIT_DENIED, { ok: false, error: { code: "not_approved", message: "config change not approved" } });
}
