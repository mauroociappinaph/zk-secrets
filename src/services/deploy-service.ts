import { createHash } from "node:crypto";
import { createReadStream, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { readFile, readdir, realpath, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, dirname, join, relative } from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { AuditResult, AuditStore } from "../audit/types.ts";
import { json, saveAnchor } from "../core/output.ts";
import {
  EXIT_DENIED,
  EXIT_FAILED,
  EXIT_OK,
  EXIT_USAGE,
  MAX_DIALOG_LINE,
  MAX_DIALOG_TEXT,
  type Deps,
  type RunOutput,
} from "../core/types.ts";
import { MAX_LINES, sanitizeLine } from "../gate/dialog.ts";
import { resolveMessages } from "../gate/messages.ts";
import { SAFE_PATH, resolveExecutable } from "../platform/exec.ts";
import { SYSTEM_LIBEXEC, zksPaths } from "../platform/paths.ts";
import { SANDBOX_EXEC, sandboxProfile } from "../platform/sandbox.ts";
import { secondLimits, stampEntry, stampTree } from "../platform/stamp.ts";
import { PolicyError } from "../policy/validate.ts";
import type { DeployConfig, Policy, VariableSpec } from "../policy/types.ts";
import { Redactor, secretForms } from "../secret/redactor.ts";
import { SecretBuffer } from "../secret/secret-buffer.ts";
import { withToken } from "../sinks/http.ts";
import { SinkError } from "../sinks/types.ts";
import { isDeploymentId, isProductionDomain, promote, readDeployment, readLive, readProject, rollback, type AliasJob, type DeploymentState } from "../sinks/vercel-deploy.ts";
import { SourceError, createResolver } from "../sources/resolve.ts";

const MINUTE = 60_000;
/** Longest time each command may take; every wait of a deploy is bounded. */
const LIMITS = { git: MINUTE, version: MINUTE, pull: 5 * MINUTE, build: 45 * MINUTE, deploy: 30 * MINUTE };
const POLL_MS = 3_000;
const READY_POLLS = 100;
const LIVE_POLLS = 40;
const JOB_READS = 5;
const CHECK_MS = 5 * MINUTE;
const HEALTH_MS = 5_000;
const HEALTH_POLLS = 20;
const HEALTH_TIMEOUT_MS = 10_000;
/** Right after a promotion the old version may still answer: one good answer proves nothing. */
const HEALTHY_IN_A_ROW = 3;
/** Vercel stops counting a promote or rollback as running after this time. */
const STALE_JOB_MS = 3 * MINUTE;
/** A shorter value matches unrelated text of a bundle, so a search for it says nothing either way. */
const MIN_SEARCHABLE = 8;
/** The same for the variables Vercel returned: nobody declared them secret, so shorter ones are not searched. */
const MIN_PULLED_SEARCHABLE = 16;
/** Names that frameworks publish on purpose. */
const PUBLIC_NAME = /^(?:NEXT_PUBLIC|NUXT_PUBLIC|NUXT_ENV|EXPO_PUBLIC|PUBLIC|VITE|REACT_APP|VUE_APP|GATSBY|REDWOOD_ENV|SANITY_STUDIO|STORYBOOK)_/;
const MAX_SUBJECT = 120;
/** The credentials file the Vercel CLI reads in its --global-config folder: {"token": "..."}. */
const CLI_CREDENTIALS = "auth.json";
const PULLED_VARIABLES = ".env.production.local";
/** Temporary folders that hold the token; the build cannot reach one, so its own folder has another name. */
const CREDENTIALS_FOLDER = "zks-deploy-";
const BUILD_FOLDER = "zks-build-";
/** Hidden from the build, under the home folder: the Keychain, the logins zks uses and those that open the same accounts. */
const CREDENTIALS = [
  "Library/Keychains",
  "Library/Application Support/com.vercel.cli",
  "Library/Group Containers/2BUA8C4S2C.com.1password",
  ".config/op",
  ".config/gh",
  ".aws",
  ".ssh",
  ".netrc",
  ".git-credentials",
  ".config/git/credentials",
  ".docker",
  ".kube",
  ".config/gcloud",
  ".azure",
];
/** Where Homebrew and npm -g put git, node and the Vercel CLI. */
const TOOL_FOLDERS = ["/opt/homebrew", "/usr/local"];
const SIGNALS = ["SIGINT", "SIGTERM", "SIGHUP"] as const;
const UNKNOWN = "unknown";

class DeployError extends Error {
  readonly code: string;
  readonly exitCode: number;
  constructor(code: string, message: string, exitCode = EXIT_FAILED) {
    super(message);
    this.code = code;
    this.exitCode = exitCode;
  }
}

/** What is known so far; it goes to the JSON result and to the audit record. */
interface Facts {
  commit?: string;
  /** The version that was live before; null when there was none. */
  previous?: string | null;
  deployment?: string;
  url?: string;
  /** True from the moment the promotion is requested. */
  promoted: boolean;
  /** After the promotion was requested: the live deployment id, or "unknown". */
  live?: string;
  health?: "ok" | "failed" | "not_checked";
}

interface Context {
  deps: Deps;
  policy: Policy;
  config: DeployConfig;
  git: string;
  vercel: string;
  facts: Facts;
  /** The sandbox profile of the build, from the moment it is known to work. Git runs in it too. */
  profile?: string;
}

const shellQuote = (text: string) => `'${text.replaceAll("'", `'\\''`)}'`;
const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));
const pause = (deps: Deps, ms: number) => sleep(deps.deployWaitMs ?? ms);

/** Says on stderr that a step started and, once per minute, that it goes on. The label is fixed text, never a value. */
async function step<T>(label: string, work: () => Promise<T>): Promise<T> {
  process.stderr.write(`zks: ${label}\n`);
  let minutes = 0;
  const timer = setInterval(() => process.stderr.write(`zks: still ${label} (${++minutes} min)\n`), MINUTE);
  try {
    return await work();
  } finally {
    clearInterval(timer);
  }
}

/**
 * `zks deploy`: builds the approved commit, checks the output, uploads it without publishing, publishes it and
 * puts the previous version back when the health check fails. One dialog, always. stdout is one JSON result.
 */
export async function deploy(deps: Deps, policy: Policy, agent: string, redactor: Redactor): Promise<RunOutput> {
  const config = policy.deploy;
  if (config === undefined) throw new PolicyError(["deploy: is missing; describe the project, branch, domain and CLI version there (see README, Deploy)"]);
  const facts: Facts = { promoted: false };
  let lock: DatabaseSync | undefined;
  let store: AuditStore | undefined;
  let asked = false;
  let failure: { code: string; message: string; exitCode: number } | null = null;
  const notRemoved: string[] = [];
  try {
    const ctx: Context = { deps, policy, config, git: findTool(deps, config, "git"), vercel: findTool(deps, config, "vercel"), facts };
    lock = lockFolder(deps);
    const before = await checkBeforeAsking(ctx);
    const dialog = await deployDialog(ctx);
    // Opened first: a deploy that could not be audited never starts.
    store = deps.openAudit();
    asked = true;
    if (!(await deps.human.approve(dialog.title, dialog.lines))) throw new DeployError("not_approved", "denied or no answer in the approval dialog", EXIT_DENIED);
    await publish(ctx, before, redactor, notRemoved);
  } catch (error) {
    const known = error instanceof DeployError || error instanceof SinkError || error instanceof SourceError;
    const exitCode = error instanceof DeployError ? error.exitCode : EXIT_FAILED;
    const message = redactor.scrub(error instanceof Error ? error.message : String(error)).slice(0, 600);
    failure = {
      code: known ? error.code : "internal",
      message: facts.promoted || exitCode !== EXIT_FAILED ? message : `${message}; production was not changed`,
      exitCode,
    };
  } finally {
    // Closing it ends the lock; so does the end of the process, however it ends.
    lock?.close();
  }

  const result: AuditResult = failure === null ? "applied" : failure.exitCode === EXIT_DENIED ? "denied" : "failed";
  let tail: Record<string, unknown> = {};
  if (store !== undefined) {
    try {
      store.append({
        ts: deps.now().toISOString(),
        actorHuman: deps.user,
        actorAgent: agent,
        project: policy.project,
        provider: "vercel",
        target: config.projectId,
        environment: "production",
        variableName: "",
        action: "deploy",
        sensitive: false,
        sourceKind: "literal",
        result,
        providerVersion: [`commit=${facts.commit}`, facts.deployment && `deployment=${facts.deployment}`, facts.live && `live=${facts.live}`].filter(Boolean).join(" "),
        errorCode: failure?.code ?? "",
        approval: "dialog",
      });
      const anchorError = await saveAnchor(deps, store);
      tail = { mirror: await deps.mirror.sync(store), ...anchorError };
    } catch {
      const unaudited = { code: "audit_failed", message: "the audit record of this deploy could not be written" };
      if (failure === null) failure = { ...unaudited, exitCode: EXIT_FAILED };
      else tail = { auditError: unaudited };
    } finally {
      store.close();
    }
  }
  return json(failure?.exitCode ?? EXIT_OK, {
    ok: failure === null,
    project: policy.project,
    provider: "vercel",
    ...facts,
    ...(asked ? { approval: "dialog" } : {}),
    ...(failure ? { error: { code: failure.code, message: failure.message } } : {}),
    ...(notRemoved.length > 0 ? { notRemoved } : {}),
    ...tail,
  });
}

function findTool(deps: Deps, config: DeployConfig, name: "git" | "vercel"): string {
  const path = (deps.findTool ?? ((tool) => resolveExecutable(tool, "/", SAFE_PATH)))(name);
  if (path !== null) return path;
  if (name === "git") throw new DeployError("git_not_found", `git is not in the fixed system PATH (${SAFE_PATH}); install it with xcode-select --install`);
  throw new DeployError("cli_not_found", `the Vercel CLI is not in the fixed system PATH (${SAFE_PATH}); install it there with npm install -g vercel@${config.cli}`);
}

/** One deploy per folder: an exclusive SQLite lock, which the system drops when the process ends. */
function lockFolder(deps: Deps): DatabaseSync {
  const { stateDir } = zksPaths(deps.home);
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const folder = createHash("sha256").update(realpathSync(deps.cwd)).digest("hex").slice(0, 16);
  const lock = new DatabaseSync(join(stateDir, `deploy-${folder}.lock`));
  try {
    lock.exec("PRAGMA busy_timeout=0; BEGIN EXCLUSIVE");
  } catch {
    lock.close();
    throw new DeployError("deploy_in_progress", "another zks deploy of this folder is running; wait until it ends");
  }
  return lock;
}

/**
 * Runs git on the folder: no index refresh and no file-watcher program named by the repository. It runs in the
 * sandbox of the build: a status starts the filters the Git settings name, and a build may have changed those programs.
 */
async function git(ctx: Context, ...args: string[]): Promise<{ code: number; stdout: string }> {
  const line = [ctx.git, "--no-optional-locks", "-c", "core.fsmonitor=false", ...args];
  const [program, ...rest] = (ctx.profile === undefined ? line : [SANDBOX_EXEC, "-p", ctx.profile, ...line]) as [string, ...string[]];
  const res = await ctx.deps
    .exec(program, rest, { cwd: ctx.deps.cwd, timeoutMs: LIMITS.git })
    .catch(() => null);
  if (res === null) throw new DeployError("git_failed", "git could not run in this folder");
  return { code: res.code, stdout: res.stdout.toString("utf8") };
}

/** The commit of a clean folder; anything git sees as changed or untracked refuses it. */
async function cleanCommit(ctx: Context): Promise<string> {
  const head = await git(ctx, "rev-parse", "--verify", "HEAD");
  const commit = head.stdout.trim();
  if (head.code !== 0 || !/^[0-9a-f]{40,64}$/.test(commit)) throw new DeployError("git_failed", "git finds no commit here; run zks deploy in the folder of the repository");
  const status = await git(ctx, "status", "--porcelain", "--untracked-files=all", "--ignore-submodules=none");
  if (status.code !== 0) throw new DeployError("git_failed", "git status failed in this folder");
  const changed = status.stdout.split("\n").filter(Boolean).map((line) => sanitizeLine(line.slice(3)));
  if (changed.length > 0) {
    const shown = changed.slice(0, 5).join(", ") + (changed.length > 5 ? ` and ${changed.length - 5} more` : "");
    throw new DeployError("worktree_dirty", `these files are not committed: ${shown}; commit, ignore or discard them, then deploy again`);
  }
  return commit;
}

/** The commit that was approved is still the one in the folder. */
async function checkCommit(ctx: Context): Promise<void> {
  if ((await cleanCommit(ctx)) !== ctx.facts.commit) throw new DeployError("commit_changed", "the folder moved to another commit after the approval; deploy again to approve that one");
}

/** Everything that can refuse a deploy without asking and without reading a secret of the project. */
async function checkBeforeAsking(ctx: Context): Promise<AliasJob | null> {
  const { deps, config, facts } = ctx;
  ctx.profile = await buildProfile(ctx);
  facts.commit = await cleanCommit(ctx);
  const contained = await git(ctx, "merge-base", "--is-ancestor", facts.commit, `refs/remotes/origin/${config.branch}`);
  if (contained.code !== 0) {
    throw new DeployError("commit_not_on_branch", `the commit is not in origin/${config.branch}; push or merge it, run git fetch, then deploy again`);
  }
  // The build output and the pulled variables go there: never through a link, never into a commit.
  const dir = lstatSync(join(deps.cwd, ".vercel"), { throwIfNoEntry: false });
  if ((dir && !dir.isDirectory()) || (await git(ctx, "check-ignore", "-q", ".vercel/project.json")).code !== 0) {
    throw new DeployError("vercel_dir_invalid", ".vercel must be a real folder that git ignores; add .vercel to .gitignore and commit it");
  }
  const version = await deps.exec(ctx.vercel, ["--version"], { cwd: deps.cwd, env: { VERCEL_TELEMETRY_DISABLED: "1" }, timeoutMs: LIMITS.version }).catch(() => null);
  const found = version?.code === 0 ? sanitizeLine(version.stdout.toString("utf8").trim()).slice(0, 40) : "";
  if (found !== config.cli) {
    throw new DeployError("cli_version_mismatch", `${ctx.vercel} is version ${found || UNKNOWN}, the policy asks for ${config.cli}; run npm install -g vercel@${config.cli}`);
  }

  const project = await readProject(deps, config);
  if (project.id !== config.projectId || project.accountId !== config.teamId) {
    throw new DeployError("project_mismatch", `Vercel does not confirm that project ${config.projectId} belongs to team ${config.teamId}; correct deploy in the policy`);
  }
  if (project.rolling) {
    throw new DeployError("rolling_release_unsupported", "this project uses Rolling Releases, where zks cannot confirm one live version; turn them off in the Vercel project settings");
  }
  if (project.job && isRunning(deps, project.job)) {
    throw new DeployError("production_unknown", `a ${project.job.type} to ${project.job.to} is in progress; wait until it ends`);
  }
  if (!(await isProductionDomain(deps, config))) {
    throw new DeployError("domain_invalid", `${config.domain} is not a verified production domain of project ${config.projectId} (or it redirects); correct deploy.domain, or the domain in the Vercel project settings`);
  }
  facts.previous = await readLive(deps, config);
  return project.job;
}

/**
 * What later git commands read to find and use a repository: its data folders, and the .git entry of cwd, of every
 * folder up to the top level (git takes the nearest one) and of every submodule, downloaded or not. Each is
 * protected also where it does not exist, so that nobody can create one.
 */
async function gitPlaces(ctx: Context, folder = ctx.deps.cwd): Promise<string[]> {
  const found = await git(ctx, "-C", folder, "rev-parse", "--path-format=absolute", "--show-toplevel", "--git-dir", "--git-common-dir");
  if (found.code !== 0) throw new DeployError("git_failed", "git finds no repository here; run zks deploy in the folder of the repository");
  const lines = found.stdout.trimEnd().split("\n");
  // An older git repeats the option it does not know and answers with relative paths.
  if (lines.length !== 3 || !lines.every((line) => line.startsWith("/"))) {
    throw new DeployError("git_failed", "git does not say where the repository keeps its data; zks deploy needs git 2.31 or newer");
  }
  const [top, ...data] = lines as [string, string, string];
  const places = [...data, join(top, ".git")];
  for (let dir = realpathSync(folder); dir !== top && dir !== dirname(dir); dir = dirname(dir)) places.push(join(dir, ".git"));
  const files = await git(ctx, "-C", top, "ls-files", "--stage", "-z");
  if (files.code !== 0) throw new DeployError("git_failed", "git could not list the files of the repository");
  for (const [, path] of files.stdout.matchAll(/(?:^|\0)160000 [^\t]*\t([^\0]+)/g)) {
    const submodule = join(top, path!);
    places.push(join(submodule, ".git"));
    if (lstatSync(join(submodule, ".git"), { throwIfNoEntry: false })) places.push(...(await gitPlaces(ctx, submodule)));
  }
  return places;
}

/**
 * The sandbox profile of the build, tried once: without it nothing is built. It hides what belongs to zks, the
 * Keychain files, the token folders and the user's other credentials, and makes read-only what would run later
 * outside the sandbox: LaunchAgents, what git reads, what the vercel command that follows the build loads, and the
 * Node that runs zks.
 */
async function buildProfile(ctx: Context): Promise<string> {
  const { home, exec, cwd } = ctx.deps;
  const { configDir, stateDir, installDir, launcher } = zksPaths(home);
  const git = await gitPlaces(ctx);
  const [cli, ...programs] = await Promise.all([ctx.vercel, ctx.git, resolveExecutable("node", "/", SAFE_PATH), process.execPath].map((path) => realpath(path ?? "").catch(() => null)));
  const profile = sandboxProfile({
    hidden: [configDir, stateDir, installDir, launcher, SYSTEM_LIBEXEC, ...CREDENTIALS.map((path) => join(home, path))],
    hiddenPrefix: join(tmpdir(), CREDENTIALS_FOLDER),
    readOnly: [
      join(home, "Library", "LaunchAgents"),
      ...git,
      join(home, ".gitconfig"),
      join(home, ".config", "git"),
      join(home, ".node_modules"),
      join(home, ".node_libraries"),
      ...TOOL_FOLDERS,
      ...(cli ? [cli, ...moduleFolders(cli)] : []),
      // A program may load libraries from the lib folder next to its own.
      ...programs.flatMap((path) => (path ? [dirname(path), join(dirname(dirname(path)), "lib")] : [])),
    ],
  });
  const tried = await exec(SANDBOX_EXEC, ["-p", profile, "/usr/bin/true"], { cwd, timeoutMs: LIMITS.version }).catch(() => null);
  if (tried?.code !== 0) throw new DeployError("sandbox_unavailable", `macOS could not start the sandbox the build must run in (${SANDBOX_EXEC}); run zks deploy outside any other sandbox`);
  return profile;
}

/** Every node_modules folder where Node looks for a package that file asks for. */
function moduleFolders(file: string): string[] {
  const folders: string[] = [];
  for (let dir = dirname(file); dir !== dirname(dir); dir = dirname(dir)) folders.push(basename(dir) === "node_modules" ? dir : join(dir, "node_modules"));
  return folders;
}

/** Vercel gives up a promotion or rollback after STALE_JOB_MS, although it may name it for longer. */
function isRunning(deps: Deps, job: AliasJob): boolean {
  return ["pending", "in-progress"].includes(job.status) && !(job.requestedAt !== null && job.requestedAt < deps.now().getTime() - STALE_JOB_MS);
}

/** The same request, whatever became of it. */
function isSameJob(a: AliasJob | null, b: AliasJob | null): boolean {
  return a?.to === b?.to && a?.type === b?.type && a?.requestedAt === b?.requestedAt;
}

async function deployDialog(ctx: Context) {
  const { deps, policy, config, facts } = ctx;
  const m = await resolveMessages(deps.lang);
  const subject = sanitizeLine((await git(ctx, "log", "-1", "--format=%s", facts.commit!)).stdout.trim());
  const dialog = m.deploy({
    project: policy.project,
    projectId: config.projectId,
    teamId: config.teamId,
    commit: facts.commit!,
    subject: subject.length > MAX_SUBJECT ? `${subject.slice(0, MAX_SUBJECT)}...` : subject,
    branch: config.branch,
    domain: config.domain,
    dir: deps.cwd,
    variables: config.variables.map((name) => {
      const spec = policy.variables[name] as VariableSpec;
      return { name, secret: spec.sensitive, source: m.source(spec.source, deps.cwd) };
    }),
    commitVariable: config.commitVariable,
    healthUrl: config.healthUrl,
    previous: facts.previous!,
  });
  if (dialog.lines.length > MAX_LINES) {
    throw new DeployError("too_many_operations", `${config.variables.length} variables do not fit in one approval dialog; shorten deploy.variables`, EXIT_USAGE);
  }
  if (dialog.lines.some((line) => line.length > MAX_DIALOG_LINE) || dialog.lines.join("\n").length > MAX_DIALOG_TEXT) {
    throw new DeployError("dialog_too_long", "the approval text is too long for one dialog (the folder or a source)", EXIT_USAGE);
  }
  return dialog;
}

/** After the approval: build, check, upload, promote, verify. Everything it writes is removed on every way out. */
async function publish(ctx: Context, before: AliasJob | null, redactor: Redactor, notRemoved: string[]): Promise<void> {
  const { deps, policy, config, facts } = ctx;
  const vercelDir = join(deps.cwd, ".vercel");
  const output = join(vercelDir, "output");
  const written = [output, join(vercelDir, PULLED_VARIABLES)];
  // What the CLI prints is shown through this one, which also knows the token and the variables Vercel returned.
  const log = new Redactor();
  const stop = new AbortController();
  const onSignal = () => {
    if (facts.promoted) process.stderr.write("zks: the new version may be live; zks finishes checking it before it ends\n");
    stop.abort();
  };
  const interrupted = () => {
    if (stop.signal.aborted) throw new DeployError("interrupted", "zks was told to stop");
  };
  for (const signal of SIGNALS) process.on(signal, onSignal);

  const secrets = new Map<string, string>();
  let pulled = new Map<string, string[]>();
  const env: Record<string, string> = {};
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
      warn: (variable, code, message) => process.stderr.write(`zks: ${JSON.stringify({ warnings: [{ variable, code, message }] })}\n`),
    },
    (name, spec, value) => {
      if (!spec.sensitive) return;
      redactor.register(value);
      log.register(value);
      secrets.set(name, value.reveal());
    },
  );

  /** Runs one CLI command in its own config folder, which exists only meanwhile and holds the token or nothing. The build runs in the sandbox. */
  const cli = async (command: "pull" | "build" | "deploy", args: string[], extra: Record<string, string>, token: string | null, umask?: number): Promise<string> => {
    const folder = mkdtempSync(join(tmpdir(), command === "build" ? BUILD_FOLDER : CREDENTIALS_FOLDER));
    const line = [ctx.vercel, command, ...args, "--global-config", folder];
    const [program, ...rest] = (command === "build" ? [SANDBOX_EXEC, "-p", ctx.profile, ...line] : line) as [string, ...string[]];
    let res;
    try {
      if (token !== null) writeFileSync(join(folder, CLI_CREDENTIALS), JSON.stringify({ token }), { flag: "wx", mode: 0o600 });
      res = await deps
        .exec(program, rest, {
          cwd: deps.cwd,
          env: { ...extra, VERCEL_TELEMETRY_DISABLED: "1" },
          timeoutMs: LIMITS[command],
          stop: stop.signal,
          umask,
        })
        .catch(() => null);
    } finally {
      rmSync(folder, { recursive: true, force: true });
    }
    if (command === "pull") {
      pulled = readPulled(join(vercelDir, PULLED_VARIABLES));
      for (const [name, forms] of pulled) if (!isPublicPulled(name, forms)) for (const form of forms) log.register(SecretBuffer.fromString(form));
    }
    for (const text of res ? [res.stdout, res.stderr].map((bytes) => log.scrub(bytes.toString("utf8")).trimEnd()) : []) {
      if (text !== "") process.stderr.write(`${text}\n`);
    }
    interrupted();
    if (res === null || res.code !== 0) {
      const why = res === null ? "could not start" : `failed (exit ${res.code}, or more than ${LIMITS[command] / MINUTE} minutes)`;
      throw new DeployError(command === "deploy" ? "upload_failed" : `${command}_failed`, `vercel ${command} ${why}; its output is on stderr`);
    }
    return res.stdout.toString("utf8");
  };
  const withCredentials = (command: "pull" | "deploy", args: string[]): Promise<string> =>
    withToken(deps.keychain, "vercel", async (token) => {
      log.register(SecretBuffer.fromString(token));
      // The CLI asks git about the commit: it finds this one first, which starts the real git in the sandbox of the
      // build, where the token cannot be read. The folder has the name of those that hold the token, so the build
      // cannot reach it.
      const folder = mkdtempSync(join(tmpdir(), CREDENTIALS_FOLDER));
      try {
        writeFileSync(join(folder, "profile"), ctx.profile!, { mode: 0o600 });
        writeFileSync(join(folder, "git"), `#!/bin/sh\nexec ${[SANDBOX_EXEC, "-f", join(folder, "profile"), ctx.git].map(shellQuote).join(" ")} "$@"\n`, { mode: 0o700 });
        return await cli(command, args, { VERCEL_ORG_ID: config.teamId, VERCEL_PROJECT_ID: config.projectId, PATH: `${folder}:${SAFE_PATH}` }, token);
      } finally {
        rmSync(folder, { recursive: true, force: true });
      }
    });

  try {
    for (const name of config.variables) {
      env[name] = (await resolver.resolve(name)).reveal();
      if (secrets.has(name) && env[name].length < MIN_SEARCHABLE) {
        throw new DeployError(
          "value_too_short",
          `${name} is secret and has fewer than ${MIN_SEARCHABLE} characters, so zks cannot tell whether the build published it; use a longer value, or a plain value with "sensitive": false if it is not secret`,
        );
      }
    }
    if (config.commitVariable) env[config.commitVariable] = facts.commit!;
    interrupted();
    for (const path of written) rmSync(path, { recursive: true, force: true });
    await step("pulling the project settings and production variables", () => withCredentials("pull", ["--yes", "--environment=production"]));
    await checkCommit(ctx);
    // 022, as in a terminal: a function runs as another user and must be able to read its files.
    await step("building", () => cli("build", ["--prod"], env, null, 0o022));
    const isAsChecked = await step("checking the build output", () => checkOutput(ctx, output, secrets, pulled, interrupted));
    interrupted();
    await checkCommit(ctx);
    interrupted();
    const printed = await step("uploading", () => withCredentials("deploy", ["--prebuilt", "--prod", "--skip-domain", "--yes"]));
    const same = isAsChecked();
    if (same === null) throw new DeployError("output_unchecked", "the build output could not be checked again after the upload (too slow, too large or not readable), so zks does not know whether it is what was checked; it was not published; deploy again");
    if (!same) throw new DeployError("output_changed", "the build output changed after zks checked it, so what was uploaded is not what was checked; it was not published; find what writes to .vercel/output after the build");
    const uploaded = await step("waiting until Vercel has the new version ready", () => waitReady(ctx, printed, interrupted));

    const { job } = await readProject(deps, config);
    const live = await readLive(deps, config);
    // Vercel may publish the first version of a project at once.
    if ((live !== facts.previous && live !== uploaded) || !isSameJob(job, before)) {
      throw new DeployError("production_changed", `production is no longer the version seen before the approval (${facts.previous ?? "none"}); check it in Vercel, then deploy again`);
    }
    interrupted();
    await goLive(ctx, uploaded, before);
  } finally {
    resolver.dispose();
    secrets.clear();
    pulled.clear();
    log.clear();
    for (const name of Object.keys(env)) delete env[name];
    for (const path of written) {
      try {
        rmSync(path, { recursive: true, force: true });
      } catch {
        notRemoved.push(path);
      }
    }
    for (const signal of SIGNALS) process.off(signal, onSignal);
  }
}

/**
 * The variables `vercel pull` wrote as NAME="value", each with every text its line may stand for: the CLI writes
 * line breaks as \n and \r and leaves quotes and backslashes as they are; other versions may escape those too.
 */
function readPulled(path: string): Map<string, string[]> {
  const pulled = new Map<string, string[]>();
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch {
    return pulled;
  }
  for (const [, name, written] of text.matchAll(/^([^#=\n]+)="(.*)"\r?$/gm)) {
    const raw = written!.replaceAll("\\n", "\n").replaceAll("\\r", "\r");
    const unescaped = written!.replace(/\\(.)/g, (_all, c: string) => (c === "n" ? "\n" : c === "r" ? "\r" : c));
    pulled.set(name!, [...new Set([written!, raw, unescaped])]);
  }
  return pulled;
}

/** Public by its name, a fact of the build (VERCEL_*, except its tokens) or a plain switch: hiding it would only blur the output. */
function isPublicPulled(name: string, forms: string[]): boolean {
  return PUBLIC_NAME.test(name) || (/^VERCEL_/.test(name) && !/TOKEN|SECRET/.test(name)) || forms.every((form) => /^(?:true|false)$/i.test(form));
}

/** Whether a pulled variable must not be in the public files. */
function isPrivatePulled(name: string, value: string): boolean {
  if (value.length < MIN_PULLED_SEARCHABLE || isPublicPulled(name, [value])) return false;
  if (!/^https?:\/\//i.test(value) || !URL.canParse(value)) return true;
  const url = new URL(value);
  return url.username !== "" || url.password !== "" || url.search !== "";
}

/**
 * Refuses an output that publishes the sources or holds a secret. Errors name the file and variable, never the
 * value. Everything in static is public; the rest (functions, configuration) stays on the server. The CLI also
 * uploads .vercel/routes.json and every file of the project a function names in filePathMap: those are checked too.
 * The result says whether all of it is still as it was checked; null when that cannot be known.
 */
async function checkOutput(ctx: Context, output: string, secrets: Map<string, string>, pulled: Map<string, string[]>, interrupted: () => void): Promise<() => boolean | null> {
  for (const folder of [dirname(output), output]) {
    // The stamp does not follow a link, so what is behind one would change unseen.
    if (lstatSync(folder, { throwIfNoEntry: false })?.isSymbolicLink()) {
      throw new DeployError("output_unreadable", `${relative(ctx.deps.cwd, folder)} is a link; the build must write its output in a real folder`);
    }
  }
  const staticDir = join(output, "static");
  if (!lstatSync(staticDir, { throwIfNoEntry: false })?.isDirectory()) {
    throw new DeployError("output_missing", "the build left no .vercel/output/static folder; run zks deploy where vercel build writes it (the root of the repository)");
  }
  const stampFile = (path: string) => (lstatSync(path, { throwIfNoEntry: false }) ? stampEntry(path) : null);
  // Taken before the search, so that a change during it shows too.
  const stamp = stampTree(output, ctx.deps.stampLimits);
  if (stamp === null) throw new DeployError("output_unreadable", "the build output has too many files, or some zks cannot read; make it smaller");
  const others = new Map<string, string | null>();
  const deadline = Date.now() + (ctx.deps.deployCheckMs ?? CHECK_MS);
  const goOn = () => {
    interrupted();
    if (Date.now() >= deadline) throw new DeployError("check_timeout", `the build output could not be checked in time; make it smaller`);
  };
  const toNeedles = (variable: string, value: string): Needle[] => secretForms(value).map((form) => ({ variable, bytes: Buffer.from(form) }));
  const needles = [...secrets].filter(([, value]) => value.length >= MIN_SEARCHABLE).flatMap(([name, value]) => toNeedles(name, value));
  // The same value under a public name, or as a plain value of the policy, is public.
  const published = new Set([...pulled].filter(([name]) => PUBLIC_NAME.test(name)).flatMap(([, forms]) => forms));
  for (const { sensitive, value } of Object.values(ctx.policy.variables)) if (!sensitive && value !== undefined) published.add(value);
  const publicNeedles: Needle[] = [
    ...needles,
    ...[...pulled].flatMap(([name, forms]) => forms.filter((form) => isPrivatePulled(name, form) && !published.has(form)).flatMap((form) => toNeedles(name, form))),
    { variable: null, bytes: Buffer.from("sourceMappingURL=") },
  ];
  const inside = { output: `${await realpath(output)}/`, public: `${await realpath(staticDir)}/` };
  const unreadable = (path: string) =>
    new DeployError("output_unreadable", `zks cannot check ${path} of the build output (a broken link, or one that leaves ${path.startsWith("static/") ? "static" : "the output"})`);
  const project = `${await realpath(ctx.deps.cwd)}/`;
  /** A file outside the output that is uploaded with it. Of a link only its text is. */
  const checkOther = async (path: string): Promise<void> => {
    others.set(path, stampFile(path));
    if (!lstatSync(path, { throwIfNoEntry: false })?.isFile()) return;
    const hit = await searchFile(path, needles, goOn);
    if (hit !== null) throw new DeployError("secret_in_output", `${sanitizeLine(relative(ctx.deps.cwd, path))} is uploaded with the build and contains the value of ${sanitizeLine(hit.variable!)}; stop the build from writing it there`);
  };
  const checkMapped = async (config: string): Promise<void> => {
    const map: unknown = JSON.parse(await readFile(config, "utf8")).filePathMap ?? {};
    for (const file of Object.values(map as Record<string, unknown>)) {
      const path = join(ctx.deps.cwd, file as string);
      if (others.has(path)) continue;
      if (!`${await realpath(dirname(path))}/`.startsWith(project) || stampFile(path) === null) throw new Error("not a file of the project");
      await checkOther(path);
    }
  };
  const walk = async (dir: string, isPublic: boolean): Promise<void> => {
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      goOn();
      const path = join(dir, entry.name);
      const shown = sanitizeLine(relative(output, path));
      const info = await stat(path).catch(() => null);
      if (info?.isDirectory()) {
        if (!entry.isSymbolicLink()) await walk(path, isPublic || path === staticDir);
        // A linked folder is checked where it really is, by the rules of that place: static may only link to static.
        else if (!`${await realpath(path)}/`.startsWith(isPublic ? inside.public : inside.output)) throw unreadable(shown);
        continue;
      }
      if (!info?.isFile()) throw unreadable(shown);
      if (entry.name === ".vc-config.json") {
        await checkMapped(path).catch((error: unknown) => {
          throw error instanceof DeployError ? error : new DeployError("output_unreadable", `${shown} names a file to upload that is missing or outside the project, or cannot be read`);
        });
      }
      const real = await realpath(path);
      const isMap = isPublic && (/\.map$/i.test(entry.name) || /\.map$/i.test(real));
      // Files of static are published: one linked from the server code, or from outside, is not checked as such.
      if (isPublic && !isMap && !real.startsWith(inside.public)) throw unreadable(shown);
      const hit = isMap ? { variable: null } : await searchFile(path, isPublic ? publicNeedles : needles, goOn);
      if (hit === null) continue;
      if (hit.variable === null) {
        throw new DeployError("source_map_in_output", `${shown} is a source map or names one, which would publish the source code; turn off browser source maps, or delete them in the build`);
      }
      throw new DeployError(
        "secret_in_output",
        `${shown} contains the value of ${sanitizeLine(hit.variable)}; stop the build from writing it (a public prefix such as NEXT_PUBLIC_ does) and replace that secret if it was published before`,
      );
    }
  };
  await walk(output, false);
  await checkOther(join(ctx.deps.cwd, ".vercel", "routes.json"));
  return () => {
    const now = stampTree(output, secondLimits(ctx.deps.stampLimits));
    return now === null ? null : now === stamp && [...others].every(([path, was]) => stampFile(path) === was);
  };
}

interface Needle {
  /** null: the mark of a source map. */
  variable: string | null;
  bytes: Buffer;
}

/** The first needle a file holds. Read in pieces; the end of each is kept so a needle cut in two is found. */
async function searchFile(path: string, needles: Needle[], goOn: () => void): Promise<Needle | null> {
  const overlap = Math.max(1, ...needles.map((n) => n.bytes.length)) - 1;
  let tail: Buffer = Buffer.alloc(0);
  for await (const chunk of createReadStream(path)) {
    goOn();
    const text = Buffer.concat([tail, chunk as Buffer]);
    const hit = needles.find((n) => text.includes(n.bytes));
    if (hit) return hit;
    tail = text.subarray(Math.max(0, text.length - overlap));
  }
  return null;
}

/** The id of the uploaded deployment, once the API says it is READY, for production and of this project. */
async function waitReady(ctx: Context, printed: string, interrupted: () => void): Promise<string> {
  const { deps, config, facts } = ctx;
  const host = /^https:\/\/([a-z0-9][a-z0-9.-]{0,250})$/.exec(printed.trim())?.[1];
  if (host === undefined) throw new DeployError("deployment_unknown", "vercel deploy did not print the address of the new version; look for it in Vercel");
  facts.url = `https://${host}`;
  let found: DeploymentState | undefined;
  for (let i = 0; i < READY_POLLS; i++) {
    found = await readDeployment(deps, config, host);
    interrupted();
    if (!isDeploymentId(found.id) || found.url !== host || found.projectId !== config.projectId || found.target !== "production") {
      throw new DeployError("deployment_mismatch", `Vercel does not confirm that ${host} is a production build of project ${config.projectId}`);
    }
    facts.deployment = found.id;
    if (found.readyState === "READY") return found.id;
    if (["ERROR", "CANCELED", "BLOCKED"].includes(String(found.readyState))) break;
    await pause(deps, POLL_MS);
    interrupted();
  }
  throw new DeployError("deployment_not_ready", `the new version (${facts.deployment}) is ${sanitizeLine(String(found?.readyState))}, not READY; see it in Vercel`);
}

/** After a promotion: what visitors get, or "unknown" when Vercel does not say it. */
function liveNow(ctx: Context): Promise<string> {
  return readLive(ctx.deps, ctx.config).then((id) => id ?? UNKNOWN, () => UNKNOWN);
}

/** Reads the live version until it is target or the time is over; the last answer is the result. */
async function waitLive(ctx: Context, target: string): Promise<string> {
  let live = UNKNOWN;
  for (let i = 0; i < LIVE_POLLS; i++) {
    live = await liveNow(ctx);
    if (live === target) break;
    await pause(ctx.deps, POLL_MS);
  }
  return live;
}

async function healthy(deps: Deps, url: string): Promise<boolean> {
  let good = 0;
  for (let i = 0; i < HEALTH_POLLS; i++) {
    if (i > 0) await pause(deps, HEALTH_MS);
    const ok = await deps.fetch(url, { method: "GET", redirect: "manual", signal: AbortSignal.timeout(HEALTH_TIMEOUT_MS) }).then(
      async (res) => {
        await res.body?.cancel();
        return res.status >= 200 && res.status < 300;
      },
      () => false,
    );
    good = ok ? good + 1 : 0;
    if (good === HEALTHY_IN_A_ROW) return true;
  }
  return false;
}

/** From here on a signal does not stop zks: it ends knowing what is live, or saying that it does not know. */
async function goLive(ctx: Context, uploaded: string, before: AliasJob | null): Promise<void> {
  const { deps, config, facts } = ctx;
  facts.promoted = true;
  facts.live = UNKNOWN;
  const refused = await step("promoting it and confirming what is live", async () => {
    const error = await promote(deps, config, uploaded).then(() => null, (e: Error) => e.message);
    facts.live = await waitLive(ctx, uploaded);
    return error;
  });
  const unconfirmed = () => `zks could not confirm the promotion of ${uploaded}${refused ? `: ${refused}` : ""}; the live version is ${facts.live}${facts.previous ? ` (the version before was ${facts.previous})` : ""}`;
  if (facts.live !== uploaded && facts.live !== UNKNOWN) throw new DeployError("promote_failed", `${unconfirmed()}; check production in Vercel now`);

  // Ours is live, or nobody can say what is: then too, visitors may be getting it.
  const { healthUrl } = config;
  if (healthUrl === undefined) facts.health = "not_checked";
  else {
    facts.health = (await step("checking the health address", () => healthy(deps, healthUrl))) ? "ok" : "failed";
    if (facts.health === "failed") await restore(ctx, uploaded, before);
    // The health address may have answered for a version someone else published meanwhile.
    facts.live = await waitLive(ctx, uploaded);
  }
  if (facts.live !== uploaded) {
    throw new DeployError("promote_failed", `${unconfirmed()}; ${facts.health === "ok" ? "the health address answers well" : "the site was not checked"}; check production in Vercel now`);
  }
  if (refused !== null) {
    throw new DeployError("promote_unconfirmed", `Vercel answered the promotion with an error (${refused}), but ${uploaded} is live; check production in Vercel before you deploy again`);
  }
}

/** After a failed health check: puts the previous version back, asking once, and always throws, saying what is live. */
async function restore(ctx: Context, uploaded: string, before: AliasJob | null): Promise<never> {
  const { deps, config, facts } = ctx;
  const failed = `the health check failed after promoting ${uploaded}`;
  facts.live = await liveNow(ctx);
  const liveIs = () => `the live version is ${facts.live}`;
  if (facts.live !== uploaded && facts.live !== UNKNOWN) {
    throw new DeployError("health_failed", `${failed}, but visitors no longer get it: zks restored nothing and ${liveIs()}`);
  }
  let job: AliasJob | null = null;
  // A project that stays unreadable does not leave a broken version live: the restore is asked anyway.
  for (let i = 0; i < JOB_READS; i++) {
    const project = await readProject(deps, config).catch(() => null);
    job = project?.job ?? null;
    if (project !== null) break;
    await pause(deps, POLL_MS);
  }
  // Not ours, not the one seen before the dialog, and one that moved production or still may.
  if (job && job.to !== uploaded && !isSameJob(job, before) && (isRunning(deps, job) || job.status === "succeeded")) {
    throw new DeployError("health_failed", `${failed}, but someone else asked for a ${job.type} to ${job.to} (${sanitizeLine(job.status)}), so zks restored nothing; ${liveIs()}; check production in Vercel now`);
  }
  const { previous } = facts;
  if (previous == null) {
    throw new DeployError("health_failed", `${failed} and there is no previous version to restore; ${liveIs()}; fix it and deploy again`);
  }
  const refused = await step("restoring the previous version", async () => {
    const error = await rollback(deps, config, previous).then(() => null, (e: Error) => e.message);
    facts.live = await waitLive(ctx, previous);
    return error;
  });
  if (facts.live === previous) {
    throw new DeployError("health_failed", `${failed}; ${previous} is live again. Vercel does not publish new pushes by itself after a restore until the next promotion`);
  }
  throw new DeployError("restore_failed", `${failed} and zks could not confirm the restore${refused ? ` (${refused})` : ""}; ${liveIs()}; run vercel rollback ${previous} now`);
}
