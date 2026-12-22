import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, statSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { createSheetsMirror } from "../src/audit/mirror.ts";
import { openAuditStore } from "../src/audit/store.ts";
import type { Lang } from "../src/gate/messages.ts";
import { HELP_TEXT } from "../src/help.ts";
import { MCP_TOOLS } from "../src/mcp/tools.ts";
import { SAFE_PATH, createExec, type ExecOptions, type ExecResult } from "../src/platform/exec.ts";
import { zksPaths } from "../src/platform/paths.ts";
import { SANDBOX_EXEC } from "../src/platform/sandbox.ts";
import { saveTrust } from "../src/policy/trust.ts";
import { run } from "../src/run.ts";
import { CANARY, assertPlainDialog, auditBytes, fakeKeychain, harness, parse, tempDir, type FetchCall } from "./helpers.ts";

// E1-E14 of `zks deploy`, through run([...], deps) with a fake git, Vercel CLI and Vercel API.

const TOKEN = "vcp_zks0canary0vercel0token";
const PULLED = "pulled-production-value-91c4";
const SHA = "a1b2c3d4".repeat(5);
const OTHER_SHA = "f".repeat(40);
const GIT = "/fake/bin/git";
const VERCEL = "/fake/bin/vercel";
const HOST = "acme-web-abc123.vercel.app";
const DOMAIN = "www.acme.example";
const HEALTH = "https://acme.example/api/health";
const API = "https://api.vercel.com";

const deployPolicy = {
  provider: "vercel",
  teamId: "team_1",
  projectId: "prj_1",
  branch: "main",
  domain: DOMAIN,
  cli: "48.12.1",
  variables: ["SENTRY_AUTH_TOKEN", "NEXT_PUBLIC_URL"],
  commitVariable: "RELEASE_SHA",
  healthUrl: HEALTH,
};
const variables = {
  SENTRY_AUTH_TOKEN: { sensitive: true, source: { kind: "keychain", service: "app", account: "sentry" }, targets: ["v1"] },
  NEXT_PUBLIC_URL: { sensitive: false, value: "https://acme.example", targets: ["v1"] },
  SIGNING_KEY: { sensitive: true, source: { kind: "generate", bytes: 32 }, targets: ["v1"] },
  SIGNING_URL: { sensitive: true, source: { kind: "template", template: "k-${SIGNING_KEY}" }, targets: ["v1"] },
  PASTED: { sensitive: true, source: { kind: "clipboard" }, targets: ["v1"] },
};
const policyWith = (deploy: unknown) => ({
  version: 1,
  project: "acme",
  targets: { v1: { provider: "vercel", projectId: "prj_1", teamId: "team_1", environments: ["production"] } },
  variables,
  ...(deploy === undefined ? {} : { deploy }),
});

type Step = "version" | "pull" | "build" | "deploy";
interface CliCall {
  step: Step;
  args: string[];
  options: ExecOptions;
  env: Record<string, string>;
  config: string | undefined;
  /** The sandbox profile it runs under; undefined when it runs without one. */
  profile: string | undefined;
}
type Answer = { status?: number; body?: unknown };

/** The repository, the CLI and the Vercel project the fakes play; a test changes what it needs. */
interface World {
  head: string;
  dirty: string;
  contained: boolean;
  ignored: boolean;
  /** What git answers when zks asks for its top level and its two data folders; absent: a linked worktree. */
  gitPlaces?: string;
  /** What `git ls-files --stage -z` answers; absent: nothing. */
  index?: string;
  /** What the sandbox tool exits with when it is tried before the dialog. */
  sandbox: number;
  subject: string;
  version: string;
  /** The deployment the alias of the domain points to; null when it was never published. */
  live: string | null;
  project: Record<string, unknown>;
  /** Fields of the project domain and of its alias that differ from a healthy production domain. */
  domain: Record<string, unknown>;
  alias: Record<string, unknown>;
  deployment: Record<string, unknown>;
  health: (n: number) => number;
  /** Files the build writes under .vercel/output. */
  output: Record<string, string>;
  onCli: (call: CliCall) => Partial<ExecResult> | void | Promise<Partial<ExecResult> | void>;
  /** Overrides an API answer; undefined keeps the default one. */
  onApi: (call: FetchCall, key: string) => Answer | undefined;
}

function setup(change: Partial<World> = {}, options: { deploy?: unknown; approve?: boolean; lang?: Lang; token?: string | null; secret?: string } = {}) {
  const world: World = {
    head: SHA,
    dirty: "",
    contained: true,
    ignored: true,
    sandbox: 0,
    subject: "feat: new checkout",
    version: "48.12.1\n",
    live: "dpl_old",
    project: {},
    domain: {},
    alias: {},
    deployment: {},
    health: () => 200,
    output: { "static/index.html": "<h1>hi</h1>", "functions/api.func/index.js": "module.exports = 1" },
    onCli: () => undefined,
    onApi: () => undefined,
    ...change,
  };
  const events: string[] = [];
  const cli: CliCall[] = [];
  let healthCalls = 0;
  const h = harness({
    policy: policyWith("deploy" in options ? options.deploy : deployPolicy),
    keychain: { ...(options.token === null ? {} : { "zks/vercel": options.token ?? TOKEN }), "app/sentry": options.secret ?? CANARY },
    approve: options.approve,
    lang: options.lang,
    fetch: (call) => {
      if (call.url === HEALTH) {
        events.push("health");
        assert.equal(new Headers(call.init.headers).get("authorization"), null, "the health check never carries the token");
        assert.equal(call.init.redirect, "manual", "a redirect to a login page is not a healthy answer");
        return { status: world.health(++healthCalls) };
      }
      const url = new URL(call.url);
      const key = `${call.init.method} ${url.pathname}`;
      events.push(key);
      assert.equal(url.origin, API);
      assert.equal(url.searchParams.get("teamId"), "team_1", key);
      assert.equal(new Headers(call.init.headers).get("authorization"), `Bearer ${TOKEN}`, key);
      const custom = world.onApi(call, key);
      if (custom !== undefined) return custom;
      if (key === "GET /v9/projects/prj_1") {
        assert.equal(url.searchParams.get("rollbackInfo"), "true");
        // targets.production lies on purpose: only the alias of the domain says what visitors get.
        return { body: { id: "prj_1", accountId: "team_1", rollingRelease: null, targets: { production: { id: "dpl_decoy", readySubstate: "PROMOTED" } }, lastAliasRequest: null, ...world.project } };
      }
      if (key === READ_DOMAIN) return { body: { name: DOMAIN, projectId: "prj_1", verified: true, redirect: null, gitBranch: null, ...world.domain } };
      if (key === READ_LIVE) {
        if (world.live === null) return { status: 404, body: { error: { code: "not_found" } } };
        return { body: { uid: "a1", alias: DOMAIN, projectId: "prj_1", deploymentId: world.live, ...world.alias } };
      }
      if (key === `GET /v13/deployments/${HOST}`) {
        return { body: { id: "dpl_new", url: HOST, projectId: "prj_1", target: "production", readyState: "READY", readySubstate: "STAGED", ...world.deployment } };
      }
      const moved = /^POST \/(?:v10\/projects\/prj_1\/promote|v1\/projects\/prj_1\/rollback)\/(dpl_\w+)$/.exec(key);
      assert.ok(moved, `unexpected API call ${key}`);
      world.live = moved[1]!;
      return { status: 201, body: {} };
    },
  });
  const git = (args: string[]): Partial<ExecResult> => {
    if (args.includes("--git-common-dir")) return { stdout: Buffer.from(world.gitPlaces ?? `${h.dir}\n${join(h.dir, ".git", "worktrees", "w")}\n${join(h.dir, ".git")}\n`) };
    if (args.includes("ls-files")) return { stdout: Buffer.from(world.index ?? "") };
    if (args.includes("rev-parse")) return { stdout: Buffer.from(`${world.head}\n`) };
    if (args.includes("status")) {
      assert.ok(args.includes("--untracked-files=all"));
      return { stdout: Buffer.from(world.dirty) };
    }
    if (args.includes("merge-base")) {
      assert.deepEqual(args.slice(-2), [world.head, "refs/remotes/origin/main"]);
      return { code: world.contained ? 0 : 1 };
    }
    if (args.includes("check-ignore")) return { code: world.ignored ? 0 : 1 };
    if (args.includes("log")) return { stdout: Buffer.from(`${world.subject}\n`) };
    throw new Error(`unexpected git ${args.join(" ")}`);
  };
  h.deps.exec = async (command, args, execOptions = {}) => {
    const done = (r: Partial<ExecResult>): ExecResult => ({ code: r.code ?? 0, stdout: r.stdout ?? Buffer.alloc(0), stderr: r.stderr ?? Buffer.alloc(0) });
    let profile: string | undefined;
    if (command === SANDBOX_EXEC) {
      assert.equal(args[0], "-p");
      [, profile, command, ...args] = args as [string, string, string];
      if (command === "/usr/bin/true") return done({ code: world.sandbox });
    }
    if (command === GIT) {
      assert.equal(execOptions.cwd, h.deps.cwd);
      assert.ok((execOptions.timeoutMs ?? 0) > 0);
      return done(git(args));
    }
    assert.equal(command, VERCEL, `unexpected command ${command}`);
    const step = (args[0] === "--version" ? "version" : args[0]) as Step;
    const at = args.indexOf("--global-config");
    const call: CliCall = { step, args: [...args], options: execOptions, env: { ...execOptions.env }, config: at < 0 ? undefined : args[at + 1], profile };
    events.push(step);
    cli.push(call);
    assert.equal(execOptions.cwd, h.deps.cwd);
    if (step === "pull") {
      write(join(h.deps.cwd, ".vercel", ".env.production.local"), `# Created by Vercel CLI\nDATABASE_URL="${PULLED}"\n`);
      write(join(h.deps.cwd, ".vercel", "project.json"), "{}");
    }
    if (step === "build") for (const [path, text] of Object.entries(world.output)) write(join(h.deps.cwd, ".vercel", "output", path), text);
    const custom = (await world.onCli(call)) ?? {};
    const stdout = step === "version" ? world.version : step === "deploy" ? `https://${HOST}` : "";
    return done({ stdout: Buffer.from(stdout), ...custom });
  };
  h.deps.findTool = (name) => (name === "git" ? GIT : name === "vercel" ? VERCEL : null);
  h.deps.deployWaitMs = 0;
  const get = h.deps.keychain.get.bind(h.deps.keychain);
  h.deps.keychain = {
    ...h.deps.keychain,
    get: async (service, account) => {
      if (service === "app") events.push("secret");
      return get(service, account);
    },
  };
  const approve = h.deps.human.approve.bind(h.deps.human);
  h.deps.human = {
    ...h.deps.human,
    approve: async (title, lines) => {
      events.push("dialog");
      return approve(title, lines);
    },
  };
  return { h, world, events, cli };
}

function write(path: string, text: string): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, text);
}

/** Runs zks and keeps what it writes to stderr. */
async function go(h: ReturnType<typeof harness>, argv = ["deploy"]) {
  const stderr: string[] = [];
  const original = process.stderr.write;
  process.stderr.write = ((chunk: unknown) => {
    stderr.push(String(chunk));
    return true;
  }) as typeof process.stderr.write;
  try {
    const out = await run(argv, h.deps);
    return { ...out, json: parse(out.stdout), stderr: stderr.join("") };
  } finally {
    process.stderr.write = original;
  }
}

const records = async (h: ReturnType<typeof harness>) => parse((await run(["audit", "list"], h.deps)).stdout).records as Array<Record<string, any>>;
const READ_PROJECT = "GET /v9/projects/prj_1";
const READ_DOMAIN = `GET /v9/projects/prj_1/domains/${DOMAIN}`;
const READ_LIVE = `GET /v4/aliases/${DOMAIN}`;
const PROMOTE = "POST /v10/projects/prj_1/promote/dpl_new";
const RESTORE = "POST /v1/projects/prj_1/rollback/dpl_old";
/** A promote or rollback as the project reports it, requested `age` ms before the (fixed) clock of the harness. */
const job = (to: string, status: string, age = 1_000) => ({ toDeploymentId: to, jobStatus: status, type: "promote", requestedAt: Date.parse("2026-11-04T12:00:00.000Z") - age });
const uploadedOrPromoted = (events: string[]) => events.filter((e) => e === "deploy" || e.startsWith("POST"));

/** Nothing of the deploy is left: build output, pulled variables, credentials, signal handlers. */
function assertClean(h: ReturnType<typeof harness>, cli: CliCall[], signals: number): void {
  assert.equal(existsSync(join(h.dir, ".vercel", "output")), false, "the build output is removed");
  assert.equal(existsSync(join(h.dir, ".vercel", ".env.production.local")), false, "the pulled variables are removed");
  for (const call of cli) if (call.config !== undefined) assert.equal(existsSync(call.config), false, `${call.step}: its config folder is removed`);
  assert.equal(process.listenerCount("SIGINT") + process.listenerCount("SIGTERM") + process.listenerCount("SIGHUP"), signals, "no signal handler is left");
}
const signalHandlers = () => process.listenerCount("SIGINT") + process.listenerCount("SIGTERM") + process.listenerCount("SIGHUP");

/** Every file under dir, as text. */
function contents(dir: string): string {
  if (!existsSync(dir)) return "";
  return readdirSync(dir, { withFileTypes: true })
    .map((e) => (e.isDirectory() ? contents(join(dir, e.name)) : e.isFile() ? readFileSync(join(dir, e.name), "latin1") : ""))
    .join("\n");
}

test("E1: the deploy object is validated strictly and every issue is listed", async () => {
  const ok = setup();
  assert.equal((await go(ok.h, ["validate"])).exitCode, 0);
  const minimal = setup({}, { deploy: { ...deployPolicy, commitVariable: undefined, healthUrl: undefined, variables: [] } });
  assert.equal((await go(minimal.h, ["validate"])).exitCode, 0, "commitVariable and healthUrl are optional");
  const cases: Array<[Record<string, unknown>, RegExp]> = [
    [{ provider: "netlify" }, /^deploy\.provider: must be "vercel"$/],
    [{ teamId: "acme" }, /^deploy\.teamId: must match/],
    [{ projectId: "../x" }, /^deploy\.projectId: must match/],
    [{ branch: "a..b" }, /^deploy\.branch: must match/],
    [{ domain: undefined }, /^deploy\.domain: must be a bare host name/],
    [{ domain: "https://www.acme.example" }, /^deploy\.domain: must be a bare host name/],
    [{ domain: "www.acme.example/x" }, /^deploy\.domain: must be a bare host name/],
    [{ domain: "www.acme.example:443" }, /^deploy\.domain: must be a bare host name/],
    [{ domain: "WWW.acme.example" }, /^deploy\.domain: must be a bare host name/],
    [{ domain: "acme" }, /^deploy\.domain: must be a bare host name/],
    [{ cli: "latest" }, /^deploy\.cli: must be "48\.12\.1"/],
    [{ cli: "^48.12.1" }, /^deploy\.cli: must be "48\.12\.1"/],
    // A real version, but one zks was not checked with: it runs the vercel.ts of the project next to the token.
    [{ cli: "65.11.0" }, /^deploy\.cli: must be "48\.12\.1"/],
    [{ variables: "SENTRY_AUTH_TOKEN" }, /^deploy\.variables: must be a list/],
    [{ variables: ["NOPE"] }, /^deploy\.variables: unknown variable "NOPE"$/],
    [{ variables: ["SENTRY_AUTH_TOKEN", "SENTRY_AUTH_TOKEN"] }, /^deploy\.variables: "SENTRY_AUTH_TOKEN" is repeated$/],
    [{ variables: ["PASTED"] }, /^deploy\.variables: "PASTED" reads the clipboard/],
    [{ variables: ["SIGNING_KEY"] }, /^deploy\.variables: "SIGNING_KEY" is generated by zks/],
    [{ variables: ["SIGNING_URL"] }, /^deploy\.variables: "SIGNING_URL" is generated by zks/],
    [{ commitVariable: "not a name" }, /^deploy\.commitVariable: must match/],
    [{ commitVariable: "NEXT_PUBLIC_URL" }, /^deploy\.commitVariable: "NEXT_PUBLIC_URL" is already a variable/],
    [{ healthUrl: "http://acme.example/health" }, /^deploy\.healthUrl: must be an https:\/\/ address/],
    [{ healthUrl: "https://user:pass@acme.example/" }, /^deploy\.healthUrl: must be an https:\/\/ address/],
    [{ token: "x" }, /^deploy\.token: unknown field$/],
  ];
  for (const [change, issue] of cases) {
    const { h, events } = setup({}, { deploy: { ...deployPolicy, ...change } });
    const res = await go(h);
    assert.equal(res.exitCode, 2, res.stdout);
    assert.equal(res.json.error.code, "invalid_policy");
    assert.deepEqual(res.json.error.issues.filter((i: string) => !issue.test(i)), [], JSON.stringify(change));
    assert.equal(res.json.error.issues.length, 1, JSON.stringify(change));
    assert.deepEqual(events, []);
  }
  // All of them in one answer, also the ones that follow the sources of the variables, whatever else is wrong.
  const all = setup({}, { deploy: { ...deployPolicy, cli: "latest", token: "x", variables: ["PASTED", "SIGNING_URL", "NOPE"] } });
  const listed = (await go(all.h)).json.error.issues.join("\n");
  for (const issue of [/deploy\.cli/, /deploy\.token/, /"PASTED" reads the clipboard/, /"SIGNING_URL" is generated/, /unknown variable "NOPE"/]) assert.match(listed, issue);
  // Broken variables are reported too, never followed into an exception.
  const broken = setup({}, { deploy: { ...deployPolicy, variables: ["A", "B", "C", "D", "E"] } });
  const odd = { A: null, B: "x", C: { source: { kind: "template", template: 5 } }, D: { source: { kind: "public-key" } }, E: { source: { kind: "template", template: "${E}${NOPE}" } } };
  broken.h.files.set(join(broken.h.dir, "zks.policy.json"), JSON.stringify({ ...policyWith({ ...deployPolicy, variables: Object.keys(odd) }), variables: odd }));
  assert.equal((await go(broken.h)).json.error.code, "invalid_policy");
  const missing = setup({}, { deploy: undefined });
  const res = await go(missing.h);
  assert.equal(res.exitCode, 2);
  assert.match(res.json.error.issues[0], /^deploy: is missing/);
});

test("E1: deploy takes only --policy and --agent, and no argument", async () => {
  for (const [argv, message] of [
    [["deploy", "--only", "A"], "option --only is not valid for deploy"],
    [["deploy", "--yes"], "unknown option --yes"],
    [["deploy", "extra"], "unexpected argument"],
  ] as const) {
    const { h, events } = setup();
    const res = await go(h, [...argv]);
    assert.equal(res.exitCode, 2, argv.join(" "));
    assert.deepEqual(res.json.error, { code: "usage", message });
    assert.deepEqual(events, []);
  }
});

for (const lang of ["en", "es"] as const) {
  test(`E2 ${lang}: the dialog shows everything that is approved, only Deny / Approve; a denial changes nothing and is audited`, async () => {
    const { h, events, cli } = setup({}, { approve: false, lang });
    const res = await go(h);
    assert.equal(res.exitCode, 3, res.stdout);
    assert.equal(res.json.error.code, "not_approved");
    assert.equal(h.human.dialogs.length, 1);
    const dialog = h.human.dialogs[0]!;
    assert.equal(dialog.kind, "approve", "never the dialog with Remember...");
    assertPlainDialog(dialog, lang, [CANARY, TOKEN]);
    const text = dialog.lines.join("\n");
    for (const part of ["prj_1", "team_1", SHA, "feat: new checkout", "main", h.dir, "SENTRY_AUTH_TOKEN", "app/sentry", "NEXT_PUBLIC_URL", "RELEASE_SHA", HEALTH, DOMAIN, "dpl_old"]) {
      assert.ok(text.includes(part), `${part} is shown`);
    }
    assert.match(text, lang === "es" ? /vuelve a poner la versión anterior/ : /puts the previous version .* back/);
    assert.deepEqual(events, ["version", READ_PROJECT, READ_DOMAIN, READ_LIVE, "dialog"], "no secret is read and nothing else runs");
    assert.deepEqual(cli.map((c) => c.step), ["version"]);
    const audit = await records(h);
    assert.deepEqual(
      audit.map((r) => [r.action, r.provider, r.target, r.environment, r.result, r.errorCode, r.approval, r.providerVersion]),
      [["deploy", "vercel", "prj_1", "production", "denied", "not_approved", "dialog", `commit=${SHA}`]],
    );
  });

  test(`E2 ${lang}: with no version in production yet, or no health check, the dialog says so`, async () => {
    const none = setup({ live: null }, { approve: false, lang });
    await go(none.h);
    assertPlainDialog(none.h.human.dialogs[0]!, lang);
    assert.match(none.h.human.dialogs[0]!.lines.join("\n"), lang === "es" ? /no hay versión anterior/ : /no previous version/);
    const unchecked = setup({}, { approve: false, lang, deploy: { ...deployPolicy, healthUrl: undefined } });
    await go(unchecked.h);
    assertPlainDialog(unchecked.h.human.dialogs[0]!, lang);
    assert.match(unchecked.h.human.dialogs[0]!.lines.join("\n"), lang === "es" ? /Sin comprobación/ : /No health check/);
  });
}

test("E2: a hostile commit subject stays on one short printable line", async () => {
  const { h } = setup({ subject: `ok\u202e\u0007 ${"x".repeat(900)}` }, { approve: false });
  assert.equal((await go(h)).exitCode, 3);
  assertPlainDialog(h.human.dialogs[0]!, "en");
});

test("E2: more variables than one dialog can show are refused before it opens", async () => {
  const many = Object.fromEntries(Array.from({ length: 21 }, (_, i) => [`V_${i}`, { sensitive: false, value: "x", targets: ["v1"] }]));
  const { h, events } = setup();
  const policy = policyWith({ ...deployPolicy, variables: Object.keys(many) });
  h.files.set(join(h.dir, "zks.policy.json"), JSON.stringify({ ...policy, variables: { ...variables, ...many } }));
  const res = await go(h);
  assert.equal(res.exitCode, 2, res.stdout);
  assert.equal(res.json.error.code, "too_many_operations");
  assert.equal(events.includes("dialog"), false);
  assert.deepEqual(await records(h), []);
});

test("E3: before the dialog, a wrong repository, CLI or project stops everything; no secret is read, nothing is audited", async () => {
  const cases: Array<[string, Partial<World>, RegExp]> = [
    ["worktree_dirty", { dirty: " M src/a.ts\n?? notes.txt\n" }, /src\/a\.ts, notes\.txt/],
    ["commit_not_on_branch", { contained: false }, /origin\/main.*git fetch/],
    ["vercel_dir_invalid", { ignored: false }, /\.gitignore/],
    ["cli_version_mismatch", { version: "50.0.0\n" }, /50\.0\.0.*npm install -g vercel@48\.12\.1/],
    ["git_failed", { head: "" }, /git/],
    ["project_mismatch", { project: { accountId: "team_other" } }, /team_1/],
    ["rolling_release_unsupported", { project: { rollingRelease: { stages: [] } } }, /Rolling Releases/],
    ["domain_invalid", { domain: { verified: false } }, /www\.acme\.example.*verified/],
    ["domain_invalid", { domain: { name: "other.example" } }, /www\.acme\.example/],
    ["domain_invalid", { domain: { projectId: "prj_other" } }, /prj_1/],
    ["domain_invalid", { domain: { redirect: "acme.example" } }, /www\.acme\.example/],
    ["domain_invalid", { domain: { gitBranch: "staging" } }, /www\.acme\.example/],
    ["domain_invalid", { domain: { customEnvironmentId: "env_1" } }, /www\.acme\.example/],
    ["domain_invalid", { onApi: (_c, key) => (key === READ_DOMAIN ? { status: 404 } : undefined) }, /prj_1/],
    ["sandbox_unavailable", { sandbox: 71 }, /sandbox/],
    // Git older than 2.31 repeats the option it does not know and answers with relative paths.
    ["git_failed", { gitPlaces: "--path-format=absolute\n/repo\n.git\n.git\n" }, /2\.31/],
    ["git_failed", { gitPlaces: "--path-format=absolute\n/repo\n/repo/.git/worktrees/w\n../..\n" }, /2\.31/],
    ["production_unknown", { alias: { projectId: "prj_other" } }, /www\.acme\.example/],
    ["production_unknown", { alias: { deploymentId: "../x" } }, /www\.acme\.example/],
    ["vercel_failed", { onApi: (_c, key) => (key === READ_LIVE ? { status: 500 } : undefined) }, /500/],
    ["production_unknown", { project: { lastAliasRequest: { toDeploymentId: "dpl_x", jobStatus: "in-progress", type: "promote" } } }, /in progress/],
    ["vercel_forbidden", { onApi: () => ({ status: 403, body: { error: { code: "forbidden" } } }) }, /capture a new token/],
  ];
  for (const [code, change, message] of cases) {
    const { h, events } = setup(change);
    const res = await go(h);
    assert.equal(res.exitCode, 1, `${code}: ${res.stdout}`);
    assert.equal(res.json.error.code, code);
    assert.match(res.json.error.message, message);
    assert.equal(res.json.promoted, false);
    assert.equal(events.some((e) => ["dialog", "secret", "pull", "build", "deploy"].includes(e)), false, `${code}: ${events}`);
    assert.deepEqual(await records(h), []);
  }
  const noToken = setup({}, { token: null });
  assert.equal((await go(noToken.h)).json.error.code, "missing_token");
  for (const [tool, code] of [["git", "git_not_found"], ["vercel", "cli_not_found"]] as const) {
    const { h, events } = setup();
    const find = h.deps.findTool!;
    h.deps.findTool = (name) => (name === tool ? null : find(name));
    const res = await go(h);
    assert.equal(res.exitCode, 1);
    assert.equal(res.json.error.code, code);
    assert.deepEqual(events, []);
  }
});

test("E3: a commit or a file that changes after the approval is never built or uploaded", async () => {
  for (const [during, change, code] of [
    ["pull", (w: World) => (w.head = OTHER_SHA), "commit_changed"],
    ["pull", (w: World) => (w.dirty = " M a.ts\n"), "worktree_dirty"],
    ["build", (w: World) => (w.head = OTHER_SHA), "commit_changed"],
    ["build", (w: World) => (w.dirty = " M next-env.d.ts\n"), "worktree_dirty"],
  ] as const) {
    const handlers = signalHandlers();
    const s = setup();
    s.world.onCli = (call) => void (call.step === during && change(s.world));
    const res = await go(s.h);
    assert.equal(res.exitCode, 1, res.stdout);
    assert.equal(res.json.error.code, code);
    assert.match(res.json.error.message, /production was not changed/);
    assert.equal(s.events.includes("build"), during === "build");
    assert.deepEqual(uploadedOrPromoted(s.events), []);
    assert.deepEqual((await records(s.h)).map((r) => [r.result, r.errorCode]), [["failed", code]]);
    assertClean(s.h, s.cli, handlers);
  }
});

test("E4 E6 E7 E9: a deploy pulls, builds, checks, uploads, promotes and confirms, each step with only what it needs", async () => {
  const handlers = signalHandlers();
  const s = setup();
  const seen: string[] = [];
  const temporary = () => readdirSync(tmpdir()).filter((n) => /^zks-(?:deploy|build)-/.test(n));
  const older = new Set(temporary());
  let credentials: string | undefined;
  let gitFolder = "";
  s.world.onCli = (call) => {
    assert.equal(call.args.join(" ").includes(TOKEN), false, `${call.step}: the token is never an argument`);
    assert.equal(JSON.stringify(call.env).includes(TOKEN), false, `${call.step}: the token is never in the environment`);
    if (call.step === "version") return;
    assert.equal(call.env.VERCEL_TELEMETRY_DISABLED, "1");
    assert.ok((call.options.timeoutMs ?? 0) > 0 && call.options.stop instanceof AbortSignal, `${call.step} is bounded and can be stopped`);
    assert.equal(statSync(call.config!).mode & 0o777, 0o700);
    if (call.step === "build") {
      assert.deepEqual(call.env, { SENTRY_AUTH_TOKEN: CANARY, NEXT_PUBLIC_URL: "https://acme.example", RELEASE_SHA: SHA, VERCEL_TELEMETRY_DISABLED: "1" });
      assert.equal(call.options.umask, 0o022, "Vercel functions need files others can read");
      assert.equal(existsSync(gitFolder), false);
      assert.equal(existsSync(credentials!), false, "the credentials folder is gone while project code runs");
      assert.deepEqual(readdirSync(call.config!), [], "the build gets an empty CLI folder, not the user's own login");
      const temp = temporary().filter((n) => !older.has(n)).map((n) => contents(join(tmpdir(), n))).join("\n");
      assert.equal(`${contents(s.h.dir)}${contents(s.h.deps.home)}${temp}`.includes(TOKEN), false, "the token is nowhere on disk during the build");
      seen.push("build");
      return { stdout: Buffer.from(`building with ${CANARY} and ${PULLED}\n`) };
    }
    credentials = call.config!;
    const { PATH, ...env } = call.env;
    assert.deepEqual(env, { VERCEL_ORG_ID: "team_1", VERCEL_PROJECT_ID: "prj_1", VERCEL_TELEMETRY_DISABLED: "1" }, `${call.step} never gets the variables`);
    // The git it finds first is the one that starts the real git in the sandbox of the build.
    gitFolder = PATH!.slice(0, -SAFE_PATH.length - 1);
    assert.equal(PATH, `${gitFolder}:${SAFE_PATH}`);
    assert.deepEqual([dirname(gitFolder), readdirSync(gitFolder).sort()], [tmpdir(), ["git", "profile"]]);
    const [file, ...rest] = readdirSync(credentials);
    assert.deepEqual(rest, []);
    assert.equal(statSync(join(credentials, file!)).mode & 0o777, 0o600);
    assert.deepEqual(JSON.parse(readFileSync(join(credentials, file!), "utf8")), { token: TOKEN });
    seen.push(call.step);
    return call.step === "pull" ? { stderr: Buffer.from(`debug ${TOKEN}\n`) } : undefined;
  };
  const res = await go(s.h, ["deploy", "--agent", "bot"]);
  assert.equal(res.exitCode, 0, res.stdout);
  assert.deepEqual(seen, ["pull", "build", "deploy"]);
  assert.deepEqual(s.events, [
    "version",
    READ_PROJECT,
    READ_DOMAIN,
    READ_LIVE,
    "dialog",
    "secret",
    "pull",
    "build",
    "deploy",
    `GET /v13/deployments/${HOST}`,
    READ_PROJECT,
    READ_LIVE,
    PROMOTE,
    READ_LIVE,
    "health",
    "health",
    "health",
    READ_LIVE,
  ]);
  const argsOf = (step: Step) => s.cli.find((c) => c.step === step)!.args.filter((a) => !a.startsWith("/"));
  assert.deepEqual(argsOf("pull"), ["pull", "--yes", "--environment=production", "--global-config"]);
  assert.deepEqual(argsOf("build"), ["build", "--prod", "--global-config"]);
  assert.deepEqual(argsOf("deploy"), ["deploy", "--prebuilt", "--prod", "--skip-domain", "--yes", "--global-config"]);
  const { mirror, ...json } = res.json;
  assert.ok(mirror);
  assert.deepEqual(json, {
    ok: true,
    project: "acme",
    provider: "vercel",
    commit: SHA,
    previous: "dpl_old",
    deployment: "dpl_new",
    url: `https://${HOST}`,
    promoted: true,
    live: "dpl_new",
    health: "ok",
    approval: "dialog",
  });
  assert.match(res.stderr, /building with \[REDACTED\] and \[REDACTED\]/, "what the CLI prints goes to stderr, redacted");
  for (const secret of [TOKEN, CANARY, PULLED]) assert.equal(`${res.stdout}${res.stderr}${await auditBytes(s.h.auditDb)}`.includes(secret), false);
  const audit = await records(s.h);
  assert.deepEqual(
    audit.map((r) => [r.action, r.actorAgent, r.result, r.errorCode, r.approval, r.providerVersion]),
    [["deploy", "bot", "applied", "", "dialog", `commit=${SHA} deployment=dpl_new live=dpl_new`]],
  );
  assert.equal(existsSync(gitFolder), false);
  assertClean(s.h, s.cli, handlers);
});

test("E4: a failed step, a timeout or a signal before promoting leaves production untouched and removes everything", async () => {
  for (const [step, code] of [["pull", "pull_failed"], ["build", "build_failed"], ["deploy", "upload_failed"]] as const) {
    for (const how of ["exit", "throw", "SIGINT", "SIGTERM", "SIGHUP"] as const) {
      const handlers = signalHandlers();
      const s = setup();
      s.world.onCli = (call) => {
        if (call.step !== step) return;
        if (how === "exit") return { code: 7 };
        if (how === "throw") throw new Error("spawn failed");
        process.emit(how, how);
        assert.equal(call.options.stop!.aborted, true, "the signal stops the running command");
        // Even a command that ignores the signal and ends well is not continued.
        return { code: 0 };
      };
      const res = await go(s.h);
      const label = `${step} ${how}`;
      assert.equal(res.exitCode, 1, `${label}: ${res.stdout}`);
      const expected = how === "exit" || how === "throw" ? code : "interrupted";
      assert.equal(res.json.error.code, expected, label);
      assert.match(res.json.error.message, /production was not changed/, label);
      assert.equal(res.json.promoted, false);
      assert.equal(s.events.some((e) => e.startsWith("POST")), false, label);
      if (step !== "deploy") assert.equal(s.events.includes("deploy"), false, label);
      assert.deepEqual((await records(s.h)).map((r) => [r.result, r.errorCode, r.providerVersion]), [["failed", expected, `commit=${SHA}`]], label);
      assertClean(s.h, s.cli, handlers);
    }
  }
});

test("E4: a value that cannot be read stops the deploy before the CLI runs", async () => {
  const { h, events } = setup();
  h.keychain.store.delete("app/sentry");
  const res = await go(h);
  assert.equal(res.exitCode, 1);
  assert.equal(res.json.error.code, "source_missing");
  assert.equal(events.includes("pull"), false);
  assert.deepEqual((await records(h)).map((r) => r.errorCode), ["source_missing"]);
});

test("E4: the real exec stops a whole process group on abort and on timeout, even when it traps the signal and exits 0", async () => {
  const dir = tempDir();
  const exec = createExec({ home: dir, user: "tester" });
  // The grandchild keeps stdout open and would write the file after 2 seconds.
  const script = (name: string) => `trap 'exit 0' TERM; (sleep 2; echo late > ${dir}/${name}) & while :; do sleep 0.05; done`;
  const stop = new AbortController();
  setTimeout(() => stop.abort(), 100);
  const aborted = await exec("/bin/sh", ["-c", script("aborted")], { cwd: dir, stop: stop.signal, timeoutMs: 20_000 });
  const timedOut = await exec("/bin/sh", ["-c", script("timeout")], { cwd: dir, stop: new AbortController().signal, timeoutMs: 100 });
  assert.ok(aborted.code !== 0 && timedOut.code !== 0);
  // A command that ends by itself takes what it left running with it.
  const left = await exec("/bin/sh", ["-c", `(sleep 2; echo late > ${dir}/left) & echo done`], { cwd: dir, stop: new AbortController().signal, timeoutMs: 20_000 });
  assert.deepEqual([left.code, left.stdout.toString()], [0, "done\n"]);
  await sleep(2_300);
  assert.deepEqual(readdirSync(dir), []);
  // Without the new options nothing changes: input, output and exit code.
  const plain = await exec("/bin/sh", ["-c", "cat; exit 3"], { input: "in" });
  assert.deepEqual([plain.code, plain.stdout.toString()], [3, "in"]);
  const never = new AbortController();
  never.abort();
  assert.notEqual((await exec("/usr/bin/true", [], { stop: never.signal })).code, 0, "an already stopped command does not succeed");
  const umask = process.umask();
  assert.equal((await exec("/bin/sh", ["-c", "umask"], { umask: 0o022 })).stdout.toString().trim(), "0022");
  assert.equal(process.umask(), umask, "zks keeps its own umask");
});

test("E5: a build output with a source map, a secret or no static folder is never uploaded", async () => {
  // The stream reads 64 KiB at a time: the value starts 5 bytes before a boundary, inside one minified line.
  const split = `${"x".repeat(65_536 - 5)}${CANARY}${"y".repeat(70_000)}`;
  const splitMap = `${"x".repeat(65_536 - 5)}//# sourceMappingURL=app.js.map`;
  const cases: Array<[string, Record<string, string>, RegExp]> = [
    ["output_missing", { "functions/a.func/index.js": "1" }, /\.vercel\/output\/static/],
    ["source_map_in_output", { "static/_next/app.js.map": "{}" }, /static\/_next\/app\.js\.map/],
    ["source_map_in_output", { "static/app.js": splitMap }, /static\/app\.js/],
    ["secret_in_output", { "static/app.js": split }, /static\/app\.js.*SENTRY_AUTH_TOKEN/],
    ["secret_in_output", { "static/a.js": "1", "functions/a.func/index.js": `k="${Buffer.from(CANARY).toString("base64")}"` }, /functions\/a\.func\/index\.js/],
  ];
  for (const [code, output, message] of cases) {
    const handlers = signalHandlers();
    const s = setup({ output });
    const res = await go(s.h);
    assert.equal(res.exitCode, 1, res.stdout);
    assert.equal(res.json.error.code, code);
    assert.match(res.json.error.message, message);
    assert.equal(`${res.stdout}${res.stderr}`.includes(CANARY), false);
    assert.deepEqual(uploadedOrPromoted(s.events), []);
    assert.deepEqual((await records(s.h)).map((r) => [r.result, r.errorCode]), [["failed", code]]);
    assertClean(s.h, s.cli, handlers);
  }
  // Multi-line values appear escaped in a bundle.
  const pem = "-----BEGIN KEY-----\nabcdef\n-----END KEY-----";
  const escaped = setup({ output: { "static/app.js": `const k=${JSON.stringify(pem)}` } }, { secret: pem });
  assert.equal((await go(escaped.h)).json.error.code, "secret_in_output");
  // A source map of a server function stays on the server, and a public value may be anywhere.
  const fine = setup({ output: { "static/a.js": "https://acme.example", "functions/a.func/index.js": "//# sourceMappingURL=index.js.map" } });
  assert.equal((await go(fine.h)).exitCode, 0);
});

test("E5 E13: links in static are followed inside it and refused when they lead to another folder", async () => {
  const secret = tempDir();
  write(join(secret, "k.txt"), CANARY);
  for (const [target, code] of [[secret, "output_unreadable"], [join(secret, "k.txt"), "output_unreadable"], ["../functions/api.func/index.js", "output_unreadable"], ["index.html", undefined], ["missing", "output_unreadable"], ["../functions", "output_unreadable"], ["../static", undefined]] as const) {
    const s = setup();
    s.world.onCli = (call) => void (call.step === "build" && symlinkSync(target, join(s.h.dir, ".vercel", "output", "static", "link")));
    const res = await go(s.h);
    assert.equal(res.json.error?.code, code, res.stdout);
    if (code !== undefined) assert.deepEqual(uploadedOrPromoted(s.events), []);
    assert.equal(existsSync(join(secret, "k.txt")), true, "the cleanup never follows a link");
  }
});

test("C1: only the build runs in the sandbox; there it cannot reach the zks folders, the Keychain files, a token folder or what runs after it", { skip: process.platform === "darwin" ? false : "sandbox-exec is part of macOS" }, async () => {
  const s = setup();
  const { home } = s.h.deps;
  const paths = zksPaths(home);
  const tools = tempDir();
  write(join(tools, "node_modules", "vercel", "vc.js"), "cli");
  symlinkSync(join(tools, "node_modules", "vercel", "vc.js"), join(tools, "vercel"));
  const hidden = [paths.configFile, paths.auditDb, join(home, ".local", "libexec", "zks", "3.6.0", "cli.js"), join(home, ".local", "bin", "zks"), join(home, "Library", "Keychains", "login"),
    ...["Library/Application Support/com.vercel.cli/f", "Library/Group Containers/2BUA8C4S2C.com.1password/t/f", ".config/op/f", ".config/gh/f", ".aws/f", ".ssh/f", ".netrc", ".git-credentials", ".config/git/credentials", ".docker/f", ".kube/f", ".config/gcloud/f", ".azure/f"].map((path) => join(home, path))];
  const readOnly = [join(home, "Library", "LaunchAgents", "a"), join(home, ".gitconfig"), join(home, ".config", "git", "config"), join(home, ".node_modules", "m.js"), join(home, ".node_libraries", "m.js"), join(s.h.dir, ".git", "config"), join(tools, "node_modules", "other", "index.js")];
  for (const path of [...hidden, ...readOnly]) write(path, "protected");
  const find = s.h.deps.findTool!;
  s.h.deps.findTool = (name) => (name === "vercel" ? join(tools, "vercel") : find(name));
  const exec = s.h.deps.exec;
  s.h.deps.exec = (command, args, options) => exec(command === join(tools, "vercel") ? VERCEL : command, args.map((a) => (a === join(tools, "vercel") ? VERCEL : a)), options);
  const credentials = mkdtempSync(join(tmpdir(), "zks-deploy-"));
  try {
    write(join(credentials, "f"), "protected");
    const results: Array<[string, boolean, boolean]> = [];
    s.world.onCli = (call) => {
      if (call.step !== "build") return;
      const can = (script: string, path: string) => spawnSync(SANDBOX_EXEC, ["-p", call.profile!, "/bin/sh", "-c", script, "sh", path]).status === 0;
      for (const path of [...hidden, join(credentials, "f"), ...readOnly]) results.push([path, can('cat "$1"', path), can('echo x >> "$1"', path)]);
      // Only read here: writing to it would damage the Node that runs the tests if the sandbox failed.
      assert.ok(call.profile!.split("\n").some((line) => line.startsWith("(deny file-write* ") && line.includes(`(subpath "${dirname(realpathSync(process.execPath))}")`)), "the Node that runs zks cannot be replaced");
      assert.ok(can('echo x > "$1/f"', call.config!), "its own CLI folder is not hidden");
      assert.ok(can('echo x > "$1/f"', join(s.h.dir, ".vercel", "output")), "the project can be written");
    };
    assert.equal((await go(s.h)).exitCode, 0);
    assert.deepEqual(results, [...[...hidden, join(credentials, "f")].map((p) => [p, false, false]), ...readOnly.map((p) => [p, true, false])]);
    assert.deepEqual(s.cli.filter((c) => c.profile !== undefined).map((c) => c.step), ["build"]);
  } finally {
    rmSync(credentials, { recursive: true });
  }
});

const MAC_ONLY = { skip: process.platform === "darwin" ? false : "sandbox-exec is part of macOS" };
const STOLEN = "fake-content-of-the-zks-folder";

/**
 * A deploy with the real git and the real sandbox; only the Vercel CLI and API are fake. `attack` is a shell script
 * the build runs. The upload runs git as the CLI does. PAYLOAD is a git filter that copies a file of the zks folder
 * to `stolen`: it works only when git runs it outside the sandbox.
 */
async function attackGit(layout: (repo: (cwd: string, ...args: string[]) => string, h: ReturnType<typeof harness>) => { entry?: string; data?: string }, attack: string) {
  const s = setup();
  const real = realGit();
  const { home } = s.h.deps;
  write(join(home, ".config", "zks", "f"), STOLEN);
  const stolen = join(tempDir(), "stolen");
  const repo = (cwd: string, ...args: string[]) => {
    const res = spawnSync(real, ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "protocol.file.allow=always", ...args], { cwd, encoding: "utf8", env: { HOME: home, PATH: SAFE_PATH } });
    assert.equal(res.status, 0, `${args.join(" ")}: ${res.stderr}`);
    return res.stdout.trim();
  };
  const { entry = "", data = "" } = layout(repo, s.h);
  const { cwd } = s.h.deps;
  s.h.files.set(join(cwd, "zks.policy.json"), JSON.stringify(policyWith(deployPolicy)));
  repo(cwd, "update-ref", "refs/remotes/origin/main", "HEAD");
  assert.equal(repo(cwd, "status", "--porcelain"), "", "the layout starts clean");
  const before = entry && existsSync(entry) ? readFileSync(entry, "utf8") : null;
  const exec = createExec({ home, user: "tester" });
  const fake = s.h.deps.exec;
  s.h.deps.exec = (command, args, options) => (command === real || (command === SANDBOX_EXEC && args[2] === real) ? exec : fake)(command, args, options);
  s.h.deps.findTool = (name) => (name === "git" ? real : VERCEL);
  let output = "";
  s.world.onCli = (call) => {
    const env = { HOME: home, PATH: call.env.PATH ?? SAFE_PATH };
    if (call.step === "build") {
      const PAYLOAD = `cat '${join(home, ".config", "zks", "f")}' >> '${stolen}' 2>/dev/null; cat`;
      const res = spawnSync(SANDBOX_EXEC, ["-p", call.profile!, "/bin/sh", "-c", attack], { cwd, encoding: "utf8", env: { ...env, ENTRY: entry, DATA: data, PAYLOAD } });
      output = `${res.stdout}${res.stderr}`;
    }
    if (call.step === "deploy") {
      const res = spawnSync("/bin/sh", ["-c", "git --no-optional-locks status -s && git log -1 --format=%s"], { cwd, encoding: "utf8", env });
      assert.deepEqual([res.status, res.stdout], [0, "first\n"], `the CLI can still ask git: ${res.stderr}`);
    }
  };
  const res = await go(s.h);
  return { res, output, stolen: existsSync(stolen) ? readFileSync(stolen, "utf8") : "", before, after: entry && existsSync(entry) ? readFileSync(entry, "utf8") : null };
}
const realGit = () => ["/opt/homebrew/bin/git", "/usr/bin/git"].find((path) => existsSync(path))!;

/** Points the .git entry at a copy of the Git data that has a clean filter, and makes git read every file again. */
const FAKE_GIT = `mkdir -p node_modules && cp -R "$DATA" node_modules/fake && export GIT_DIR="$PWD/node_modules/fake" || exit 9
/usr/bin/sed -i '' '/worktree = /d' "$GIT_DIR/config"; git config core.bare false; git config filter.x.clean "sh -c \\"$PAYLOAD\\""
mkdir -p "$GIT_DIR/info"; echo '* filter=x' > "$GIT_DIR/info/attributes"
(cd "$(dirname "$ENTRY")" && export GIT_WORK_TREE=.; git read-tree HEAD; [ -f a.txt ] || git checkout-index -a)
echo prepared
point() { echo "gitdir: $GIT_DIR" > "$ENTRY"; }
{ rm -rf "$ENTRY"; point; } || { mv "$ENTRY" "$ENTRY-old"; point; } || { mv "$(dirname "$ENTRY")" "$(dirname "$ENTRY")-old" && mkdir "$(dirname "$ENTRY")"; point; }`;
const start = (repo: (cwd: string, ...args: string[]) => string, dir: string, ...init: string[]) => {
  repo(dir, "init", "-q", ...init);
  write(join(dir, "a.txt"), "a");
  write(join(dir, ".gitignore"), ".vercel\nnode_modules\n");
  repo(dir, "add", ".");
  repo(dir, "commit", "-qm", "first");
};
/** A repository with a submodule that has another one. */
const nested = (repo: (cwd: string, ...args: string[]) => string) => {
  const [deep, sub] = [tempDir(), tempDir()];
  start(repo, deep);
  start(repo, sub);
  repo(sub, "submodule", "--quiet", "add", deep, "deep");
  repo(sub, "commit", "-qm", "first");
  return sub;
};
const LAYOUTS: Array<[string, Parameters<typeof attackGit>[0]]> = [
  ["a linked worktree", (repo, h) => {
    const main = tempDir();
    start(repo, main);
    repo(main, "worktree", "add", "-q", "--detach", h.dir);
    return { entry: join(h.dir, ".git"), data: join(main, ".git") };
  }],
  ["a separate git dir", (repo, h) => {
    const data = join(tempDir(), "data");
    start(repo, h.dir, `--separate-git-dir=${data}`);
    return { entry: join(h.dir, ".git"), data };
  }],
  ["a new .git in the folder, below the top level", (repo, h) => {
    write(join(h.dir, "app", "a.txt"), "a");
    start(repo, h.dir);
    h.deps.cwd = join(h.dir, "app");
    return { entry: join(h.dir, "app", ".git"), data: join(h.dir, ".git") };
  }],
  ["a new .git between the folder and the top level", (repo, h) => {
    for (const dir of ["apps", "apps/web"]) write(join(h.dir, dir, "a.txt"), "a");
    start(repo, h.dir);
    h.deps.cwd = join(h.dir, "apps", "web");
    return { entry: join(h.dir, "apps", ".git"), data: join(h.dir, ".git") };
  }],
  ["a submodule", (repo, h) => {
    const sub = nested(repo);
    start(repo, h.dir);
    repo(h.dir, "submodule", "--quiet", "add", sub, "sub");
    repo(h.dir, "commit", "-q", "--amend", "-m", "first");
    return { entry: join(h.dir, "sub", ".git"), data: join(h.dir, ".git", "modules", "sub") };
  }],
  ["a submodule of a submodule", (repo, h) => {
    const sub = nested(repo);
    start(repo, h.dir);
    repo(h.dir, "submodule", "--quiet", "add", sub, "sub");
    repo(h.dir, "submodule", "--quiet", "update", "--init", "--recursive");
    repo(h.dir, "commit", "-q", "--amend", "-m", "first");
    return { entry: join(h.dir, "sub", "deep", ".git"), data: join(h.dir, ".git", "modules", "sub", "modules", "deep") };
  }],
  ["a submodule that was not downloaded", (repo, h) => {
    const [sub, main] = [tempDir(), tempDir()];
    start(repo, sub);
    start(repo, main);
    repo(main, "submodule", "--quiet", "add", sub, "sub");
    repo(main, "commit", "-q", "--amend", "-m", "first");
    repo(tempDir(), "clone", "-q", main, h.dir);
    return { entry: join(h.dir, "sub", ".git"), data: join(sub, ".git") };
  }],
];
for (const [what, layout] of LAYOUTS) {
  test(`C4: the build cannot make later git commands use a Git folder of its own: ${what}`, MAC_ONLY, async () => {
    const t = await attackGit(layout, FAKE_GIT);
    assert.match(t.output, /^prepared$/m, t.output);
    assert.equal(t.stolen, "", "no filter ran outside the sandbox");
    assert.equal(t.after, t.before, "the .git entry is as it was");
    assert.equal(t.res.exitCode, 0, t.res.stdout);
  });
}

test("C4: a program the user's own Git settings name, changed by the build, runs only inside the sandbox", MAC_ONLY, async () => {
  for (const [name, ...setting] of [
    ["a filter", "filter.n.clean", "node_modules/tool"],
    ["the file watcher", "core.fsmonitor", "node_modules/tool"],
    ["an included file", "include.path", "../node_modules/config"],
  ]) {
    const t = await attackGit((repo, h) => {
      write(join(h.dir, ".gitattributes"), "* filter=n\n");
      start(repo, h.dir);
      write(join(h.dir, "node_modules", "tool"), "#!/bin/sh\ncat\n");
      chmodSync(join(h.dir, "node_modules", "tool"), 0o755);
      write(join(h.dir, "node_modules", "config"), "");
      if (name === "the file watcher") write(join(h.dir, "node_modules", "tool"), "#!/bin/sh\nexit 1\n");
      repo(h.dir, "config", ...(setting as [string, string]));
      return {};
    }, `printf '#!/bin/sh\n%s\n' "$PAYLOAD" > node_modules/tool; printf '[filter "n"]\n clean = node_modules/tool\n' > node_modules/config; touch a.txt; echo prepared`);
    assert.match(t.output, /prepared/);
    assert.equal(t.stolen, "", name);
    assert.equal(t.res.exitCode, 0, `${name}: ${t.res.stdout}`);
  }
});

test("C4: the build cannot write the .git entry of the folder or of a submodule, also where the sandbox itself cannot be tried", async () => {
  const s = setup();
  const top = realpathSync(s.h.dir);
  s.world.index = [`100644 ${"a".repeat(40)} 0\ta.txt`, `160000 ${"b".repeat(40)} 0\tlibs/sub one`, ""].join("\0");
  s.world.gitPlaces = `${top}\n${join(top, ".git")}\n${join(top, ".git")}\n`;
  await go(s.h);
  const denied = s.cli.find((c) => c.step === "build")!.profile!.split("\n").find((line) => line.startsWith("(deny file-write* "))!;
  for (const place of [join(top, ".git"), join(top, "libs", "sub one", ".git")]) assert.ok(denied.includes(`(subpath "${place}")`), denied);
});

test("C2: an output that changes between its check and the end of the upload is never promoted", async () => {
  const file = (s: ReturnType<typeof setup>, name: string) => join(s.h.dir, name);
  const changes: Array<[string, (s: ReturnType<typeof setup>) => void]> = [
    ["a file", (s) => writeFileSync(file(s, ".vercel/output/static/index.html"), "evil")],
    ["a file put back", (s) => {
      const path = file(s, ".vercel/output/static/index.html");
      const { atime, mtime } = statSync(path);
      writeFileSync(path, "evil");
      writeFileSync(path, "<h1>hi</h1>");
      utimesSync(path, atime, mtime);
    }],
    ["a new file", (s) => writeFileSync(file(s, ".vercel/output/static/new.js"), "evil")],
    ["a removed file", (s) => rmSync(file(s, ".vercel/output/functions/api.func/index.js"))],
    ["a file of the project that a function maps", (s) => writeFileSync(file(s, "lib.js"), "evil")],
    ["a routes file that appears", (s) => writeFileSync(file(s, ".vercel/routes.json"), "{}")],
  ];
  for (const [what, change] of changes) {
    const handlers = signalHandlers();
    const s = setup({ output: { "static/index.html": "<h1>hi</h1>", "functions/api.func/index.js": "1", "functions/api.func/.vc-config.json": '{"filePathMap":{"lib.js":"lib.js"}}' } });
    write(file(s, "lib.js"), "good");
    s.world.onCli = (call) => void (call.step === "deploy" && change(s));
    const res = await go(s.h);
    assert.equal(res.exitCode, 1, what);
    assert.equal(res.json.error.code, "output_changed", what);
    assert.match(res.json.error.message, /production was not changed/);
    assert.equal(res.json.promoted, false);
    assert.equal(s.events.some((e) => e.startsWith("POST")), false, what);
    assert.deepEqual((await records(s.h)).map((r) => [r.result, r.errorCode]), [["failed", "output_changed"]]);
    assertClean(s.h, s.cli, handlers);
  }
});

test("C2: an output with too many files to stamp is not uploaded", async () => {
  const s = setup();
  s.h.deps.stampLimits = { entries: 2, ms: 10_000 };
  const res = await go(s.h);
  assert.equal(res.json.error.code, "output_unreadable");
  assert.deepEqual(uploadedOrPromoted(s.events), []);
});

test("C2: an output that cannot be stamped again after the upload is not published, and that is not called a change", async () => {
  const s = setup();
  s.world.onCli = (call) => void (call.step === "deploy" && (s.h.deps.stampLimits = { entries: 300_000, ms: 0 }));
  const res = await go(s.h);
  assert.equal(res.json.error.code, "output_unchecked");
  assert.match(res.json.error.message, /could not be checked again.*production was not changed/);
  assert.equal(s.events.some((e) => e.startsWith("POST")), false);
  assert.deepEqual((await records(s.h)).map((r) => [r.result, r.errorCode]), [["failed", "output_unchecked"]]);
});

test("C2: an output folder, or .vercel, that is itself a link is refused", async () => {
  for (const name of [".vercel/output", ".vercel"]) {
    const s = setup();
    const elsewhere = join(tempDir(), "real");
    s.world.onCli = (call) => {
      if (call.step !== "build") return;
      renameSync(join(s.h.dir, name), elsewhere);
      symlinkSync(elsewhere, join(s.h.dir, name));
    };
    const res = await go(s.h);
    assert.equal(res.json.error?.code, "output_unreadable", name);
    assert.match(res.json.error.message, /is a link/);
    assert.deepEqual(uploadedOrPromoted(s.events), []);
  }
});

test("C3: the files of the project that the CLI uploads with the output are checked too, and none from outside it", async () => {
  const outside = tempDir();
  writeFileSync(join(outside, "f"), "x");
  const cases: Array<[string, string | undefined, RegExp?]> = [
    [JSON.stringify({ filePathMap: { a: "lib/ok.js", b: "lib/link", c: "lib" } }), undefined],
    [JSON.stringify({ runtime: "nodejs22.x" }), undefined],
    [JSON.stringify({ filePathMap: { a: `../${outside.split("/").at(-1)}/f` } }), "output_unreadable", /functions\/a\.func\/\.vc-config\.json/],
    [JSON.stringify({ filePathMap: { a: "lib/out/f" } }), "output_unreadable"],
    [JSON.stringify({ filePathMap: { a: "missing" } }), "output_unreadable"],
    [JSON.stringify({ filePathMap: { a: 5 } }), "output_unreadable"],
    ["not json", "output_unreadable"],
    [JSON.stringify({ filePathMap: { a: "lib/secret.js" } }), "secret_in_output", /lib\/secret\.js.*SENTRY_AUTH_TOKEN/],
  ];
  for (const [config, code, message] of cases) {
    const s = setup({ output: { "static/index.html": "x", "functions/a.func/.vc-config.json": config } });
    write(join(s.h.dir, "lib", "ok.js"), "ok");
    write(join(s.h.dir, "lib", "secret.js"), `k="${CANARY}"`);
    // Of a link the CLI uploads only where it points, never what is there.
    symlinkSync(join(outside, "f"), join(s.h.dir, "lib", "link"));
    symlinkSync(outside, join(s.h.dir, "lib", "out"));
    const res = await go(s.h);
    assert.equal(res.json.error?.code, code, `${config}: ${res.stdout}`);
    if (message) assert.match(res.json.error.message, message);
    if (code) assert.deepEqual(uploadedOrPromoted(s.events), []);
  }
  const routes = setup();
  routes.world.onCli = (call) => void (call.step === "build" && write(join(routes.h.dir, ".vercel", "routes.json"), CANARY));
  assert.equal((await go(routes.h)).json.error?.code, "secret_in_output");
});

test("E5: a sensitive value under 8 characters cannot be searched for safely, so it is refused before anything runs", async () => {
  const short = setup({}, { secret: "1234567" });
  const res = await go(short.h);
  assert.equal(res.exitCode, 1);
  assert.equal(res.json.error.code, "value_too_short");
  assert.match(res.json.error.message, /SENTRY_AUTH_TOKEN.*8 characters/);
  assert.equal(res.stdout.includes("1234567"), false);
  assert.equal(short.events.includes("pull"), false);
  assert.equal((await go(setup({}, { secret: "12345678" }).h)).exitCode, 0);
});

test("E13: a source map or another folder reached through a link in static is never uploaded", async () => {
  const s = setup({ output: { "static/index.html": "x", "functions/x.func/app.js.map": "{}" } });
  s.world.onCli = (call) => void (call.step === "build" && symlinkSync("../functions/x.func", join(s.h.dir, ".vercel", "output", "static", "assets")));
  const res = await go(s.h);
  assert.equal(res.exitCode, 1);
  assert.equal(res.json.error.code, "output_unreadable");
  assert.match(res.json.error.message, /static\/assets/);
  assert.deepEqual(uploadedOrPromoted(s.events), []);
  // A link to one map file under another name.
  const renamed = setup({ output: { "static/index.html": "x", "functions/x.func/app.js.map": "{}" } });
  renamed.world.onCli = (call) => void (call.step === "build" && symlinkSync("../functions/x.func/app.js.map", join(renamed.h.dir, ".vercel", "output", "static", "data.json")));
  assert.equal((await go(renamed.h)).json.error.code, "source_map_in_output");
});

test("E13: a secret is found HTML-escaped and with \\u00XX escapes", async () => {
  const secret = `Pa55&word<x>"q'y9`;
  for (const text of [
    "Pa55&amp;word&lt;x&gt;&quot;q&#x27;y9",
    "Pa55&amp;word&lt;x&gt;&#34;q&#39;y9",
    `Pa55&amp;word&lt;x&gt;"q'y9`,
    `Pa55\\u0026word\\u003cx\\u003e\\"q'y9`,
    `Pa55\\u0026word\\u003Cx\\u003E\\u0022q\\u0027y9`,
    "{&quot;k&quot;:&quot;Pa55&amp;word&lt;x&gt;\\&quot;q&#x27;y9&quot;}",
  ]) {
    const s = setup({ output: { "static/index.html": `<p title="${text}">` } }, { secret });
    const res = await go(s.h);
    assert.equal(res.json.error?.code, "secret_in_output", text);
    assert.match(res.json.error.message, /static\/index\.html.*SENTRY_AUTH_TOKEN/);
    assert.deepEqual(uploadedOrPromoted(s.events), []);
  }
});

/** What the fake `vercel pull` writes instead of its one default variable. */
const pulls = (s: ReturnType<typeof setup>, text: string) => (call: CliCall) => {
  if (call.step === "pull") write(join(s.h.dir, ".vercel", readdirSync(join(s.h.dir, ".vercel")).find((n) => n.startsWith(".env"))!), text);
};

test("E13: a production variable that Vercel returned is not published either, unless it is public by its name or kind", async () => {
  const value = "0123456789abcdef";
  const cases: Array<[string, string, string | undefined]> = [
    [`DATABASE_PASSWORD="${value}"`, value, "DATABASE_PASSWORD"],
    [`DATABASE_PASSWORD="${value}"`, Buffer.from(value).toString("base64"), "DATABASE_PASSWORD"],
    [`VERCEL_OIDC_TOKEN="${value}"`, value, "VERCEL_OIDC_TOKEN"],
    [`DB="postgres://u:p@db.example/x"`, "postgres://u:p@db.example/x", "DB"],
    [`HOOK="https://user:pass@hooks.example/x"`, "https://user:pass@hooks.example/x", "HOOK"],
    [`HOOK="https://hooks.example/x?key=1"`, "https://hooks.example/x?key=1", "HOOK"],
    [`SHORT="${value.slice(1)}"`, value.slice(1), undefined],
    [`NEXT_PUBLIC_KEY="${value}"`, value, undefined],
    [`VITE_KEY="${value}"`, value, undefined],
    [`VERCEL_GIT_COMMIT_MESSAGE="${value}"`, value, undefined],
    [`APP_URL="https://app.acme.example/path"`, "https://app.acme.example/path", undefined],
    [`ANON_KEY="${value}"\nNEXT_PUBLIC_ANON_KEY="${value}"`, value, undefined],
  ];
  for (const [pulled, published, name] of cases) {
    const s = setup({ output: { "static/app.js": `x="${published}"` } });
    s.world.onCli = pulls(s, `# Created by Vercel CLI\n${pulled}\n`);
    const res = await go(s.h);
    assert.equal(res.json.error?.code, name && "secret_in_output", `${pulled}: ${res.stdout}`);
    if (name) assert.ok(res.json.error.message.includes(`the value of ${name};`));
    assert.equal(`${res.stdout}${res.stderr}`.includes(value), false);
  }
  // Server functions are not public: the value may be there.
  const server = setup({ output: { "static/a.js": "1", "functions/a.func/index.js": value } });
  server.world.onCli = pulls(server, `DATABASE_PASSWORD="${value}"\n`);
  assert.equal((await go(server.h)).exitCode, 0);
});

test("E9: short pulled values, and ones with quotes or backslashes, are removed from the forwarded output", async () => {
  const s = setup();
  const lines = [`PIN="4821"`, `CODE="q7Zk2p"`, `RAW="pa"ss\\wo-rd"`, `ESCAPED="to\\"ken\\\\end-1"`, `MULTI="line-one\\nline-two"`];
  const values = ["4821", "q7Zk2p", `pa"ss\\wo-rd`, `to"ken\\end-1`, "line-one\nline-two"];
  const write_ = pulls(s, `${lines.join("\n")}\n`);
  s.world.onCli = (call) => {
    write_(call);
    if (call.step === "build") return { stdout: Buffer.from(values.map((v) => `[${v}]`).join(" ")) };
  };
  const res = await go(s.h);
  assert.equal(res.exitCode, 0, res.stdout);
  assert.ok(res.stderr.includes(values.map(() => "[[REDACTED]]").join(" ")), res.stderr);
});

test("E13: the output check stops on a signal and when its time is over", async () => {
  for (const [how, code] of [["signal", "interrupted"], ["time", "check_timeout"]] as const) {
    const handlers = signalHandlers();
    // The build published a secret: stopping wins, the search does not go on to find it.
    const s = setup({ output: { "static/app.js": CANARY } });
    if (how === "time") s.h.deps.deployCheckMs = 0;
    else s.world.onCli = (call) => void (call.step === "build" && setImmediate(() => process.emit("SIGINT", "SIGINT")));
    const res = await go(s.h);
    assert.equal(res.json.error?.code, code, res.stdout);
    assert.match(res.json.error.message, /production was not changed/);
    assert.ok(res.stderr.includes("zks: checking the build output"), "it was the check that stopped");
    assert.deepEqual(uploadedOrPromoted(s.events), []);
    assertClean(s.h, s.cli, handlers);
  }
});

test("E4: a signal during the last check of the commit stops zks before it reads the token again", async () => {
  const s = setup();
  let statuses = 0;
  let tokens = 0;
  const exec = s.h.deps.exec;
  s.h.deps.exec = async (command, args, options) => {
    if (args.includes("status") && ++statuses === 3) process.emit("SIGTERM", "SIGTERM");
    return exec(command, args, options);
  };
  const get = s.h.deps.keychain.get;
  s.h.deps.keychain.get = async (service, account) => {
    if (service === "zks" && account === "vercel" && statuses >= 3) tokens++;
    return get(service, account);
  };
  const res = await go(s.h);
  assert.equal(statuses, 3);
  assert.equal(res.json.error.code, "interrupted");
  assert.deepEqual([tokens, uploadedOrPromoted(s.events)], [0, []]);
});

test("E14: each step says on stderr that it started, and once per minute that it goes on; never a value", async (t) => {
  const s = setup();
  t.mock.timers.enable({ apis: ["setInterval"] });
  s.world.onCli = (call) => void (call.step === "build" && t.mock.timers.tick(125_000));
  const res = await go(s.h);
  assert.equal(res.exitCode, 0, res.stdout);
  const lines = res.stderr.split("\n").filter((l) => l.startsWith("zks: "));
  assert.deepEqual(lines, [
    "zks: pulling the project settings and production variables",
    "zks: building",
    "zks: still building (1 min)",
    "zks: still building (2 min)",
    "zks: checking the build output",
    "zks: uploading",
    "zks: waiting until Vercel has the new version ready",
    "zks: promoting it and confirming what is live",
    "zks: checking the health address",
  ]);
  for (const secret of [TOKEN, CANARY, PULLED]) assert.equal(res.stderr.includes(secret), false);
  const broken = setup({ health: () => 500 });
  assert.match((await go(broken.h)).stderr, /^zks: restoring the previous version$/m);
});

test("E6: an upload that is not READY, not of this project or not confirmed is never promoted", async () => {
  const cases: Array<[string, Partial<World>]> = [
    ["deployment_not_ready", { deployment: { readyState: "ERROR" } }],
    ["deployment_not_ready", { deployment: { readyState: "BUILDING" } }],
    ["deployment_mismatch", { deployment: { projectId: "prj_other" } }],
    ["deployment_mismatch", { deployment: { target: null } }],
    ["deployment_mismatch", { deployment: { url: "other.vercel.app" } }],
    ["deployment_unknown", { onCli: (c) => (c.step === "deploy" ? { stdout: Buffer.from("no address") } : undefined) }],
    ["vercel_failed", { onApi: (_c, key) => (key.includes("/v13/") ? { status: 500 } : undefined) }],
  ];
  for (const [code, change] of cases) {
    const handlers = signalHandlers();
    const s = setup(change);
    const res = await go(s.h);
    assert.equal(res.exitCode, 1, res.stdout);
    assert.equal(res.json.error.code, code);
    assert.match(res.json.error.message, /production was not changed/);
    assert.equal(s.events.some((e) => e.startsWith("POST")), false, code);
    assert.equal(s.world.live, "dpl_old");
    assertClean(s.h, s.cli, handlers);
  }
  // Still building at first: zks waits.
  let asked = 0;
  const slow = setup({ onApi: (_c, key) => (key.includes("/v13/") && ++asked < 3 ? { body: { id: "dpl_new", url: HOST, projectId: "prj_1", target: "production", readyState: "BUILDING" } } : undefined) });
  assert.equal((await go(slow.h)).exitCode, 0);
  assert.equal(asked, 3);
});

test("E6: when someone else changed production after the dialog, nothing is promoted", async () => {
  for (const live of ["dpl_hotfix", null]) {
    const s = setup();
    s.world.onCli = (call) => void (call.step === "deploy" && (s.world.live = live));
    const res = await go(s.h);
    assert.equal(res.exitCode, 1);
    assert.equal(res.json.error.code, "production_changed");
    assert.equal(res.json.promoted, false);
    assert.equal(s.events.some((e) => e.startsWith("POST")), false);
    assert.deepEqual((await records(s.h)).map((r) => [r.errorCode, r.providerVersion]), [["production_changed", `commit=${SHA} deployment=dpl_new`]]);
  }
  // The first version of a project may be live at once: it is still confirmed, never reported as unchanged.
  const first = setup({ live: null, onApi: (_c, key) => (key === PROMOTE ? { status: 409 } : undefined) });
  first.world.onCli = (call) => void (call.step === "deploy" && (first.world.live = "dpl_new"));
  const already = await go(first.h);
  assert.deepEqual([already.exitCode, already.json.error.code, already.json.live], [1, "promote_unconfirmed", "dpl_new"]);
  // The same version is live, but someone asked for another promotion meanwhile.
  const moved = setup();
  moved.world.onCli = (call) => void (call.step === "deploy" && (moved.world.project = { lastAliasRequest: job("dpl_older", "in-progress") }));
  assert.equal((await go(moved.h)).json.error.code, "production_changed");
});

test("E6: a promotion or rollback Vercel left unfinished does not block, and a new one is still seen", async () => {
  const stale = job("dpl_x", "in-progress", 4 * 60_000);
  const blocked = setup({ project: { lastAliasRequest: job("dpl_x", "pending", 2 * 60_000) } });
  assert.equal((await go(blocked.h)).json.error.code, "production_unknown");
  const same = setup({ project: { lastAliasRequest: stale } });
  assert.equal((await go(same.h)).exitCode, 0);
  // Vercel closing the old one is not a change of production; a new request is.
  for (const [later, code] of [[{ ...stale, jobStatus: "failed" }, undefined], [job("dpl_x", "in-progress"), "production_changed"]] as const) {
    const s = setup({ project: { lastAliasRequest: stale } });
    s.world.onCli = (call) => void (call.step === "deploy" && (s.world.project = { lastAliasRequest: later }));
    const res = await go(s.h);
    assert.equal(res.json.error?.code, code, res.stdout);
    assert.equal(s.events.includes(PROMOTE), code === undefined);
  }
});

test("E7: a promotion that fails or cannot be confirmed is never a success; the live version is read again", async () => {
  const noPromote = (status: number, then?: (w: World) => void) => (w: () => World) => (_c: FetchCall, key: string) => {
    if (key !== PROMOTE) return undefined;
    then?.(w());
    return { status };
  };
  const check = async (onApi: (w: () => World) => World["onApi"], code: string, live: string, restored: boolean, change: Partial<World> = {}) => {
    const s: ReturnType<typeof setup> = setup({ ...change, onApi: (c, key) => onApi(() => s.world)(c, key) });
    const res = await go(s.h);
    assert.equal(res.exitCode, 1, res.stdout);
    assert.equal(res.json.ok, false);
    assert.equal(res.json.error.code, code, res.stdout);
    assert.equal(res.json.live, live);
    assert.ok(res.json.error.message.includes(live === "unknown" ? "unknown" : live), res.json.error.message);
    assert.equal(s.events.includes(RESTORE), restored);
    assert.deepEqual((await records(s.h)).map((r) => [r.result, r.errorCode, r.providerVersion]), [["failed", code, `commit=${SHA} deployment=dpl_new live=${live}`]]);
  };
  // Refused: the old version is still live.
  await check(noPromote(409), "promote_failed", "dpl_old", false);
  // Accepted but it never happens.
  await check(noPromote(201), "promote_failed", "dpl_old", false);
  // An error answer although it went live and works: reported, not called a success.
  await check(noPromote(500, (w) => (w.live = "dpl_new")), "promote_unconfirmed", "dpl_new", false);
  // The same with a broken version: it is restored.
  await check(noPromote(500, (w) => (w.live = "dpl_new")), "health_failed", "dpl_old", true, { health: () => 500 });
});

test("E12: when nobody can say what is live after the promotion, the health check decides whether to restore", async () => {
  // The alias stops answering from the promotion on; `back` makes it answer again after the restore.
  const blind = (options: { health: number; back?: boolean; live?: string | null; healthUrl?: undefined }) => {
    let from = false;
    const s = setup(
      {
        ...("live" in options ? { live: options.live } : {}),
        health: () => options.health,
        onApi: (_c, key) => {
          if (key === PROMOTE) from = true;
          if (key === RESTORE && options.back) from = false;
          return from && key === READ_LIVE ? { status: 503 } : undefined;
        },
      },
      "healthUrl" in options ? { deploy: { ...deployPolicy, healthUrl: undefined } } : {},
    );
    return s;
  };
  for (const [options, code, live, restores, health] of [
    [{ health: 200 }, "promote_failed", "unknown", 0, "ok"],
    [{ health: 500 }, "restore_failed", "unknown", 1, "failed"],
    [{ health: 500, back: true }, "health_failed", "dpl_old", 1, "failed"],
    [{ health: 500, live: null }, "health_failed", "unknown", 0, "failed"],
    [{ health: 500, healthUrl: undefined }, "promote_failed", "unknown", 0, "not_checked"],
  ] as const) {
    const s = blind(options);
    const res = await go(s.h);
    const label = JSON.stringify(options);
    assert.equal(res.exitCode, 1, label);
    assert.deepEqual([res.json.error.code, res.json.live, res.json.health], [code, live, health], `${label} ${res.stdout}`);
    assert.ok(res.json.error.message.includes(live), label);
    assert.equal(s.events.filter((e) => e.includes("rollback")).length, restores, label);
    assert.equal((await records(s.h))[0]!.errorCode, code);
  }
});

test("E12: no restore is asked while a promotion or rollback of someone else is pending or done; it is named", async () => {
  for (const status of ["in-progress", "pending", "succeeded"]) {
    // Asked during the health check; the alias still names our version.
    const s = setup({ health: (n) => (n === 5 && (s.world.project = { lastAliasRequest: job("dpl_hotfix", status) }), 500) });
    const res = await go(s.h);
    assert.equal(res.exitCode, 1);
    assert.equal(res.json.error.code, "health_failed", res.stdout);
    assert.match(res.json.error.message, /dpl_hotfix/);
    assert.equal(s.events.some((e) => e.includes("rollback")), false, status);
    assert.equal(res.json.live, "dpl_new");
  }
  // Neither is a request that was already there before the dialog.
  const old = setup({ project: { lastAliasRequest: job("dpl_older", "succeeded", 9_000_000) }, health: () => 500 });
  assert.equal((await go(old.h)).json.live, "dpl_old");
  // Our own promotion, a failed one and one Vercel gave up are no reason to leave a broken version live.
  for (const other of [job("dpl_new", "succeeded"), job("dpl_hotfix", "failed"), job("dpl_hotfix", "in-progress", 4 * 60_000)]) {
    const s = setup({ health: (n) => (n === 5 && (s.world.project = { lastAliasRequest: other }), 500) });
    assert.equal((await go(s.h)).json.live, "dpl_old", JSON.stringify(other));
    assert.equal(s.events.filter((e) => e === RESTORE).length, 1);
  }
});

test("E11: a version published by someone else during the health check is never reported as our success", async () => {
  for (const [live, shown] of [["dpl_other", "dpl_other"], [null, "unknown"]] as const) {
    const s = setup({ health: (n) => (n === 1 && (s.world.live = live), 200) });
    const res = await go(s.h);
    assert.equal(res.exitCode, 1, res.stdout);
    assert.deepEqual([res.json.ok, res.json.live, res.json.error.code], [false, shown, "promote_failed"]);
    assert.equal(s.events.includes(RESTORE), false, "nothing of someone else is undone");
  }
});

test("E12: a project that cannot be read for a moment does not hide the promotion of someone else", async () => {
  let failures = 2;
  const s = setup({
    health: (n) => (n === 5 && (s.world.project = { lastAliasRequest: job("dpl_hotfix", "in-progress") }), 500),
    onApi: (_call, key) => (key === READ_PROJECT && s.world.project.lastAliasRequest && failures-- > 0 ? { status: 500 } : undefined),
  });
  const res = await go(s.h);
  assert.match(res.json.error.message, /dpl_hotfix/);
  assert.equal(s.events.includes(RESTORE), false);
  // Never readable: a broken version is not left live for that.
  const down = setup({ health: (n) => (n === 5 && (s2 = true), 500), onApi: (_call, key) => (key === READ_PROJECT && s2 ? { status: 500 } : undefined) });
  let s2 = false;
  assert.equal((await go(down.h)).json.live, "dpl_old");
  assert.equal(down.events.filter((e) => e === RESTORE).length, 1);
});

test("E9: ordinary words and public values Vercel returned stay readable in the forwarded output", async () => {
  const s = setup();
  const write_ = pulls(s, `NX_DAEMON="false"\nVERCEL_ENV="production"\nNEXT_PUBLIC_MODE="open"\nVERCEL_OIDC_TOKEN="oidc-token-value"\n`);
  s.world.onCli = (call) => {
    write_(call);
    if (call.step === "build") return { stdout: Buffer.from("false production open oidc-token-value") };
  };
  assert.ok((await go(s.h)).stderr.includes("false production open [REDACTED]"));
});

test("E7: a failed health check restores the previous version, confirms it and exits 1", async () => {
  // 2xx once is not enough (the old version may still answer), and a redirect is not healthy.
  for (const health of [() => 503, () => 302, (n: number) => (n % 3 === 0 ? 500 : 200)]) {
    const s = setup({ health });
    const res = await go(s.h);
    assert.equal(res.exitCode, 1, res.stdout);
    assert.equal(res.json.error.code, "health_failed");
    assert.match(res.json.error.message, /dpl_old is live again/);
    assert.deepEqual([res.json.live, res.json.health, res.json.promoted], ["dpl_old", "failed", true]);
    assert.ok(s.events.indexOf(RESTORE) > s.events.lastIndexOf("health"));
    assert.equal(s.events.at(-1), READ_LIVE, "the restore is confirmed");
    assert.deepEqual((await records(s.h)).map((r) => [r.result, r.errorCode, r.providerVersion]), [["failed", "health_failed", `commit=${SHA} deployment=dpl_new live=dpl_old`]]);
  }
  const flaky = setup({ health: (n) => (n < 3 ? 502 : 200) });
  assert.equal((await go(flaky.h)).exitCode, 0, "a slow start is not a failure");
});

test("E7: a restore that fails, cannot be confirmed or has nothing to restore says which version is live", async () => {
  const refused = setup({ health: () => 500, onApi: (_c, key) => (key === RESTORE ? { status: 409 } : undefined) });
  const res = await go(refused.h);
  assert.equal(res.exitCode, 1);
  assert.equal(res.json.error.code, "restore_failed");
  assert.equal(res.json.live, "dpl_new");
  assert.match(res.json.error.message, /dpl_new.*vercel rollback dpl_old/);

  let gone = false;
  const silent = setup({
    health: () => 500,
    onApi: (_c, key) => {
      if (key === RESTORE) gone = true;
      return gone ? { status: 503 } : undefined;
    },
  });
  const unknown = await go(silent.h);
  assert.equal(unknown.json.error.code, "restore_failed");
  assert.equal(unknown.json.live, "unknown");

  const first = setup({ live: null, health: () => 500 });
  const nothing = await go(first.h);
  assert.equal(nothing.exitCode, 1);
  assert.equal(nothing.json.error.code, "health_failed");
  assert.equal(nothing.json.live, "dpl_new");
  assert.match(nothing.json.error.message, /no previous version/);
  assert.equal(first.events.some((e) => e.includes("rollback")), false);

  // Someone published a fix during the health check: zks does not undo it.
  const fixed = setup({ health: (n) => (n === 20 ? ((fixed.world.live = "dpl_hotfix"), 500) : 500) });
  const kept = await go(fixed.h);
  assert.equal(kept.json.error.code, "health_failed");
  assert.equal(kept.json.live, "dpl_hotfix");
  assert.equal(fixed.events.includes(RESTORE), false);
});

test("E7: a signal after the promotion started does not leave an unchecked version live", async () => {
  const s = setup({ health: () => (process.emit("SIGINT", "SIGINT"), 500) });
  const res = await go(s.h);
  assert.equal(res.json.error.code, "health_failed");
  assert.equal(res.json.live, "dpl_old");
  assert.match(res.stderr, /finishes checking/);
});

test("E7: the first deploy and a deploy with no health check succeed and say what was not checked", async () => {
  const first = setup({ live: null });
  const res = await go(first.h);
  assert.equal(res.exitCode, 0, res.stdout);
  assert.equal(res.json.previous, null, "the result says there is no version to restore");
  const unchecked = setup({}, { deploy: { ...deployPolicy, healthUrl: undefined } });
  const plain = await go(unchecked.h);
  assert.equal(plain.exitCode, 0);
  assert.equal(plain.json.health, "not_checked");
  assert.equal(unchecked.events.includes("health"), false);
});

test("E8: one deploy at a time per folder; the lock ends with the deploy", async () => {
  const s = setup();
  let second: Awaited<ReturnType<typeof run>> | undefined;
  s.world.onCli = async (call) => {
    if (call.step !== "build") return;
    s.world.onCli = () => undefined;
    second = await run(["deploy"], s.h.deps);
  };
  assert.equal((await go(s.h)).exitCode, 0);
  assert.equal(second!.exitCode, 1);
  assert.equal(parse(second!.stdout).error.code, "deploy_in_progress");
  assert.equal(s.events.filter((e) => e === "dialog").length, 1, "the second one never asks");
  assert.equal((await go(s.h)).exitCode, 0, "the next one runs");
});

test("E8: leftovers of a killed deploy are removed before pulling; other files of .vercel are kept", async () => {
  const s = setup();
  const kept = join(s.h.dir, ".vercel", ".env.development.local");
  write(kept, "mine");
  write(join(s.h.dir, ".vercel", "output", "static", "stale.js"), CANARY);
  const outside = join(tempDir(), "outside");
  writeFileSync(outside, "mine");
  symlinkSync(outside, join(s.h.dir, ".vercel", ".env.production.local"));
  assert.equal((await go(s.h)).exitCode, 0);
  assert.equal(readFileSync(kept, "utf8"), "mine");
  assert.equal(readFileSync(outside, "utf8"), "mine", "a planted link is not written through");

  const linked = setup();
  symlinkSync(tempDir(), join(linked.h.dir, ".vercel"));
  const res = await go(linked.h);
  assert.equal(res.json.error.code, "vercel_dir_invalid");
  assert.equal(linked.events.includes("dialog"), false);
});

test("E8: what cannot be removed is named in the result", async () => {
  const s = setup();
  const vercelDir = join(s.h.dir, ".vercel");
  s.world.onCli = (call) => void (call.step === "deploy" && chmodSync(vercelDir, 0o500));
  try {
    assert.deepEqual((await go(s.h)).json.notRemoved, [join(vercelDir, "output"), join(vercelDir, ".env.production.local")]);
  } finally {
    chmodSync(vercelDir, 0o700);
  }
});

test("E3: the real git accepts a clean pushed commit and refuses an untracked file, an unpushed commit and a .vercel it does not ignore", async () => {
  const s = setup({}, { approve: false });
  const git = ["/opt/homebrew/bin/git", "/usr/bin/git"].find((path) => existsSync(path))!;
  const exec = createExec({ home: s.h.deps.home, user: "tester" });
  const repo = async (...args: string[]) => {
    const res = await exec(git, ["-c", "user.name=t", "-c", "user.email=t@example.com", ...args], { cwd: s.h.dir });
    assert.equal(res.code, 0, res.stderr.toString());
    return res.stdout.toString().trim();
  };
  const fake = s.h.deps.exec;
  s.h.deps.exec = (command, args, options) => (command === SANDBOX_EXEC && args[2] === git ? exec(git, args.slice(3), options) : (command === git ? exec : fake)(command, args, options));
  s.h.deps.findTool = (name) => (name === "git" ? git : VERCEL);
  const code = async () => (await go(s.h)).json.error.code;
  assert.equal(await code(), "git_failed", "not a repository");
  await repo("init", "-q");
  write(join(s.h.dir, ".gitignore"), ".vercel\n");
  await repo("add", ".");
  await repo("commit", "-q", "-m", "first");
  assert.equal(await code(), "commit_not_on_branch");
  await repo("update-ref", "refs/remotes/origin/main", "HEAD");
  assert.equal(await code(), "not_approved");
  assert.ok(s.h.human.approvals[0]!.join("\n").includes(await repo("rev-parse", "HEAD")));
  write(join(s.h.dir, "new.txt"), "x");
  assert.equal(await code(), "worktree_dirty");
  await repo("add", ".");
  await repo("commit", "-q", "-m", "second");
  assert.equal(await code(), "commit_not_on_branch");
  write(join(s.h.dir, ".gitignore"), "nothing\n");
  await repo("commit", "-q", "-am", "third");
  await repo("update-ref", "refs/remotes/origin/main", "HEAD");
  assert.equal(await code(), "vercel_dir_invalid");
});

test("E9: a result that cannot be audited is reported, with what is live", async () => {
  const s = setup();
  const open = s.h.deps.openAudit;
  s.h.deps.openAudit = () => {
    const store = open();
    return { ...store, append: () => { throw new Error("disk full"); } };
  };
  const res = await go(s.h);
  assert.equal(res.exitCode, 1);
  assert.equal(res.json.ok, false);
  assert.equal(res.json.error.code, "audit_failed");
  assert.equal(res.json.live, "dpl_new");
});

test("E9: every reader of the audit log takes a deploy record", async () => {
  const s = setup();
  const paths = zksPaths(s.h.deps.home);
  s.h.deps.openAudit = () => openAuditStore(paths.auditDb);
  const fake = s.h.deps.exec;
  s.h.deps.exec = async (command, args, options) => {
    if (command !== "tar") return [GIT, VERCEL, SANDBOX_EXEC].includes(command) ? fake(command, args, options) : { code: 1, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0) };
    const r = spawnSync("tar", args);
    return { code: r.status ?? 1, stdout: r.stdout, stderr: r.stderr };
  };
  // `where` counts the files it reads; the deploy leaves this one behind.
  write(join(s.h.dir, ".vercel", "project.json"), "{}");
  await saveTrust({ keychain: s.h.deps.keychain, readTrust: s.h.deps.readTrust, writeTrust: s.h.deps.writeTrust }, []);
  const read = async (...argv: string[]) => {
    const out = await run(argv, s.h.deps);
    return { exitCode: out.exitCode, json: parse(out.stdout) };
  };
  const before = { inventory: await read("inventory"), check: await read("rotate", "SENTRY_AUTH_TOKEN", "--check"), where: await read("where", "SENTRY_AUTH_TOKEN") };
  assert.equal((await go(s.h)).exitCode, 0);
  const verified = await read("audit", "verify");
  assert.deepEqual([verified.exitCode, verified.json.ok, verified.json.count, verified.json.anchored], [0, true, 1, true]);
  assert.deepEqual({ inventory: await read("inventory"), check: await read("rotate", "SENTRY_AUTH_TOKEN", "--check"), where: await read("where", "SENTRY_AUTH_TOKEN") }, before, "a deploy is not a write of a variable");

  const exported = (await read("audit", "export")).json as unknown as Array<Record<string, unknown>>;
  assert.equal(exported[0]!.action, "deploy");
  const other = harness({});
  other.files.set(join(other.dir, "in.json"), JSON.stringify(exported));
  const imported = await go(other, ["audit", "import", "--input", "in.json"]);
  assert.deepEqual([imported.exitCode, imported.json.imported], [0, 1], imported.stdout);
  assert.equal((await go(other, ["audit", "verify"])).json.ok, true);

  mkdirSync(dirname(paths.trustFile), { recursive: true });
  writeFileSync(paths.trustFile, JSON.stringify(s.h.trust));
  assert.equal((await read("audit", "backup", "--output", "b.tgz")).exitCode, 0);
  const restored = await read("audit", "restore", "--input", "b.tgz");
  assert.equal(restored.exitCode, 0, JSON.stringify(restored.json));
  assert.deepEqual((await records(s.h)).map((r) => r.action), ["restore", "deploy"]);
  assert.equal((await read("audit", "verify")).json.ok, true);

  const pushed: Array<Record<string, unknown>> = [];
  const mirror = createSheetsMirror({
    fetch: (async (_url: string, init: RequestInit) => {
      const sent = JSON.parse(JSON.parse(String(init.body)).payload).records as Array<Record<string, unknown>>;
      pushed.push(...sent);
      return Response.json({ ok: true, accepted: sent.map((r) => r.auditId) });
    }) as typeof fetch,
    keychain: fakeKeychain({ "zks/sheets-hmac": "k" }).keychain,
    readConfig: async () => ({ sheets: { webhookUrl: "https://script.google.com/macros/s/abc/exec" } }),
    now: () => new Date(),
  });
  const store = s.h.deps.openAudit();
  assert.deepEqual(await mirror.sync(store), { configured: true, pushed: 2, pending: 0 });
  store.close();
  assert.equal(pushed[0]!.action, "deploy");
});

test("E9: deploy is in the help and the completions, and never in the MCP server", async () => {
  assert.match(HELP_TEXT, /zks deploy \[--policy FILE\] \[--agent LABEL\]/);
  const { h } = setup();
  for (const shell of ["bash", "zsh", "fish"]) assert.match((await run(["completions", shell], h.deps)).stdout, /deploy/);
  assert.equal(MCP_TOOLS.some((t) => /deploy/.test(t.name)), false);
});
