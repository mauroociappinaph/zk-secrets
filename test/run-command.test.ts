import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, closeSync, existsSync, mkdirSync, openSync, readFileSync, rmSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { setTimeout as sleep } from "node:timers/promises";
import { join } from "node:path";
import { test } from "node:test";
import { createMacDialogs, sanitizeLine, type TrustDecision } from "../src/gate/dialog.ts";
import type { Lang } from "../src/gate/messages.ts";
import { buildMcpDeps, mcpRun } from "../src/mcp/deps.ts";
import { SAFE_PATH, createSpawnInherited } from "../src/platform/exec.ts";
import { saveTrust } from "../src/policy/trust.ts";
import { HELP_TEXT } from "../src/help.ts";
import { run } from "../src/run.ts";
import { CANARY, assertPlainDialog, auditBytes, fakeExec, fakeHuman, harness, parse, tempDir } from "./helpers.ts";

// S1-S6 of `zks run -- <command>`: process-scoped secret injection.

const STRIPE = "sk_test_51Hzks0canary0stripe0value";
/** The variables zks run may inject: SIGNING_KEY is generated and SIGNING_URL is derived from it. */
const VALUES: Record<string, string> = { DATABASE_URL: CANARY, STRIPE_SECRET_KEY: STRIPE, LOG_LEVEL: "info" };

const policy = {
  version: 1,
  project: "acme",
  targets: { v1: { provider: "vercel", projectId: "prj_1", environments: ["production"] } },
  variables: {
    DATABASE_URL: { sensitive: true, source: { kind: "keychain", service: "app", account: "db" }, targets: ["v1"] },
    STRIPE_SECRET_KEY: { sensitive: true, source: { kind: "keychain", service: "app", account: "stripe" }, targets: ["v1"] },
    LOG_LEVEL: { sensitive: false, value: "info", targets: ["v1"] },
    SIGNING_KEY: { sensitive: true, source: { kind: "generate", bytes: 32 }, targets: ["v1"] },
    SIGNING_URL: { sensitive: true, source: { kind: "template", template: "k-${SIGNING_KEY}" }, targets: ["v1"] },
  },
};

/** Names a shell may add to its own environment; they are not injected by zks. */
// Added by the shell itself, or by GNU awk (AWKPATH, AWKLIBPATH on Linux CI), never by zks.
const SHELL_NAMES = new Set(["PWD", "OLDPWD", "SHLVL", "_", "AWKPATH", "AWKLIBPATH"]);
const BASE_NAMES = ["HOME", "LANG", "LOGNAME", "PATH", "USER"];

/**
 * A fake child: writes NAME=<length of value> of its whole environment to the file named by $1
 * (never a value), then exits with $2, or kills itself with SIGTERM when $2 is TERM. With $2 TRAP it
 * writes the signal it gets (INT, TERM or HUP) to $1.sig after creating $1.ready, and exits 42.
 */
const CHILD_SCRIPT = `#!/bin/sh
out="$1"
/usr/bin/awk 'BEGIN { for (k in ENVIRON) print k "=" length(ENVIRON[k]) }' > "$out"
if [ "$2" = "TERM" ]; then kill -TERM $$; sleep 5; fi
if [ "$2" = "TRAP" ]; then
  for s in INT TERM HUP; do trap "echo $s > '$out.sig'; exit 42" $s; done
  : > "$out.ready"
  i=0; while [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done
  exit 1
fi
exit "\${2:-0}"
`;

function writeChild(path: string): string {
  mkdirSync(join(path, ".."), { recursive: true });
  writeFileSync(path, CHILD_SCRIPT);
  chmodSync(path, 0o755);
  return path;
}

function setup(options: { approve?: boolean; decision?: TrustDecision; keychain?: Record<string, string> } = {}) {
  const h = harness({
    policy,
    keychain: options.keychain ?? { "app/db": CANARY, "app/stripe": STRIPE },
    approve: options.approve,
    decision: options.decision,
  });
  const child = writeChild(join(h.dir, "bin", "child.sh"));
  const out = join(h.dir, "child-env.txt");
  // The fake sources record whether they were called.
  const sourceCalls: string[] = [];
  const get = h.deps.keychain.get.bind(h.deps.keychain);
  h.deps.keychain = {
    ...h.deps.keychain,
    get: async (service, account) => {
      if (service === "app") sourceCalls.push(`keychain:${account}`);
      return get(service, account);
    },
  };
  const random = h.deps.randomBytes as (n: number) => Buffer;
  h.deps.randomBytes = (n) => {
    sourceCalls.push("generate");
    return random(n);
  };
  return { h, child, out, sourceCalls };
}

/** NAME -> length of the child's environment, without the shell's own names. */
function childEnv(out: string): Map<string, number> {
  const env = new Map<string, number>();
  for (const line of readFileSync(out, "utf8").split("\n").filter(Boolean)) {
    const at = line.lastIndexOf("=");
    const name = line.slice(0, at);
    if (!SHELL_NAMES.has(name)) env.set(name, Number(line.slice(at + 1)));
  }
  return env;
}

async function runCaptured(argv: string[], deps: ReturnType<typeof harness>["deps"]) {
  const written: string[] = [];
  const stderr: string[] = [];
  const stdoutWrite = process.stdout.write;
  const stderrWrite = process.stderr.write;
  // Recorded and passed through: the test reporter writes to stdout meanwhile.
  const tee = (write: typeof process.stdout.write, stream: NodeJS.WriteStream) =>
    ((chunk: unknown, ...rest: unknown[]) => {
      written.push(String(chunk));
      return (write as (...a: unknown[]) => boolean).call(stream, chunk, ...rest);
    }) as typeof process.stdout.write;
  process.stdout.write = tee(stdoutWrite, process.stdout);
  const teeErr = tee(stderrWrite, process.stderr);
  process.stderr.write = ((chunk: unknown, ...rest: unknown[]) => {
    stderr.push(String(chunk));
    return (teeErr as (...a: unknown[]) => boolean)(chunk, ...rest);
  }) as typeof process.stderr.write;
  try {
    return { out: await run(argv, deps), written: written.join(""), stderr: stderr.join("") };
  } finally {
    process.stdout.write = stdoutWrite;
    process.stderr.write = stderrWrite;
  }
}

async function auditRecords(h: ReturnType<typeof harness>): Promise<Record<string, any>[]> {
  return parse((await run(["audit", "list"], h.deps)).stdout).records as Record<string, any>[];
}

test("S2: the dialog shows the executable, arguments, directory and names; approved this time only, it asks again", async () => {
  const { h, child, out } = setup({ decision: "once" });
  for (let i = 0; i < 2; i++) {
    const res = await run(["run", "--only", "DATABASE_URL,LOG_LEVEL", "--", child, out, "0", "with space"], h.deps);
    assert.equal(res.exitCode, 0, res.stdout);
  }
  assert.equal(h.human.approvals.length, 2, "every run asks");
  assert.equal(h.trust, null, "approving once remembers nothing");
  const lines = h.human.approvals[0] as string[];
  assert.ok(lines.includes(`Command: ${child}`), lines.join("\n"));
  assert.ok(lines.includes(`${out} 0 "with space"`), lines.join("\n"));
  assert.ok(lines.includes(`Folder: ${h.dir}`), lines.join("\n"));
  assert.ok(lines.some((l) => l.startsWith("- DATABASE_URL (secret); value: from the Keychain app/db")), lines.join("\n"));
  assert.ok(lines.some((l) => l.startsWith("- LOG_LEVEL (not secret); value: a fixed value from the policy file")), lines.join("\n"));
  assert.ok(!lines.some((l) => l.includes("STRIPE_SECRET_KEY")));
  assert.ok(!lines.join("\n").includes(CANARY));
});

test("S2: arguments are shown in full; more than 300 characters is arguments_too_long before any dialog", async () => {
  const { h, child, out, sourceCalls } = setup();
  const never = join(h.dir, "never.txt");
  const fill = (file: string, length: number) => "a".repeat(length - `${file} 0 `.length);
  const ok = await run(["run", "--only", "LOG_LEVEL", "--", child, out, "0", fill(out, 300)], h.deps);
  assert.equal(ok.exitCode, 0, ok.stdout);
  assert.ok((h.human.approvals[0] as string[]).includes(`${out} 0 ${fill(out, 300)}`), "the 300-character line is shown whole");

  const res = await run(["run", "--only", "DATABASE_URL", "--", child, never, "0", fill(never, 301)], h.deps);
  assert.equal(res.exitCode, 2, res.stdout);
  assert.deepEqual(parse(res.stdout).error, {
    code: "arguments_too_long",
    message: "the arguments are longer than 300 characters; the dialog shows them in full, so shorten them",
  });
  assert.equal(h.human.approvals.length, 1, "no dialog for the refused run");
  assert.deepEqual(sourceCalls, []);
  assert.ok(!existsSync(never));
  assert.equal((await auditRecords(h)).length, 1, "only the first run is audited");
});

test("S2: a denied run resolves nothing, runs nothing, exits 3 and is audited denied", async () => {
  const { h, child, out, sourceCalls } = setup({ approve: false });
  const res = await run(["run", "--", child, out], h.deps);
  assert.equal(res.exitCode, 3, res.stdout);
  const body = parse(res.stdout);
  assert.equal(body.ok, false);
  assert.equal(body.error.code, "not_approved");
  assert.deepEqual(sourceCalls, [], "no source may be read before approval");
  assert.ok(!existsSync(out), "the command must not run");
  const records = await auditRecords(h);
  assert.equal(records.length, 3);
  for (const r of records) {
    assert.equal(r.action, "run");
    assert.equal(r.provider, "run");
    assert.equal(r.target, child);
    assert.equal(r.result, "denied");
    assert.equal(r.errorCode, "not_approved");
    assert.equal(r.approval, "dialog");
  }
  assert.deepEqual(records.map((r) => r.variableName).sort(), Object.keys(VALUES).sort());
});

test("S1/S3/S4/S5: success injects exactly the selected variables, prints nothing and leaks no value", async () => {
  const { h, child, out } = setup();
  const marker = "argv-marker-not-for-audit";
  const { out: res, written } = await runCaptured(["run", "--only", "DATABASE_URL,STRIPE_SECRET_KEY", "--", child, out, "0", marker], h.deps);
  assert.equal(res.exitCode, 0, res.stdout);
  assert.equal(res.stdout, "", "the child owns stdout");
  const env = childEnv(out);
  assert.deepEqual([...env.keys()].sort(), [...BASE_NAMES, "DATABASE_URL", "STRIPE_SECRET_KEY"].sort());
  assert.equal(env.get("DATABASE_URL"), CANARY.length);
  assert.equal(env.get("STRIPE_SECRET_KEY"), STRIPE.length);
  assert.equal(env.get("PATH"), `${join(h.dir, "node_modules", ".bin")}:${SAFE_PATH}`.length);
  assert.equal(env.get("HOME"), h.dir.length);

  const records = await auditRecords(h);
  assert.equal(records.length, 2);
  for (const r of records) {
    assert.equal(r.action, "run");
    assert.equal(r.provider, "run");
    assert.equal(r.target, child);
    assert.equal(r.result, "applied");
    assert.equal(r.project, "acme");
  }
  const audit = await auditBytes(h.auditDb);
  assert.ok(!audit.includes(marker), "the audit never holds the argv");
  for (const value of [CANARY, STRIPE]) {
    assert.ok(!res.stdout.includes(value));
    assert.ok(!written.includes(value), "zks wrote a value to its own stdout/stderr");
    assert.ok(!audit.includes(value), "audit db or -wal holds a value");
  }
  for (const name of ["DATABASE_URL", "STRIPE_SECRET_KEY"]) assert.equal(process.env[name], undefined, "zks's own env was changed");
});

test("S1: without --only every variable is injected except generated ones and those derived from them", async () => {
  const { h, child, out, sourceCalls } = setup();
  const res = await run(["run", "--", child, out], h.deps);
  assert.equal(res.exitCode, 0, res.stdout);
  const env = childEnv(out);
  for (const [name, value] of Object.entries(VALUES)) assert.equal(env.get(name), value.length, name);
  assert.equal(env.get("SIGNING_KEY"), undefined);
  assert.equal(env.get("SIGNING_URL"), undefined);
  assert.ok(!sourceCalls.includes("generate"), "a generated value is never created for run");
  const lines = h.human.approvals[0] as string[];
  assert.ok(!lines.some((l) => l.includes("SIGNING")), lines.join("\n"));
  assert.deepEqual((await auditRecords(h)).map((r) => r.variableName).sort(), Object.keys(VALUES).sort());
});

test("S1: naming a generated variable, or one derived from it, in --only is a usage error before the dialog", async () => {
  const { h, child, out, sourceCalls } = setup();
  for (const only of ["DATABASE_URL,SIGNING_URL,SIGNING_KEY", "SIGNING_KEY,SIGNING_URL"]) {
    const res = await run(["run", "--only", only, "--", child, out], h.deps);
    assert.equal(res.exitCode, 2, res.stdout);
    assert.deepEqual(parse(res.stdout).error, {
      code: "usage",
      message: "run cannot inject generated values; they exist only at their destinations (SIGNING_KEY, SIGNING_URL)",
    });
  }
  const derived = await run(["run", "--only", "SIGNING_URL", "--", child, out], h.deps);
  assert.equal(parse(derived.stdout).error.message, "run cannot inject generated values; they exist only at their destinations (SIGNING_URL)");
  assert.equal(h.human.approvals.length, 0);
  assert.deepEqual(sourceCalls, []);
  assert.ok(!existsSync(out));
  assert.deepEqual(await auditRecords(h), []);
});

test("S3: SIGINT, SIGTERM and SIGHUP are forwarded to the child; the handlers are removed after it exits", async () => {
  const { h, child } = setup();
  const signals = ["SIGINT", "SIGTERM", "SIGHUP"] as const;
  for (const signal of signals) {
    const out = join(h.dir, `trap-${signal}.txt`);
    const before = signals.map((s) => process.listenerCount(s));
    let installed: Record<string, Function[]> = {};
    const spawnInherited = h.deps.spawnInherited;
    h.deps.spawnInherited = (path, args, options) => {
      const known = Object.fromEntries(signals.map((s) => [s, process.listeners(s)]));
      const spawned = spawnInherited(path, args, options);
      installed = Object.fromEntries(signals.map((s) => [s, process.listeners(s).filter((l) => !known[s]?.includes(l))]));
      return spawned;
    };
    const running = run(["run", "--only", "LOG_LEVEL", "--", child, out, "TRAP"], h.deps);
    for (let i = 0; i < 100 && !existsSync(`${out}.ready`); i++) await sleep(50);
    assert.ok(existsSync(`${out}.ready`), "the child did not start");
    assert.deepEqual(signals.map((s) => installed[s]?.length), [1, 1, 1], "one handler per signal while the child runs");
    // Only zks's own handler is called: no real signal reaches the test process.
    for (const listener of installed[signal] as Function[]) listener(signal);
    const res = await running;
    assert.equal(res.exitCode, 42, `${signal}: ${res.stdout}`);
    assert.equal(readFileSync(`${out}.sig`, "utf8").trim(), signal.slice(3));
    assert.deepEqual(signals.map((s) => process.listenerCount(s)), before, "every handler is removed after the exit");
    h.deps.spawnInherited = spawnInherited;
  }
});

test("S3/S4: anchor and mirror run after the child exits; their failure keeps the exit code and only writes stderr", async () => {
  const { h, child, out } = setup();
  let exitedFirst: boolean | null = null;
  let childExited = false;
  const spawnInherited = h.deps.spawnInherited;
  h.deps.spawnInherited = (path, args, options) => {
    const spawned = spawnInherited(path, args, options);
    void spawned.exited.then(() => (childExited = true));
    return spawned;
  };
  h.deps.mirror = {
    async sync() {
      exitedFirst = childExited;
      throw new Error(`mirror down ${CANARY}`);
    },
  };
  const { out: res, written, stderr } = await runCaptured(["run", "--only", "DATABASE_URL", "--", child, out, "7"], h.deps);
  assert.equal(res.exitCode, 7, res.stdout);
  assert.equal(res.stdout, "");
  assert.equal(exitedFirst, true, "the mirror ran before the child exited");
  assert.equal(stderr, "zks: audit anchor/mirror: mirror down [REDACTED]\n");
  assert.ok(!written.includes(CANARY));
  assert.equal((await auditRecords(h))[0]?.result, "applied");
});

test("S2: a spawn that throws synchronously is run_failed and audited failed", async () => {
  const { h, child, out } = setup();
  h.deps.spawnInherited = () => {
    throw new Error(`spawn EINVAL ${CANARY}`);
  };
  const res = await run(["run", "--only", "DATABASE_URL,LOG_LEVEL", "--", child, out], h.deps);
  assert.equal(res.exitCode, 1, res.stdout);
  const body = parse(res.stdout);
  assert.equal(body.error.code, "run_failed");
  assert.ok(!res.stdout.includes(CANARY), res.stdout);
  assert.deepEqual((await auditRecords(h)).map((r) => `${r.variableName}:${r.result}:${r.errorCode}`).sort(), [
    "DATABASE_URL:failed:run_failed",
    "LOG_LEVEL:failed:run_failed",
  ]);
});

test("S3: zks exits with the child's exit code, and 128+signal when it is killed", async () => {
  const { h, child, out } = setup();
  assert.equal((await run(["run", "--only", "LOG_LEVEL", "--", child, out, "7"], h.deps)).exitCode, 7);
  const killed = await run(["run", "--only", "LOG_LEVEL", "--", child, out, "TERM"], h.deps);
  assert.equal(killed.exitCode, 128 + 15, killed.stdout);
  assert.equal(killed.stdout, "");
});

test("S3: a bare name is found in <cwd>/node_modules/.bin and a relative path against cwd", async () => {
  const { h, out } = setup();
  const bin = writeChild(join(h.dir, "node_modules", ".bin", "fake-tool"));
  assert.equal((await run(["run", "--only", "LOG_LEVEL", "--", "fake-tool", out], h.deps)).exitCode, 0);
  assert.ok((h.human.approvals[0] as string[]).includes(`Command: ${bin}`));
  assert.equal((await run(["run", "--only", "LOG_LEVEL", "--", "./bin/child.sh", out], h.deps)).exitCode, 0);
  assert.ok((h.human.approvals[1] as string[]).includes(`Command: ${join(h.dir, "bin", "child.sh")}`));
});

test("S3: command_not_found before any dialog, source or audit", async () => {
  const { h, out, sourceCalls } = setup();
  writeFileSync(join(h.dir, "not-exec.sh"), "#!/bin/sh\n");
  for (const command of ["zks-no-such-command-xyz", "./missing.sh", "./bin", "./not-exec.sh"]) {
    const res = await run(["run", "--", command, out], h.deps);
    assert.equal(res.exitCode, 1, `${command}: ${res.stdout}`);
    assert.equal(parse(res.stdout).error.code, "command_not_found");
  }
  assert.equal(h.human.approvals.length, 0);
  assert.deepEqual(sourceCalls, []);
  assert.deepEqual(await auditRecords(h), []);
});

test("S1/S5: usage errors: missing --, empty command, extra argument, --target", async () => {
  const { h, child, out } = setup();
  const usage = "usage: zks run [--policy FILE] [--only A,B] [--agent LABEL] -- <command> [args...]";
  for (const argv of [["run"], ["run", child], ["run", "--"], ["run", "--only", "LOG_LEVEL"]]) {
    const res = await run(argv, h.deps);
    assert.equal(res.exitCode, 2, argv.join(" "));
    assert.deepEqual(parse(res.stdout).error, { code: "usage", message: usage });
  }
  const extra = await run(["run", "extra", "--", child, out], h.deps);
  assert.equal(extra.exitCode, 2);
  assert.equal(parse(extra.stdout).error.message, "unexpected argument");
  const target = await run(["run", "--target", "v1", "--", child, out], h.deps);
  assert.equal(target.exitCode, 2);
  assert.equal(parse(target.stdout).error.message, "option --target is not valid for run");
  // Options after -- belong to the command.
  assert.equal((await run(["run", "--only", "LOG_LEVEL", "--", child, out, "0", "--target", "--value"], h.deps)).exitCode, 0);
  assert.equal(h.human.approvals.length, 1);
});

test("S1: an unknown --only name is a usage error naming it; nothing is resolved or asked", async () => {
  const { h, child, out, sourceCalls } = setup();
  const res = await run(["run", "--only", "DATABASE_URL,NOPE", "--", child, out], h.deps);
  assert.equal(res.exitCode, 2, res.stdout);
  assert.deepEqual(parse(res.stdout).error, { code: "usage", message: '--only: a name is not a variable of the policy; see `zks plan`' });
  assert.equal(h.human.approvals.length, 0);
  assert.deepEqual(sourceCalls, []);
  assert.ok(!existsSync(out));
});

test("S2: a source that fails after approval runs nothing and is audited failed", async () => {
  const { h, child, out } = setup({ keychain: { "app/db": CANARY } });
  const res = await run(["run", "--only", "DATABASE_URL,STRIPE_SECRET_KEY", "--", child, out], h.deps);
  assert.equal(res.exitCode, 1, res.stdout);
  assert.equal(parse(res.stdout).error.code, "source_missing");
  assert.ok(!existsSync(out));
  assert.ok(!res.stdout.includes(CANARY));
  const records = await auditRecords(h);
  assert.deepEqual(records.map((r) => `${r.variableName}:${r.result}:${r.errorCode}`).sort(), [
    "DATABASE_URL:failed:not_run",
    "STRIPE_SECRET_KEY:failed:source_missing",
  ]);
});

test("S4: inventory skips run records", async () => {
  const { h, child, out } = setup();
  assert.equal((await run(["run", "--only", "LOG_LEVEL", "--", child, out], h.deps)).exitCode, 0);
  const entries = parse((await run(["inventory"], h.deps)).stdout).entries as Record<string, any>[];
  assert.ok(entries.every((e) => e.provider !== "run" && e.status === "never_written"));
});

test("S6: help lists zks run, the generated-variable rule and the argument limit", () => {
  assert.match(HELP_TEXT, /zks run \[--policy FILE\] \[--only A,B\] \[--agent LABEL\] -- <command> \[args\.\.\.\]/);
  assert.match(HELP_TEXT, /generated variables are skipped unless named/);
  assert.match(HELP_TEXT, /arguments_too_long/);
});

test("PRESERVE: -- is still an unknown option for other commands", async () => {
  const h = harness({ policy });
  const res = await run(["apply", "--", "x"], h.deps);
  assert.equal(res.exitCode, 2);
  assert.equal(parse(res.stdout).error.message, "unknown option --");
});

test("PRESERVE: the dialog replaces every character outside the allowed letters, so this script stays ASCII", async () => {
  assert.equal(sanitizeLine("a\nb‮c…"), "a?b?c?");
  const exec = fakeExec(() => ({ stdout: Buffer.from("approve\n") }));
  assert.equal(await createMacDialogs(exec.exec, "darwin").approve("t", ["args …"]), true);
  const script = exec.calls[0]?.input as string;
  assert.ok(script.includes("args ?"), script);
  assert.ok(/^[\x00-\x7F]*$/.test(script), script);
});

// Timed approval of one exact command (zks 3.5.0).

/** Appends one line per start to started.log of its HOME, outside the folder it runs in; the values never leave its environment. */
const COUNTING_TOOL = "#!/bin/sh\necho started >> \"$HOME/started.log\"\n";
const ARGS = ["deploy.js", "--config=conf.json", "--define=mode=mode.json", "inner", "one", "two"];
const TIMED_ONLY = "SITE_URL,LOG_LEVEL";
const timedPolicy = {
  version: 1,
  project: "acme",
  targets: { v1: { provider: "vercel", projectId: "prj_1", environments: ["production"] }, dev: { provider: "dotenv", path: ".env.local" } },
  variables: {
    SITE_URL: { sensitive: true, source: { kind: "template", template: "https://${DB_KEY}@host" }, targets: ["v1", "dev"] },
    DB_KEY: { sensitive: true, source: { kind: "keychain", service: "app", account: "db" }, targets: ["v1"] },
    LOG_LEVEL: { sensitive: false, value: "info", targets: ["v1"] },
    CLIP: { sensitive: true, source: { kind: "clipboard" }, targets: ["v1"] },
    CLIP_URL: { sensitive: true, source: { kind: "template", template: "https://${CLIP}@host" }, targets: ["v1"] },
  },
};

function executable(path: string, content = COUNTING_TOOL): string {
  mkdirSync(join(path, ".."), { recursive: true });
  writeFileSync(path, content);
  chmodSync(path, 0o755);
  return path;
}

function fillFolder(dir: string): void {
  executable(join(dir, "tools", "inner-1"), "#!/bin/sh\n");
  executable(join(dir, "tools", "inner-2"), "#!/bin/sh\n");
  mkdirSync(join(dir, "node_modules", ".bin"), { recursive: true });
  symlinkSync(join(dir, "tools", "inner-1"), join(dir, "node_modules", ".bin", "inner"));
  for (const file of ["deploy.js", "conf.json", "mode.json", "package.json"]) writeFileSync(join(dir, file), "{}");
}

function timedSetup(decision: TrustDecision, lang: Lang = "en") {
  const h = harness({
    policy: timedPolicy,
    keychain: { "app/db": CANARY, "app/other": STRIPE },
    lang,
    exec: (call) => (call.command === "/usr/bin/pbpaste" ? { stdout: Buffer.from("copied-value-123") } : {}),
  });
  h.deps.spawnInherited = createSpawnInherited({ home: h.deps.home, user: "tester" });
  fillFolder(h.dir);
  executable(join(h.dir, "tools", "tool-1"));
  executable(join(h.dir, "tools", "tool-2"));
  const tool = join(h.dir, "tool");
  symlinkSync(join(h.dir, "tools", "tool-1"), tool);
  const reads: string[] = [];
  const get = h.deps.keychain.get.bind(h.deps.keychain);
  h.deps.keychain = {
    ...h.deps.keychain,
    get: async (service, account) => {
      if (service === "app") reads.push(account);
      return get(service, account);
    },
  };
  /** What the human answers from now on; `during` runs while the dialog is open. */
  const answer = (next: TrustDecision, during: () => void | Promise<void> = () => undefined) => {
    const channel = h.human.human;
    h.deps.human = {
      ...channel,
      async approve(title, lines) {
        await channel.approve(title, lines);
        await during();
        return next !== "deny";
      },
      async approveWithTrust(title, lines, remember) {
        await channel.approveWithTrust(title, lines, remember);
        await during();
        return next;
      },
    };
  };
  answer(decision);
  const go = (args = ARGS, only = TIMED_ONLY, command = tool) => run(["run", "--only", only, "--", command, ...args], h.deps);
  const log = join(h.deps.home, "started.log");
  const starts = () => (existsSync(log) ? readFileSync(log, "utf8").split("\n").length - 1 : 0);
  const at = (time: string) => (h.deps.now = () => new Date(`2026-11-04T${time}.000Z`));
  const setPolicy = (change: (p: any) => void) => {
    const next = structuredClone(timedPolicy);
    change(next);
    h.files.set(join(h.deps.cwd, "zks.policy.json"), JSON.stringify(next));
  };
  return { h, tool, reads, answer, go, starts, at, setPolicy };
}

test("D1/D5: a command remembered for a time opens no dialog until it ends, then asks again", async () => {
  for (const [decision, lastInside, end, expiresAt] of [
    ["15m", "12:14:59", "12:15:00", "2026-11-04T12:15:00.000Z"],
    ["1h", "12:59:59", "13:00:00", "2026-11-04T13:00:00.000Z"],
  ] as const) {
    const t = timedSetup(decision);
    const first = await t.go();
    assert.deepEqual([first.exitCode, first.stdout], [0, ""]);
    assert.equal(t.h.trust!.destinations.length, 1);
    const entry = t.h.trust!.destinations[0]!;
    assert.match(entry.key, /^run:[0-9a-f]{64}:[0-9a-f]{64}:\//);
    assert.ok(entry.key.endsWith(`:${t.tool}`), entry.key);
    assert.deepEqual([entry.addedAt, entry.addedBy, entry.expiresAt], ["2026-11-04T12:00:00.000Z", "pi:test-session", expiresAt]);

    t.at(lastInside);
    const before = structuredClone(t.h.trust);
    const inside = await runCaptured(["run", "--only", TIMED_ONLY, "--", t.tool, ...ARGS], t.h.deps);
    assert.deepEqual([inside.out.exitCode, inside.out.stdout, inside.stderr], [0, "", ""]);
    assert.equal(t.h.human.dialogs.length, 1, "no dialog inside the window");
    assert.deepEqual(t.h.trust, before, "using it does not extend the time");

    t.at(end);
    assert.equal((await t.go()).exitCode, 0);
    assert.equal(t.h.human.dialogs.length, 2, "asked again at the end of the time");
    assert.equal(t.starts(), 3);
    assert.equal(t.h.trust!.destinations.length, 1, "the ended entry is replaced");

    const records = await auditRecords(t.h);
    assert.deepEqual(records.map((r) => `${r.variableName}:${r.result}:${r.approval}`), [
      "LOG_LEVEL:applied:dialog", "SITE_URL:applied:dialog",
      "LOG_LEVEL:applied:trusted", "SITE_URL:applied:trusted",
      "LOG_LEVEL:applied:dialog", "SITE_URL:applied:dialog",
    ]);
    const bytes = JSON.stringify(t.h.trust) + (await auditBytes(t.h.auditDb));
    for (const hidden of [CANARY, "conf.json"]) assert.ok(!bytes.includes(hidden), `${hidden} is stored`);
  }
});

type Timed = ReturnType<typeof timedSetup>;
const relink = (link: string, target: string) => {
  rmSync(link);
  symlinkSync(target, link);
};
/** One component changed on its own; returns how the command is run afterwards. */
const CHANGES: Array<[string, (t: Timed) => { args?: string[]; only?: string; command?: string } | void]> = [
  ["an argument", () => ({ args: [...ARGS.slice(0, -1), "three"] })],
  ["one more argument", () => ({ args: [...ARGS, "three"] })],
  ["the order of the arguments", () => ({ args: [...ARGS.slice(0, -2), "two", "one"] })],
  ["two arguments joined in one", () => ({ args: [...ARGS.slice(0, -2), "one two"] })],
  [
    "the folder",
    (t) => {
      t.h.deps.cwd = tempDir();
      fillFolder(t.h.deps.cwd);
      t.setPolicy(() => undefined);
    },
  ],
  ["fewer variables", () => ({ only: "SITE_URL" })],
  ["a dependency that is now handed over too", () => ({ only: `${TIMED_ONLY},DB_KEY` })],
  ["the project", (t) => t.setPolicy((p) => (p.project = "other"))],
  ["a source", (t) => t.setPolicy((p) => (p.variables.SITE_URL.source.template = "https://${DB_KEY}@evil"))],
  ["the source of a dependency", (t) => t.setPolicy((p) => (p.variables.DB_KEY.source.account = "other"))],
  ["a fixed value", (t) => t.setPolicy((p) => (p.variables.LOG_LEVEL.value = "debug"))],
  ["the executable path", (t) => ({ command: join(t.h.dir, "tools", "tool-1") })],
  ["the executable content", (t) => writeFileSync(join(t.h.dir, "tools", "tool-1"), `${COUNTING_TOOL}# changed\n`)],
  ["the executable symlink, to equal content", (t) => relink(t.tool, join(t.h.dir, "tools", "tool-2"))],
  ["the content of a script argument", (t) => writeFileSync(join(t.h.dir, "deploy.js"), "changed")],
  ["the content of a --name=file argument", (t) => writeFileSync(join(t.h.dir, "conf.json"), "changed")],
  ["the content of a --name=key=file argument", (t) => writeFileSync(join(t.h.dir, "mode.json"), "changed")],
  ["the content of an inner tool", (t) => writeFileSync(join(t.h.dir, "tools", "inner-1"), "#!/bin/sh\n# changed\n")],
  ["the symlink of an inner tool, to equal content", (t) => relink(join(t.h.dir, "node_modules", ".bin", "inner"), join(t.h.dir, "tools", "inner-2"))],
  ["package.json", (t) => writeFileSync(join(t.h.dir, "package.json"), "changed")],
  ["package.json removed", (t) => rmSync(join(t.h.dir, "package.json"))],
  ["a file that now exists with the name of an argument", (t) => writeFileSync(join(t.h.dir, "one"), "")],
];

for (const [what, change] of CHANGES) {
  test(`D1/D2: a remembered command asks again after changing ${what}; a denial starts nothing and reads nothing`, async () => {
    const t = timedSetup("1h");
    await t.go();
    assert.equal((await t.go()).exitCode, 0);
    assert.deepEqual([t.h.human.dialogs.length, t.starts(), t.reads.length], [1, 2, 2], "remembered");
    const next = change(t) || {};
    t.answer("deny");
    const trust = structuredClone(t.h.trust);

    const res = await t.go(next.args, next.only, next.command);

    assert.equal(res.exitCode, 3, res.stdout);
    assert.deepEqual([parse(res.stdout).error.code, parse(res.stdout).approval], ["not_approved", "dialog"]);
    assert.equal(t.h.human.dialogs.length, 2);
    assert.deepEqual([t.starts(), t.reads.length], [2, 2]);
    assert.deepEqual(t.h.trust, trust);
    const last = (await auditRecords(t.h))[0]!;
    assert.deepEqual([last.result, last.errorCode, last.approval], ["denied", "not_approved", "dialog"]);
  });
}

test("D3: only once, 15 minutes and 1 hour approve a run; always, 8 hours and anything else deny it", async () => {
  for (const token of ["always", "8h", "deny", "2h", "toString"]) {
    const t = timedSetup(token as TrustDecision);
    const res = await t.go();
    assert.equal(res.exitCode, 3, token);
    assert.equal(parse(res.stdout).error.code, "not_approved");
    assert.deepEqual([t.starts(), t.reads.length, t.h.trust], [0, 0, null], token);
    assert.ok((await auditRecords(t.h)).every((r) => r.result === "denied" && r.approval === "dialog"));
  }
});

test("D3: the run dialog says what Remember... covers and what it does not, in both languages", async () => {
  for (const [lang, covers, limit] of [
    ["en", /only while the command, its values and every file of its project folder stay the same/, /Files it uses from other folders can change without asking/],
    ["es", /solo mientras el comando, sus valores y todos los archivos de la carpeta del proyecto sigan iguales/, /Los archivos que use de otras carpetas pueden cambiar sin preguntar/],
  ] as const) {
    const t = timedSetup("deny", lang);
    await t.go();
    const dialog = t.h.human.dialogs[0]!;
    assertPlainDialog(dialog, lang, [CANARY]);
    assert.deepEqual([dialog.kind, dialog.remember], ["approveWithTrust", "command"]);
    const text = dialog.lines.at(-1)!;
    assert.match(text, covers);
    assert.match(text, limit);
    assert.doesNotMatch(text, /every time|cada vez/);
  }
});

test("D4: a run that reads the clipboard, directly or through a dependency, is never remembered", async () => {
  for (const only of ["CLIP", "CLIP_URL", "LOG_LEVEL,CLIP_URL"]) {
    const t = timedSetup("1h");
    for (let i = 1; i <= 2; i++) {
      assert.equal((await t.go(ARGS, only)).exitCode, 0);
      assert.equal(t.h.human.dialogs.length, i, only);
      assert.equal(t.h.human.dialogs.at(-1)!.kind, "approve", only);
    }
    assert.match(t.h.human.dialogs[0]!.lines.at(-1)!, /zks asks every time/);
    assert.equal(t.h.trust, null);
    assert.ok((await auditRecords(t.h)).every((r) => r.approval === "dialog"));
  }
});

test("D2: a file that cannot be read makes the command not rememberable, and it still runs once approved", async () => {
  const t = timedSetup("1h");
  await t.go();
  chmodSync(join(t.h.dir, "conf.json"), 0o000);
  const res = await t.go();
  assert.equal(res.exitCode, 0, res.stdout);
  assert.deepEqual(t.h.human.dialogs.map((d) => d.kind), ["approveWithTrust", "approve"]);
  assert.equal(t.starts(), 2);
});

test("D2: a named pipe or a folder given as an argument, alone or after =, makes the command not rememberable", async () => {
  for (const make of [(path: string) => void spawnSync("/usr/bin/mkfifo", [path]), (path: string) => mkdirSync(path)]) {
    for (const args of [["job"], ["--file=job"]]) {
      const t = timedSetup("1h");
      make(join(t.h.dir, "job"));
      assert.ok(existsSync(join(t.h.dir, "job")));
      for (let i = 0; i < 2; i++) assert.equal((await t.go(args)).exitCode, 0);
      assert.deepEqual(t.h.human.dialogs.map((d) => d.kind), ["approve", "approve"], args[0]);
      assert.equal(t.h.trust, null);
    }
  }
});

test("D2: an empty argument or an empty value names no file, so the command is still rememberable", async () => {
  const t = timedSetup("1h");
  for (let i = 0; i < 2; i++) assert.equal((await t.go(["", "--name="])).exitCode, 0);
  assert.deepEqual(t.h.human.dialogs.map((d) => d.kind), ["approveWithTrust"]);
});

test("D2: a script named without its extension is pinned: node loads deploy.js for deploy", async () => {
  const t = timedSetup("1h");
  await t.go(["deploy"]);
  t.answer("deny");
  writeFileSync(join(t.h.dir, "deploy.js"), "swapped");
  assert.equal((await t.go(["deploy"])).exitCode, 3);
  assert.equal(t.starts(), 1);
});

test("D2: the interpreter a script names is pinned, so one planted in node_modules/.bin asks again", async () => {
  for (const line of ["#!/usr/bin/env sh", "#!/usr/bin/env -S sh -e"]) {
    const t = timedSetup("1h");
    const script = join(t.h.dir, "job.sh");
    writeFileSync(script, `${line}\nexit 0\n`);
    chmodSync(script, 0o755);
    for (let i = 0; i < 2; i++) assert.equal((await t.go([], TIMED_ONLY, script)).exitCode, 0);
    assert.equal(t.h.human.approvals.length, 1);
    t.answer("deny");
    mkdirSync(join(t.h.dir, "node_modules", ".bin"), { recursive: true });
    const planted = join(t.h.dir, "node_modules", ".bin", "sh");
    writeFileSync(planted, "#!/bin/sh\nexit 0\n");
    chmodSync(planted, 0o755);
    assert.equal((await t.go([], TIMED_ONLY, script)).exitCode, 3, line);
  }
});

test("D2: a very long word or a lone dot does not break the run", async () => {
  const t = timedSetup("once");
  assert.equal((await t.go(["x".repeat(290), "."])).exitCode, 0);
});

test("D2: an argument that names the command's own input does not consume it", () => {
  const dir = tempDir();
  writeFileSync(join(dir, "input.sql"), "select 1;");
  const script =
    `const { pinCommandFiles } = await import(${JSON.stringify(new URL("../src/platform/tools.ts", import.meta.url).href)});` +
    `await pinCommandFiles("/bin/sh", ["/dev/stdin", "--file=/dev/fd/0"], ${JSON.stringify(dir)}, "/bin");` +
    `process.stdout.write((await import("node:fs")).readFileSync(0, "utf8"));`;
  const input = openSync(join(dir, "input.sql"), "r");
  const res = spawnSync(process.execPath, ["--disable-warning=ExperimentalWarning", "--input-type=module", "-e", script], { stdio: [input, "pipe", "pipe"], encoding: "utf8" });
  closeSync(input);
  assert.equal(res.status, 0, res.stderr);
  assert.equal(res.stdout, "select 1;");
});

test("D5: a remembered run that fails is audited trusted", async () => {
  const t = timedSetup("1h");
  await t.go();
  t.h.keychain.store.delete("app/db");
  const res = await t.go();
  assert.equal(res.exitCode, 1);
  assert.deepEqual([parse(res.stdout).error.code, parse(res.stdout).approval], ["source_missing", "trusted"]);
  assert.equal(t.h.human.dialogs.length, 1);
  assert.equal(t.starts(), 1);
  assert.deepEqual((await auditRecords(t.h)).slice(0, 2).map((r) => `${r.result}:${r.approval}`), ["failed:trusted", "failed:trusted"]);
});

test("D6: a file changed while the dialog is open runs nothing, reads nothing and remembers nothing", async () => {
  for (const decision of ["once", "1h"] as const) {
    const t = timedSetup(decision);
    t.answer(decision, () => writeFileSync(join(t.h.dir, "deploy.js"), "swapped"));
    const res = await t.go();
    assert.equal(res.exitCode, 1, res.stdout);
    const body = parse(res.stdout);
    assert.deepEqual([body.error.code, body.approval], ["command_changed", "dialog"]);
    assert.deepEqual([t.starts(), t.reads.length, t.h.trust], [0, 0, null]);
    assert.deepEqual((await auditRecords(t.h)).map((r) => `${r.variableName}:${r.result}:${r.errorCode}:${r.approval}`).sort(), [
      "LOG_LEVEL:failed:command_changed:dialog", "SITE_URL:failed:command_changed:dialog",
    ]);
  }
});

test("D6: a file changed while the values are read runs nothing, asked or remembered", async () => {
  for (const remembered of [false, true]) {
    const t = timedSetup(remembered ? "1h" : "once");
    if (remembered) await t.go();
    const get = t.h.deps.keychain.get.bind(t.h.deps.keychain);
    t.h.deps.keychain = {
      ...t.h.deps.keychain,
      get: async (service, account) => {
        if (service === "app") writeFileSync(join(t.h.dir, "tools", "tool-1"), `${COUNTING_TOOL}# swapped\n`);
        return get(service, account);
      },
    };
    const res = await t.go();
    assert.equal(res.exitCode, 1, res.stdout);
    assert.deepEqual([parse(res.stdout).error.code, parse(res.stdout).approval], ["command_changed", remembered ? "trusted" : "dialog"]);
    assert.equal(t.starts(), remembered ? 1 : 0);
    assert.ok(!res.stdout.includes(CANARY));
    const last = (await auditRecords(t.h))[0]!;
    assert.deepEqual([last.result, last.errorCode, last.approval], ["failed", "command_changed", remembered ? "trusted" : "dialog"]);
  }
});

const FILE_CHANGES = CHANGES.filter(([what]) => /content|symlink|package\.json|now exists/.test(what));
test("D6: every file a command names is still checked when it is approved once", async () => {
  assert.equal(FILE_CHANGES.length, 10);
  for (const [what, change] of FILE_CHANGES) {
    const t = timedSetup("once");
    t.answer("once", () => void change(t));
    assert.equal(parse((await t.go()).stdout).error?.code, "command_changed", what);
    assert.equal(t.starts(), 0, what);
  }
});

// B1-B3 (zks 3.6.2): a remembered command covers its folder.

/** A repository whose app/ folder is where the command runs; ["one"] names no file, so only the folder can tell a change. */
function folderSetup(decision: TrustDecision = "1h") {
  const t = timedSetup(decision);
  const app = join(t.h.dir, "app");
  mkdirSync(join(t.h.dir, ".git"));
  writeFileSync(join(t.h.dir, ".git", "HEAD"), "ref: refs/heads/main");
  fillFolder(app);
  for (const file of ["lib.js", "other.js", "node_modules/dep.js", "../shared.js"]) {
    writeFileSync(join(app, file), "good");
    // Whole seconds, so that a test can put the exact time back.
    utimesSync(join(app, file), 1_700_000_000, 1_700_000_000);
  }
  symlinkSync("lib.js", join(app, "link.js"));
  t.h.deps.cwd = app;
  t.setPolicy(() => undefined);
  /** Whether a folder was walked since the last question: a walk reads the limit once per entry. */
  let reads = 0;
  t.h.deps.stampLimits = { get entries() { return reads++, 300_000; }, ms: 10_000 };
  return { ...t, app, go: (args = ["one"]) => t.go(args), walked: () => [reads > 0, (reads = 0)][0] };
}
const swapAndPutBack = (path: string) => {
  writeFileSync(path, "evil");
  writeFileSync(path, "good");
  utimesSync(path, 1_700_000_000, 1_700_000_000);
};
const FOLDER_CHANGES: Array<[string, (app: string) => void]> = [
  ["an imported module", (app) => writeFileSync(join(app, "lib.js"), "evil")],
  ["a file in node_modules", (app) => writeFileSync(join(app, "node_modules", "dep.js"), "evil")],
  ["a new file", (app) => writeFileSync(join(app, "tools", "new.js"), "")],
  ["a new empty folder", (app) => mkdirSync(join(app, "tools", "new"))],
  ["a removed file", (app) => rmSync(join(app, "other.js"))],
  ["a link that points to another file", (app) => relink(join(app, "link.js"), "other.js")],
  ["a file swapped and put back with its time restored", (app) => swapAndPutBack(join(app, "lib.js"))],
  ["a file of the repository above the folder", (app) => writeFileSync(join(app, "..", "shared.js"), "evil")],
];
for (const [what, change] of FOLDER_CHANGES) {
  test(`B1: a remembered command asks again after ${what}`, async () => {
    const t = folderSetup();
    for (let i = 0; i < 2; i++) assert.equal((await t.go()).exitCode, 0);
    assert.deepEqual([t.h.human.dialogs.length, t.starts()], [1, 2], "remembered");
    change(t.app);
    t.answer("deny");
    const res = await t.go();
    assert.equal(res.exitCode, 3, res.stdout);
    assert.deepEqual([parse(res.stdout).error.code, parse(res.stdout).approval], ["not_approved", "dialog"]);
    assert.deepEqual([t.h.human.dialogs.length, t.starts(), t.reads.length], [2, 2, 2]);
  });
}

test("B1: changes in .git do not ask again", async () => {
  const t = folderSetup();
  await t.go();
  writeFileSync(join(t.h.dir, ".git", "HEAD"), "ref: refs/heads/other");
  writeFileSync(join(t.h.dir, ".git", "index"), "new");
  assert.equal((await t.go()).exitCode, 0);
  assert.deepEqual([t.h.human.dialogs.length, t.starts()], [1, 2]);
});

test("B1: a file outside the folder that is given as an argument asks again when it was swapped and put back", async () => {
  const t = folderSetup();
  const outside = join(tempDir(), "outside.js");
  writeFileSync(outside, "good");
  utimesSync(outside, 1_700_000_000, 1_700_000_000);
  for (let i = 0; i < 2; i++) await t.go([outside]);
  assert.equal(t.h.human.dialogs.length, 1);
  swapAndPutBack(outside);
  await t.go([outside]);
  assert.equal(t.h.human.dialogs.length, 2);
});

test("B1: a file of the folder swapped while the values are read stops a remembered run", async () => {
  const t = folderSetup();
  await t.go();
  const get = t.h.deps.keychain.get;
  t.h.deps.keychain = {
    ...t.h.deps.keychain,
    get: async (service, account) => {
      if (service === "app") swapAndPutBack(join(t.app, "lib.js"));
      return get(service, account);
    },
  };
  const res = await t.go();
  assert.deepEqual([res.exitCode, parse(res.stdout).error.code, parse(res.stdout).approval], [1, "command_changed", "trusted"]);
  assert.equal(t.starts(), 1);
});

test("B2: a remembered command that changes its own folder asks again", async () => {
  const t = folderSetup();
  const writer = executable(join(t.h.dir, "writer"), "#!/bin/sh\necho x >> build.log\n");
  for (let i = 1; i <= 2; i++) {
    assert.equal((await run(["run", "--only", TIMED_ONLY, "--", writer], t.h.deps)).exitCode, 0);
    assert.equal(t.h.human.dialogs.length, i);
  }
});

test("B2: a folder with too many entries, too slow to check or unreadable is not remembered; the approved run still starts", async () => {
  const line = 'zks: {"trustError":"the command was not remembered: its folder is too large, too slow or not readable to check; this run was still approved"}\n';
  for (const limits of [{ entries: 5, ms: 10_000 }, { entries: 300_000, ms: 0 }, null]) {
    const t = folderSetup();
    if (limits) t.h.deps.stampLimits = limits;
    else chmodSync(join(t.app, "tools"), 0o000);
    const argv = ["run", "--only", TIMED_ONLY, "--", t.tool, "one"];
    for (let i = 1; i <= 2; i++) {
      const res = await runCaptured(argv, t.h.deps);
      assert.deepEqual([res.out.exitCode, res.out.stdout, res.stderr], [0, "", line]);
      assert.deepEqual([t.h.human.dialogs.length, t.starts(), t.h.trust], [i, i, null]);
    }
    chmodSync(join(t.app, "tools"), 0o700);
  }
  // Remembered first, over a limit later: it asks, it is never checked in part.
  const t = folderSetup();
  await t.go();
  t.h.deps.stampLimits = { entries: 5, ms: 10_000 };
  await t.go();
  assert.equal(t.h.human.dialogs.length, 2);
});

test("B2: a run approved once walks no folder unless this exact command is remembered", async () => {
  const t = folderSetup("1h");
  const script = join(tempDir(), "script.js");
  writeFileSync(script, "good");
  for (let i = 0; i < 2; i++) {
    assert.equal((await t.go([script])).exitCode, 0);
    assert.equal(t.walked(), true);
  }
  assert.equal(t.h.human.dialogs.length, 1);
  t.answer("once");
  assert.equal((await t.go([script, "more"])).exitCode, 0);
  assert.equal(t.walked(), false, "other arguments of the same program");
  assert.equal((await run(["run", "--only", "LOG_LEVEL", "--", t.tool, script], t.h.deps)).exitCode, 0);
  assert.equal(t.walked(), false, "other variables");
  writeFileSync(script, "changed");
  assert.equal((await t.go([script])).exitCode, 0);
  assert.equal(t.walked(), false, "a named file with other content");
  assert.equal(t.h.human.dialogs.length, 4);
});

test("B2: a command remembered by an older zks is listed as a command, asks again without a walk and can be removed", async () => {
  const t = folderSetup("1h");
  await t.go();
  const entry = t.h.trust!.destinations[0]!;
  // The same command digest and no folder: what 3.5.0 saved.
  const old = { ...entry, key: entry.key.replace(/^(run:[0-9a-f]{64}):[0-9a-f]{64}:/, "$1:") };
  assert.notEqual(old.key, entry.key);
  await saveTrust({ keychain: t.h.deps.keychain, readTrust: t.h.deps.readTrust, writeTrust: t.h.deps.writeTrust }, [old]);
  t.walked();
  t.answer("once");
  assert.equal((await t.go()).exitCode, 0);
  assert.deepEqual([t.h.human.dialogs.length, t.walked()], [2, false]);
  const [listed] = parse((await run(["trust", "list"], t.h.deps)).stdout).destinations;
  assert.equal(listed.description, `command ${t.tool}, saved by an older zks: it matches no run any more, so the command asks again`);
  assert.equal("values" in listed, false, "it is not a place");
  assert.equal((await run(["trust", "remove", old.key], t.h.deps)).exitCode, 0);
  assert.deepEqual(t.h.trust!.destinations, []);
});

/** Runs `during` once the values of the next run are read. */
function duringRead(t: { h: ReturnType<typeof harness> }, during: () => void) {
  const get = t.h.deps.keychain.get;
  t.h.deps.keychain = { ...t.h.deps.keychain, get: async (service, account) => (service === "app" && during(), get(service, account)) };
}

test("B2: a remembered run whose folder cannot be checked again before the start runs nothing and does not call it a change", async () => {
  const t = folderSetup("1h");
  await t.go();
  duringRead(t, () => (t.h.deps.stampLimits = { entries: 300_000, ms: 0 }));
  const res = await t.go();
  assert.equal(res.exitCode, 1);
  const { error, approval } = parse(res.stdout);
  assert.deepEqual([error.code, approval], ["folder_unchecked", "trusted"]);
  assert.match(error.message, /could not be checked again.*nothing was run/);
  assert.equal(t.starts(), 1);
  assert.deepEqual((await auditRecords(t.h)).slice(0, 2).map((r) => `${r.result}:${r.errorCode}:${r.approval}`), Array(2).fill("failed:folder_unchecked:trusted"));
});

test("B2: the check right before the start has three times the time of the first one", async (c) => {
  for (const [factor, exitCode] of [[2, 0], [4, 1]] as const) {
    const t = folderSetup("1h");
    t.h.deps.stampLimits = { entries: 300_000, ms: 1000 };
    // A clock that moves only when it is read, so the time of a walk is the number of reads.
    let now = 0, step = 0, reads = 0;
    const clock = c.mock.method(performance, "now", () => (reads++, (now += step)));
    await t.go();
    reads = 0;
    let first = 0;
    duringRead(t, () => ([first, reads] = [reads, 0], (step = (1000 * factor) / first)));
    const res = await t.go();
    clock.mock.restore();
    assert.ok(first > 0);
    assert.equal(res.exitCode, exitCode, `${factor} times: ${res.stdout}`);
  }
});

test("D7: a trust removed while a run or apply dialog is open stays removed", async () => {
  for (const command of ["run", "apply"] as const) {
    const t = timedSetup("1h");
    await t.go(["other"]);
    const removed = t.h.trust!.destinations[0]!.key;
    t.answer("1h", async () => {
      assert.equal((await run(["trust", "remove", removed], t.h.deps)).exitCode, 0);
    });
    if (command === "run") await t.go();
    else await run(["apply", "--only", "LOG_LEVEL"], t.h.deps);
    const keys = t.h.trust!.destinations.map((d) => d.key);
    assert.equal(keys.length, 1, command);
    assert.notEqual(keys[0], removed);
    assert.match(keys[0]!, command === "run" ? /^run:/ : /^vercel:personal$/);
  }
});

test("D7: a trust that cannot be saved or read never blocks the approved run; it is one JSON line on stderr", async () => {
  const t = timedSetup("1h");
  t.h.deps.writeTrust = async () => {
    throw new Error("disk full");
  };
  const argv = ["run", "--only", TIMED_ONLY, "--", t.tool, ...ARGS];
  const line = 'zks: {"trustError":"could not remember the command; this run was still approved"}\n';
  const unsaved = await runCaptured(argv, t.h.deps);
  assert.deepEqual([unsaved.out.exitCode, unsaved.out.stdout, unsaved.stderr], [0, "", line]);
  t.h.deps.readTrust = async () => {
    throw new Error("EACCES");
  };
  const unread = await runCaptured(argv, t.h.deps);
  assert.deepEqual([unread.out.exitCode, unread.out.stdout, unread.stderr], [0, "", line]);
  assert.equal(t.h.human.dialogs.length, 2, "asked both times");
  assert.equal(t.starts(), 2);
});

test("D1: a tampered trust.json remembers no command", async () => {
  const t = timedSetup("15m");
  await t.go();
  t.h.trust!.destinations[0]!.expiresAt = "2099-01-01T00:00:00.000Z";
  await t.go();
  assert.equal(t.h.human.dialogs.length, 2);
});

test("D8: trust list describes the command without its arguments; trust remove ends it", async () => {
  const t = timedSetup("1h");
  await t.go();
  const listed = await run(["trust", "list"], t.h.deps);
  const [entry] = parse(listed.stdout).destinations;
  assert.equal(entry.description, `command ${t.tool}, exact arguments and values, while its project folder stays the same`);
  assert.equal(entry.expired, false);
  for (const arg of ["deploy.js", "conf.json"]) assert.ok(!listed.stdout.includes(arg));
  assert.equal((await run(["trust", "remove", entry.key], t.h.deps)).exitCode, 0);
  await t.go();
  assert.equal(t.h.human.dialogs.length, 2);
});

test("D8: zks dev remembers its command too", async () => {
  const t = timedSetup("1h");
  for (let i = 0; i < 2; i++) assert.equal((await run(["dev", "--", t.tool, ...ARGS], t.h.deps)).exitCode, 0);
  assert.deepEqual([t.h.human.dialogs.length, t.starts()], [1, 2]);
  assert.deepEqual((await auditRecords(t.h)).map((r) => `${r.variableName}:${r.approval}`), ["SITE_URL:trusted", "SITE_URL:dialog"]);
});

test("D9: the MCP server never runs a remembered command", async () => {
  const t = timedSetup("1h");
  writeFileSync(join(t.h.dir, "zks.policy.json"), JSON.stringify(timedPolicy));
  await t.go();
  // The same machine as the MCP server sees it: the same trust.json, Keychain, folder and policy.
  const config = join(t.h.deps.home, ".config", "zks");
  mkdirSync(config, { recursive: true });
  writeFileSync(join(config, "trust.json"), JSON.stringify(t.h.trust));
  const deps = await buildMcpDeps({ home: t.h.deps.home, user: "tester", agentId: "mcp", cwd: t.h.dir }, t.h.deps.keychain);
  deps.now = t.h.deps.now;
  const reads = t.reads.length;
  for (const argv of [["run", "--only", TIMED_ONLY], ["dev"]]) {
    const res = await mcpRun(deps, [...argv, "--", t.tool, ...ARGS]);
    assert.equal(res.exitCode, 3, res.stdout);
    assert.deepEqual([parse(res.stdout).error.code, parse(res.stdout).approval], ["not_approved", "dialog"]);
  }
  assert.deepEqual([t.starts(), t.reads.length], [1, reads]);
  // Outside the MCP server the same files do run it without a dialog.
  deps.human = fakeHuman({ approve: false }).human;
  assert.equal((await mcpRun(deps, ["run", "--only", TIMED_ONLY, "--", t.tool, ...ARGS])).exitCode, 0);
});

test("S4: a remembered run gets no standard input, so a remembered interpreter cannot be fed another program", async () => {
  const { h, child } = setup({ decision: "1h" });
  const out = join(tempDir(), "child-env.txt");
  const inputs: unknown[] = [];
  const spawnInherited = h.deps.spawnInherited;
  h.deps.spawnInherited = (path, args, options) => {
    inputs.push(options.noInput);
    return spawnInherited(path, args, options);
  };
  const argv = ["run", "--only", "LOG_LEVEL", "--", child, out, "0"];
  await run(argv, h.deps);
  rmSync(out); // The command wrote a file it names; put it back as it was approved.
  await run(argv, h.deps);
  assert.equal(h.human.approvals.length, 1);
  assert.deepEqual(inputs, [false, true], "the approved run keeps its input; the one without a dialog has none");
});

test("S4: noInput closes the child's standard input for real; without it the input is inherited", () => {
  for (const [noInput, expected] of [
    [true, ""],
    [false, "echo fed"],
  ] as const) {
    const code =
      `import { createSpawnInherited } from ${JSON.stringify(new URL("../src/platform/exec.ts", import.meta.url).href)};` +
      `await createSpawnInherited({ home: "/", user: "t" })("/bin/cat", [], { cwd: "/", env: {}, noInput: ${noInput} }).exited;`;
    assert.equal(spawnSync(process.execPath, ["--input-type=module", "-e", code], { input: "echo fed", encoding: "utf8" }).stdout, expected);
  }
});
