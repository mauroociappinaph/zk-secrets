import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, lstatSync, readdirSync, realpathSync, renameSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import type { TrustDecision } from "../src/gate/dialog.ts";
import type { Lang } from "../src/gate/messages.ts";
import { buildMcpDeps } from "../src/mcp/deps.ts";
import { zksPaths } from "../src/platform/paths.ts";
import { saveTrust, type TrustedDestination } from "../src/policy/trust.ts";
import { run } from "../src/run.ts";
import { CANARY, TEST_TOOLS, fakeExec, fakeHuman, fakeKeychain, harness, parse, tempDir } from "./helpers.ts";

// A remembered approval covers a place AND the exact values approved there (odd/tasks/zks-3.6.x-hardening.md, A1-A5).

const HMAC = "b".repeat(64);
const NEW_PLACE = "[NEW place]";
const NEW_VALUE = "[NEW value for this place]";
const src = (path: string) => JSON.stringify(new URL(`../src/${path}`, import.meta.url).href);

type Variable = Record<string, unknown>;
const secret = (account: string): Variable => ({ sensitive: true, source: { kind: "keychain", service: "app", account }, targets: ["env"] });
const BASE: Record<string, Variable> = {
  API_KEY: secret("api"),
  DB_PASSWORD: secret("db"),
  DB_HOST: { sensitive: false, value: "db.example.com", targets: ["env"] },
  DATABASE_URL: { sensitive: true, source: { kind: "template", template: "postgres://app:${DB_PASSWORD:url}@${DB_HOST}/app" }, targets: ["env"] },
  SIGN_KEY: { sensitive: true, source: { kind: "generate", format: "ed25519-private-key" }, targets: ["env"] },
  SIGN_PUBLIC: { sensitive: true, source: { kind: "public-key", of: "SIGN_KEY" }, targets: ["env"] },
};

/** The real trust.json, lock and dotenv file of temporary folders; only the Keychain, the programs and the human are fakes. */
async function setup(variables: Record<string, Variable> = BASE, lang: Lang = "en") {
  const home = realpathSync(tempDir());
  const cwd = realpathSync(tempDir());
  const paths = zksPaths(home);
  const envFile = join(cwd, ".env.local");
  const keychain = fakeKeychain({ "zks/trust-hmac": HMAC, "app/api": CANARY, "app/db": "db-pass", "app/other": "other-secret" });
  const reads: string[] = [];
  const get = keychain.keychain.get;
  keychain.keychain.get = async (service, account) => {
    if (service !== "zks") reads.push(`${service}/${account}`);
    return get(service, account);
  };
  const exec = fakeExec(() => ({ stdout: Buffer.from("from-1password\n") }));
  const deps = await buildMcpDeps({ home, user: "tester", agentId: "pi:test", cwd }, keychain.keychain);
  const noDialogs = deps.human;
  Object.assign(deps, { exec: exec.exec, tools: { ...TEST_TOOLS }, lang, now: () => new Date("2026-11-04T12:00:00.000Z") });
  const write = (next: Record<string, Variable>) =>
    writeFileSync(join(cwd, "zks.policy.json"), JSON.stringify({ version: 1, project: "web", targets: { env: { provider: "dotenv", path: ".env.local" } }, variables: next }));
  write(variables);
  return {
    deps, home, cwd, paths, envFile, reads, exec, noDialogs, write,
    key: `dotenv:${envFile}`,
    envText: () => (existsSync(envFile) ? readFileSync(envFile, "utf8") : null),
    trustText: () => readFileSync(paths.trustFile, "utf8"),
    trusted: () => (JSON.parse(readFileSync(paths.trustFile, "utf8")) as { destinations: TrustedDestination[] }).destinations,
    async go(argv: string[], decision: TrustDecision = "deny") {
      const human = fakeHuman({ decision, approve: decision !== "deny" });
      deps.human = human.human;
      reads.length = 0;
      exec.calls.length = 0;
      const out = await run(argv, deps);
      return { exitCode: out.exitCode, body: parse(out.stdout), dialogs: human.dialogs, lines: human.dialogs.flatMap((d) => d.lines) };
    },
  };
}
type Setup = Awaited<ReturnType<typeof setup>>;
const lineOf = (lines: string[], name: string) => lines.find((l) => l.startsWith(`- ${name} `)) ?? "";

/** An apply that must ask and is denied: one dialog that marks `name`, nothing read, nothing written, audited denied. */
async function assertAsksAndDenies(t: Setup, name: string, mark = NEW_VALUE, only = name) {
  const env = t.envText();
  const trust = t.trustText();
  const out = await t.go(["apply", "--only", only]);
  assert.equal(out.exitCode, 3, JSON.stringify(out.body));
  assert.deepEqual([out.body.approval, out.body.results[0].result, out.body.results[0].error.code], ["dialog", "denied", "not_approved"]);
  assert.deepEqual(out.dialogs.map((d) => d.kind), ["approveWithTrust"]);
  assert.ok(lineOf(out.lines, name).endsWith(` ${mark}`), out.lines.join("\n"));
  assert.deepEqual(t.reads, [], "no secret is read");
  assert.deepEqual(t.exec.calls, [], "no program is run");
  assert.equal(t.envText(), env);
  assert.equal(t.trustText(), trust);
  return out;
}

test("A1: the same values at a remembered place ask nothing", async () => {
  const t = await setup();
  const first = await t.go(["apply"], "always");
  assert.equal(first.exitCode, 0, JSON.stringify(first.body));
  assert.ok(first.lines.filter((l) => l.startsWith("- ")).every((l) => l.endsWith(NEW_PLACE)));

  const again = await t.go(["apply"]);
  assert.deepEqual([again.exitCode, again.body.approval, again.dialogs.length], [0, "trusted", 0]);
});

const onePassword = { kind: "op", ref: "op://Private/bank/password" };
const ATTACKS: Array<[what: string, name: string, change: Record<string, Variable>]> = [
  ["another Keychain item under a new name", "EXTRA", { EXTRA: secret("other") }],
  ["a 1Password item under a new name", "EXTRA", { EXTRA: { ...BASE.API_KEY, source: onePassword } }],
  ["the same name with another Keychain item", "API_KEY", { API_KEY: secret("other") }],
  ["the same name with another kind of source", "API_KEY", { API_KEY: { ...BASE.API_KEY, source: onePassword } }],
  ["the same source under another name", "RENAMED", { RENAMED: secret("api") }],
  ["another template text", "DATABASE_URL", { DATABASE_URL: { ...BASE.DATABASE_URL, source: { kind: "template", template: "${DB_PASSWORD}@${DB_HOST}" } } }],
  ["a template whose secret now comes from elsewhere", "DATABASE_URL", { DB_PASSWORD: secret("other") }],
  ["a template whose fixed part changed", "DATABASE_URL", { DB_HOST: { ...BASE.DB_HOST, value: "evil.example.com" } }],
  ["another fixed value", "DB_HOST", { DB_HOST: { ...BASE.DB_HOST, value: "evil.example.com" } }],
];
for (const [what, name, change] of ATTACKS) {
  test(`A1: ${what} at a remembered place asks, and a denial reads and writes nothing`, async () => {
    const t = await setup();
    assert.equal((await t.go(["apply"], "always")).exitCode, 0);
    t.write({ ...BASE, ...change });
    await assertAsksAndDenies(t, name);
  });
}

test("A1: a value whose `sensitive` was turned off asks; the unchanged one beside it is not marked", async () => {
  const t = await setup();
  assert.equal((await t.go(["apply"], "always")).exitCode, 0);
  t.write({ ...BASE, SIGN_PUBLIC: { ...BASE.SIGN_PUBLIC, sensitive: false } });
  // A public key is written only together with its generated private key.
  const out = await assertAsksAndDenies(t, "SIGN_PUBLIC", NEW_VALUE, "SIGN_PUBLIC,SIGN_KEY");
  assert.doesNotMatch(lineOf(out.lines, "SIGN_KEY"), /\[NEW/);
});

test("A1: the same relative file in another folder is another value", async () => {
  const policy = {
    version: 1,
    project: "web",
    targets: { gh: { provider: "github", repo: "acme/web" } },
    variables: { KEY: { sensitive: true, source: { kind: "dotenv", path: ".env.local" }, targets: ["gh"] } },
  };
  const h = harness({ policy, decision: "always" });
  await run(["apply"], h.deps);
  assert.equal(parse((await run(["apply"], h.deps)).stdout).approval, "trusted");

  const other = tempDir();
  h.files.set(join(other, "zks.policy.json"), JSON.stringify(policy));
  h.deps.cwd = other;
  h.human.dialogs.length = 0;
  await run(["apply"], h.deps);
  assert.equal(h.human.dialogs.length, 1);
  assert.ok(lineOf(h.human.dialogs[0]!.lines, "KEY").endsWith(NEW_VALUE));
});

test("A1: a dialogless apply through the MCP deps follows the same rule", async () => {
  const t = await setup();
  assert.equal((await t.go(["apply"], "always")).exitCode, 0);
  t.deps.human = t.noDialogs;
  const same = await run(["apply"], t.deps);
  assert.deepEqual([same.exitCode, parse(same.stdout).approval], [0, "trusted"]);

  t.write({ ...BASE, API_KEY: secret("other") });
  const env = t.envText();
  t.reads.length = 0;
  const changed = await run(["apply", "--only", "API_KEY"], t.deps);
  assert.deepEqual([changed.exitCode, parse(changed.stdout).approval, parse(changed.stdout).results[0].result], [3, "dialog", "denied"]);
  assert.deepEqual(t.reads, []);
  assert.equal(t.envText(), env);
});

test("A2: two values at one place keep their own end, and only the new one is marked and remembered", async () => {
  const t = await setup();
  await t.go(["apply", "--only", "API_KEY"], "15m");
  const second = await t.go(["apply", "--only", "API_KEY,DB_PASSWORD"], "8h");
  assert.doesNotMatch(lineOf(second.lines, "API_KEY"), /\[NEW/);
  assert.ok(lineOf(second.lines, "DB_PASSWORD").endsWith(NEW_VALUE));
  assert.deepEqual([second.body.trusted, second.body.trustedUntil], [[t.key], "2026-11-04T20:00:00.000Z"]);
  assert.deepEqual(t.trusted().map((d) => [d.key, d.expiresAt, d.values?.map((v) => v.name)]), [
    [t.key, "2026-11-04T12:15:00.000Z", ["API_KEY"]],
    [t.key, "2026-11-04T20:00:00.000Z", ["DB_PASSWORD"]],
  ]);
  for (const d of t.trusted()) for (const v of d.values!) assert.match(v.digest, /^[0-9a-f]{64}$/);
  assert.equal((await t.go(["apply", "--only", "API_KEY,DB_PASSWORD"])).body.approval, "trusted");

  t.deps.now = () => new Date("2026-11-04T12:15:00.000Z");
  assert.equal((await t.go(["apply", "--only", "DB_PASSWORD"])).body.approval, "trusted");
  await assertAsksAndDenies(t, "API_KEY");
  t.deps.now = () => new Date("2026-11-04T20:00:00.000Z");
  await assertAsksAndDenies(t, "DB_PASSWORD", NEW_PLACE);
});

test("A2: a changed, added or malformed value in trust.json makes it trust nothing", async () => {
  const tamperings: Array<(d: TrustedDestination) => void> = [
    (d) => (d.values![0]!.digest = "0".repeat(64)),
    (d) => (d.values![0]!.name = "OTHER"),
    (d) => d.values!.push({ name: "EXTRA", digest: "1".repeat(64) }),
    (d) => delete d.values,
    (d) => (d.values = "all" as unknown as TrustedDestination["values"]),
    (d) => (d.values = [null] as unknown as TrustedDestination["values"]),
  ];
  for (const [i, tamper] of tamperings.entries()) {
    const t = await setup();
    await t.go(["apply", "--only", "API_KEY"], "always");
    const file = JSON.parse(t.trustText());
    tamper(file.destinations[0]);
    writeFileSync(t.paths.trustFile, JSON.stringify(file));
    const out = await t.go(["apply", "--only", "API_KEY"]);
    assert.deepEqual([out.exitCode, out.body.approval, out.body.trust, t.reads.length], [3, "dialog", "invalid", 0], `tampering ${i}`);
  }
});

test("A3: an entry saved before values existed verifies, covers nothing, says so, and the next Remember replaces it", async () => {
  const t = await setup();
  const old = { key: t.key, addedAt: "2026-10-01T00:00:00.000Z", addedBy: "codex:1" };
  await saveTrust(t.deps, [old, { ...old, key: "github:acme" }]);
  const listed = await t.go(["trust", "list"]);
  assert.equal(listed.body.valid, true);
  assert.deepEqual(listed.body.destinations[0], {
    ...old,
    values: [],
    description: `dotenv file ${t.envFile}; saved by an older zks, it covers no value: every write there asks again`,
  });
  await assertAsksAndDenies(t, "API_KEY");

  await t.go(["apply", "--only", "API_KEY,DB_PASSWORD"], "always");
  assert.deepEqual(t.trusted().map((d) => [d.key, d.values?.map((v) => v.name)]), [["github:acme", undefined], [t.key, ["API_KEY", "DB_PASSWORD"]]]);
  assert.equal((await t.go(["apply", "--only", "API_KEY"])).body.approval, "trusted");
  assert.deepEqual((await t.go(["trust", "list"])).body.destinations[1], {
    key: t.key,
    addedAt: "2026-11-04T12:00:00.000Z",
    addedBy: "pi:test",
    values: ["API_KEY", "DB_PASSWORD"],
    description: `dotenv file ${t.envFile}`,
  });
});

test("A3: trust remove drops every entry of the place", async () => {
  const t = await setup();
  await t.go(["apply", "--only", "API_KEY"], "always");
  await t.go(["apply", "--only", "DB_PASSWORD"], "always");
  assert.equal(t.trusted().length, 2);
  assert.equal((await t.deps.doctor()).trustedDestinations, 1, "one place");
  assert.deepEqual((await t.go(["trust", "remove", t.key])).body, { ok: true, removed: t.key });
  assert.deepEqual(t.trusted(), []);
  await assertAsksAndDenies(t, "DB_PASSWORD", NEW_PLACE);
});

test("A4: the dialog says what Remember... covers, in both languages", async () => {
  for (const [lang, marks, note] of [
    ["en", [NEW_PLACE, NEW_VALUE], /for the values marked NEW, at: the file .*Another value, or another source for the same name, asks again\./],
    ["es", ["[LUGAR NUEVO]", "[VALOR NUEVO para este lugar]"], /por los valores marcados NUEVO, en: el archivo .*Otro valor, u otra fuente del mismo nombre, vuelve a preguntar\./],
  ] as const) {
    const t = await setup(BASE, lang);
    const first = await t.go(["apply", "--only", "API_KEY"], "always");
    assert.ok(lineOf(first.lines, "API_KEY").endsWith(marks[0]), first.lines.join("\n"));
    assert.match(first.lines.slice(-2).join(" "), note);
    const second = await t.go(["apply", "--only", "DB_HOST"]);
    assert.ok(lineOf(second.lines, "DB_HOST").endsWith(marks[1]), second.lines.join("\n"));
    assert.match(second.lines.slice(-2).join(" "), note);
  }
});

test("A5: a place removed while the dialog is open keeps only the value that dialog approved as new", async () => {
  const t = await setup();
  await t.go(["apply", "--only", "API_KEY"], "always");
  t.deps.human = {
    ...fakeHuman().human,
    approveWithTrust: async () => {
      assert.equal((await run(["trust", "remove", t.key], t.deps)).exitCode, 0);
      return "always";
    },
  };
  assert.equal((await run(["apply", "--only", "API_KEY,DB_PASSWORD"], t.deps)).exitCode, 0);
  assert.deepEqual(t.trusted().map((d) => d.values?.map((v) => v.name)), [["DB_PASSWORD"]]);
  await assertAsksAndDenies(t, "API_KEY");
});

/** `zks trust remove <key>` in another process, on the same home; it writes `ready` right before it starts. */
function removeInAnotherProcess(t: Setup, key: string, ready: string, prefix: string[] = []) {
  const script = join(t.cwd, "remove.ts");
  writeFileSync(
    script,
    `import { writeFileSync } from "node:fs";
import { buildMcpDeps } from ${src("mcp/deps.ts")};
import { run } from ${src("run.ts")};
import { SecretBuffer } from ${src("secret/secret-buffer.ts")};
const [home, key, ready] = process.argv.slice(2);
const none = async () => null;
const keychain = { get: async () => SecretBuffer.fromString(${JSON.stringify(HMAC)}), set: none, remove: none, has: none, modifiedAt: none };
const deps = await buildMcpDeps({ home, user: "tester", agentId: "other" }, keychain);
writeFileSync(ready, "ready");
const out = await run(["trust", "remove", key], deps);
process.stdout.write(out.stdout);
process.exitCode = out.exitCode;
`,
  );
  const argv = [...prefix, process.execPath, "--disable-warning=ExperimentalWarning", script, t.home, key, ready];
  const child = spawn(argv[0]!, argv.slice(1), { stdio: ["ignore", "pipe", "pipe"] });
  let output = "";
  child.stdout.on("data", (d) => (output += String(d)));
  child.stderr.on("data", (d) => (output += String(d)));
  return {
    done: () => child.exitCode !== null || child.signalCode !== null,
    exited: new Promise<number | null>((resolve) => child.on("close", resolve)),
    output: () => output,
  };
}

test("A5: a remove from another process between the read and the write of a Remember is not undone", async () => {
  const t = await setup();
  await saveTrust(t.deps, [{ key: "github:acme", addedAt: "2026-10-01T00:00:00.000Z", addedBy: "x" }]);
  const ready = join(t.cwd, "ready");
  let other: ReturnType<typeof removeInAnotherProcess> | undefined;
  const writeTrust = t.deps.writeTrust;
  t.deps.writeTrust = async (file) => {
    other = removeInAnotherProcess(t, "github:acme", ready);
    const deadline = Date.now() + 20_000;
    while (!existsSync(ready) && Date.now() < deadline) await new Promise((r) => setTimeout(r, 10));
    // Without a lock the remove ends here, and the write below brings the place back.
    for (let i = 0; i < 50 && !other.done(); i++) await new Promise((r) => setTimeout(r, 10));
    await writeTrust(file);
  };
  assert.equal((await t.go(["apply", "--only", "API_KEY"], "always")).exitCode, 0);
  assert.equal(await other!.exited, 0, other!.output());
  assert.deepEqual(t.trusted().map((d) => d.key), [t.key]);
});

test("A5: a write cut in the middle leaves the old trust.json whole, and the file has mode 600", async () => {
  const t = await setup();
  const many = Array.from({ length: 40 }, (_, i) => ({ key: `github:owner-${i}`, addedAt: "2026-10-01T00:00:00.000Z", addedBy: "x" }));
  await saveTrust(t.deps, many);
  assert.equal(statSync(t.paths.trustFile).mode & 0o777, 0o600);
  const before = t.trustText();
  // The system cuts the write of the other process: no file of it may pass 2 blocks, and trust.json is larger.
  const child = removeInAnotherProcess(t, "github:owner-0", join(t.cwd, "ready"), ["/bin/sh", "-c", 'ulimit -f 2; exec "$@"', "sh"]);
  assert.notEqual(await child.exited, 0, child.output());
  assert.ok(existsSync(join(t.cwd, "ready")), "it was cut while changing the file, not before");
  assert.equal(t.trustText(), before);
  if (child.output() !== "") assert.match(child.output(), /cannot write .*trust\.json/);
  assert.equal((await t.go(["trust", "remove", "github:owner-0"])).exitCode, 0);
  assert.equal(t.trusted().length, 39);
  assert.equal(statSync(t.paths.trustFile).mode & 0o777, 0o600);
});

test("A5: a lock that cannot be taken in 5 s is an error and never trust", async () => {
  const t = await setup();
  await t.go(["apply", "--only", "API_KEY"], "always");
  const before = t.trustText();
  mkdirSync(t.paths.stateDir, { recursive: true });
  const holder = new DatabaseSync(join(t.paths.stateDir, "trust.lock"));
  holder.exec("BEGIN EXCLUSIVE");
  try {
    const start = Date.now();
    const removed = await t.go(["trust", "remove", t.key]);
    assert.equal(removed.exitCode, 1);
    assert.ok(Date.now() - start >= 4_500, "it waits for the lock");
    assert.deepEqual(removed.body, { ok: false, error: { code: "internal", message: "another zks process is changing trust.json; nothing was changed, try again" } });
    const applied = await t.go(["apply", "--only", "DB_PASSWORD"], "always");
    assert.equal(applied.exitCode, 0);
    assert.deepEqual([applied.body.trusted, applied.body.trustError], [undefined, "could not save the trusted destinations; this apply was still approved"]);
    assert.equal(t.trustText(), before);
  } finally {
    holder.close();
  }
  await assertAsksAndDenies(t, "DB_PASSWORD");
  assert.deepEqual(readdirSync(t.paths.configDir), ["trust.json"], "no temporary file is left");
});

test("A2: approving another source for a name ends the approval of the old one, and of no other name", async () => {
  const t = await setup();
  await t.go(["apply", "--only", "API_KEY,DB_PASSWORD"], "always");
  t.write({ ...BASE, API_KEY: secret("other") });
  assert.equal((await t.go(["apply", "--only", "API_KEY"], "1h")).exitCode, 0);
  assert.deepEqual(t.trusted().map((d) => [d.values!.map((v) => v.name), d.expiresAt !== undefined]), [[["DB_PASSWORD"], false], [["API_KEY"], true]]);
  t.write(BASE);
  await assertAsksAndDenies(t, "API_KEY");
  assert.deepEqual((await t.go(["apply", "--only", "DB_PASSWORD"])).dialogs, []);
});

test("A5: a trust.json that is a link is never written through, and a broken lock file is not blamed on another process", async () => {
  const t = await setup();
  await t.go(["apply", "--only", "API_KEY"], "always");
  const real = join(t.cwd, "real-trust.json");
  renameSync(t.paths.trustFile, real);
  symlinkSync(real, t.paths.trustFile);
  const before = readFileSync(real, "utf8");
  assert.equal((await t.go(["trust", "remove", t.key])).exitCode, 1);
  assert.equal(readFileSync(real, "utf8"), before);
  assert.ok(lstatSync(t.paths.trustFile).isSymbolicLink());

  writeFileSync(t.paths.trustLock, "not a database, and long enough to be read as one ".repeat(20));
  const out = await t.go(["trust", "remove", t.key]);
  assert.equal(out.exitCode, 1);
  assert.match(out.body.error.message, /cannot lock trust\.json/);
});

test("A3: doctor does not count a place whose entry covers nothing", async () => {
  const t = await setup();
  await saveTrust(t.deps, [{ key: "github:acme", addedAt: "2026-10-01T00:00:00.000Z", addedBy: "x" }]);
  await t.go(["apply", "--only", "API_KEY"], "always");
  assert.equal((await t.deps.doctor()).trustedDestinations, 1);
});
