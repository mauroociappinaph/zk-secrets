import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import { test } from "node:test";
import { CAPTURE_WAIT_MS, buildCaptureScript } from "../src/capture/script.ts";
import { HELP_TEXT } from "../src/help.ts";
import { run } from "../src/run.ts";
import { TEST_TOOLS, auditBytes, harness, parse, type ExecCall } from "./helpers.ts";

// odd/tasks/zks-hostinger.md S1: capture fill --generate-password LENGTH [--symbols CHARS].

const ORIGIN = "http://127.0.0.1:8123";
const HOSTINGER = "-().&@?'#,/;+";
const FILL = ["capture", "fill", "--space", "4", "--page", "p1", "--selector", "#pw", "--store", "app/root"];
const PASSWORD = [...FILL, "--generate-password", "24", "--symbols", HOSTINGER, "--origin", ORIGIN];
/** The generator's default symbol set (src/sources/resolve.ts), as a policy `password` source uses it. */
const DEFAULT_SYMBOLS = "!#$%&()*+,-./:;<=>?@[]^_{|}~";
const LETTERS_DIGITS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

const OK = (length: number) => (call: ExecCall) =>
  call.command === TEST_TOOLS.egoBrowser ? { stdout: Buffer.from(`ZKS_RESULT {"ok":true,"length":${length}}\n`) } : {};

function egoCalls(h: ReturnType<typeof harness>): ExecCall[] {
  return h.exec.calls.filter((c) => c.command === TEST_TOOLS.egoBrowser);
}

function records(h: ReturnType<typeof harness>) {
  const store = h.deps.openAudit();
  try {
    return store.list({ limit: 100 });
  } finally {
    store.close();
  }
}

function replace(argv: string[], flag: string, value: string): string[] {
  const i = argv.indexOf(flag);
  return [...argv.slice(0, i + 1), value, ...argv.slice(i + 2)];
}

function without(argv: string[], flag: string): string[] {
  const i = argv.indexOf(flag);
  return [...argv.slice(0, i), ...argv.slice(i + 2)];
}

/** Every class present and nothing outside letters, digits and `symbols`. */
function assertCompliant(value: string, length: number, symbols: string) {
  assert.equal(value.length, length);
  assert.match(value, /[a-z]/);
  assert.match(value, /[A-Z]/);
  assert.match(value, /[0-9]/);
  assert.ok([...value].some((c) => symbols.includes(c)), `no symbol of the set in a ${length}-character password`);
  for (const c of value) assert.ok(LETTERS_DIGITS.includes(c) || symbols.includes(c), `character outside the allowed set`);
}

async function refused(argv: string[], message: string) {
  const h = harness({ exec: OK(4) });
  const out = await run(argv, h.deps);
  assert.equal(out.exitCode, 2, `${argv.join(" ")}\n${out.stdout}`);
  assert.deepEqual(parse(out.stdout), { ok: false, error: { code: "usage", message } }, argv.join(" "));
  assert.equal(h.exec.calls.length, 0);
  assert.equal(h.human.approvals.length, 0);
  assert.equal(existsSync(h.auditDb), false);
  assert.equal(h.keychain.store.size, 0);
}

test("S1: --generate-password stores a password of the site's rules and fills it; output, script, argv and audit never carry it", async () => {
  const h = harness({ exec: OK(24) });
  const out = await run(PASSWORD, h.deps);
  assert.equal(out.exitCode, 0, out.stdout);
  const body = parse(out.stdout);
  assert.deepEqual(body, {
    ok: true,
    command: "capture",
    mode: "fill",
    store: "app/root",
    origin: ORIGIN,
    length: 24,
    auditId: body.auditId,
    mirror: { configured: false, pushed: 0, pending: 1 },
  });
  const value = h.keychain.store.get("app/root");
  assert.ok(value !== undefined);
  assertCompliant(value, 24, HOSTINGER);
  const [call] = egoCalls(h);
  assert.equal(
    call!.input,
    buildCaptureScript({ mode: "fill", space: 4, page: "p1", selector: "#pw", click: null, origin: ORIGIN, service: "app", account: "root", waitMs: CAPTURE_WAIT_MS }),
  );
  const audit = await auditBytes(h.auditDb);
  for (const form of [value, Buffer.from(value).toString("hex"), Buffer.from(value).toString("base64")]) {
    assert.ok(!out.stdout.includes(form));
    assert.ok(!call!.input.includes(form));
    assert.ok(h.exec.calls.every((c) => c.args.every((a) => !a.includes(form))));
    assert.ok(!audit.includes(form));
  }
  const [record] = records(h);
  assert.deepEqual([record!.sourceKind, record!.result, record!.target, record!.environment], ["capture-generate", "applied", "app/root", ORIGIN]);
});

test("S1: every generated password has each class and only letters, digits and the given symbols", async () => {
  for (let i = 0; i < 40; i++) {
    const h = harness({ exec: OK(12) });
    h.deps.randomBytes = randomBytes;
    const out = await run(replace(PASSWORD, "--generate-password", "12"), h.deps);
    assert.equal(out.exitCode, 0, out.stdout);
    assertCompliant(h.keychain.store.get("app/root")!, 12, HOSTINGER);
  }
  for (let i = 0; i < 10; i++) {
    const h = harness({ exec: OK(12) });
    h.deps.randomBytes = randomBytes;
    const out = await run(replace(PASSWORD, "--symbols", "#"), h.deps);
    assert.equal(out.exitCode, 0, out.stdout);
    assertCompliant(h.keychain.store.get("app/root")!, 24, "#");
  }
});

test("S1: without --symbols the generator's default symbol set is used", async () => {
  for (let i = 0; i < 20; i++) {
    const h = harness({ exec: OK(30) });
    h.deps.randomBytes = randomBytes;
    const out = await run([...FILL, "--generate-password", "30", "--origin", ORIGIN], h.deps);
    assert.equal(out.exitCode, 0, out.stdout);
    assertCompliant(h.keychain.store.get("app/root")!, 30, DEFAULT_SYMBOLS);
  }
});

test("S1: --generate-password takes an integer length between 12 and 128", async () => {
  for (const bad of ["11", "129", "2x", "24.0", "-12"]) {
    await refused(replace(PASSWORD, "--generate-password", bad), "--generate-password must be an integer between 12 and 128");
  }
  for (const good of [12, 128]) {
    const h = harness({ exec: OK(good) });
    const out = await run(replace(PASSWORD, "--generate-password", String(good)), h.deps);
    assert.equal(out.exitCode, 0, out.stdout);
    assert.equal(h.keychain.store.get("app/root")!.length, good);
  }
});

test("S1: --symbols must be 1-32 distinct printable ASCII punctuation characters", async () => {
  const message = "--symbols must be 1-32 distinct printable ASCII punctuation characters";
  for (const bad of ["", "ab", "-a", "-1", "- ", "##", "-é", "-\t"]) await refused(replace(PASSWORD, "--symbols", bad), message);
  const all = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
  const h = harness({ exec: OK(24) });
  const out = await run(replace(PASSWORD, "--symbols", all), h.deps);
  assert.equal(out.exitCode, 0, out.stdout);
  assertCompliant(h.keychain.store.get("app/root")!, 24, all);
});

test("S1: --symbols needs --generate-password", async () => {
  await refused([...FILL, "--generate", "24", "--symbols", HOSTINGER, "--origin", ORIGIN], "--symbols needs --generate-password");
  await refused(["capture", "fill", "--space", "4", "--page", "p1", "--selector", "#pw", "--from", "app/root", "--symbols", "#", "--origin", ORIGIN], "--symbols needs --generate-password");
  await refused(["capture", "read", "--space", "4", "--page", "p1", "--selector", "#tok", "--store", "app/key", "--symbols", "#"], "option --symbols is not valid for capture read");
  await refused(["capture", "read", "--space", "4", "--page", "p1", "--selector", "#tok", "--store", "app/key", "--generate-password", "24"], "option --generate-password is not valid for capture read");
});

test("S1: --generate, --generate-password and --from are mutually exclusive", async () => {
  const message = "capture fill takes --store with --generate or --generate-password, or --from alone";
  await refused([...PASSWORD, "--generate", "24"], message);
  await refused([...without(PASSWORD, "--store"), "--from", "app/x"], message);
  await refused([...PASSWORD, "--from", "app/x"], message);
  await refused(without(PASSWORD, "--store"), message);
});

test("S1: --generate-password over an existing item asks first; denial keeps the item and runs nothing", async () => {
  const h = harness({ exec: OK(24), keychain: { "app/root": "old" }, approve: false });
  const out = await run(PASSWORD, h.deps);
  assert.equal(out.exitCode, 3, out.stdout);
  assert.deepEqual(h.human.approvals, [
    ["zks wants to REPLACE the secret saved in the Keychain as app/root.", `The new value is a random password made by zks and typed into ${ORIGIN} (browser window 4, page p1).`],
  ]);
  assert.equal(h.keychain.store.get("app/root"), "old");
  assert.equal(egoCalls(h).length, 0);
  assert.deepEqual([records(h)[0]!.result, records(h)[0]!.errorCode], ["denied", "not_approved"]);
});

test("S1: an isolated --generate-password refused by isolation removes the item it created", async () => {
  const h = harness({
    exec: (call) => (call.command === TEST_TOOLS.egoBrowser ? { stdout: Buffer.from('ZKS_RESULT {"ok":false,"code":"login_required"}\n') } : {}),
  });
  h.config = { capture: { profileId: "zks-capture" } };
  const argv = ["capture", "fill", "--isolated", "--url", `${ORIGIN}/vps`, "--selector", "#pw", "--store", "app/root", "--generate-password", "24", "--symbols", HOSTINGER, "--origin", ORIGIN];
  const out = await run(argv, h.deps);
  assert.equal(out.exitCode, 1, out.stdout);
  assert.equal(parse(out.stdout).error.code, "login_required");
  assert.ok(!h.keychain.store.has("app/root"));
});

test("S1: help and usage document --generate-password and --symbols", async () => {
  assert.ok(HELP_TEXT.includes("--generate-password LENGTH [--symbols CHARS]"));
  const h = harness();
  const out = await run(["capture", "peek"], h.deps);
  assert.ok(parse(out.stdout).error.message.includes("--generate-password LENGTH [--symbols CHARS]"));
});
