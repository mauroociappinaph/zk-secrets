import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { createSheetsMirror } from "../src/audit/mirror.ts";
import { HELP_TEXT } from "../src/help.ts";
import { ZKS_KEYCHAIN_SERVICE, createKeychain, parseSecurityPassword, type Keychain } from "../src/platform/keychain.ts";
import { zksPaths } from "../src/platform/paths.ts";
import { lockVaultFile } from "../src/policy/trust-file.ts";
import { loadTrust } from "../src/policy/trust.ts";
import { run } from "../src/run.ts";
import { SecretBuffer } from "../src/secret/secret-buffer.ts";
import type { VaultHandoff } from "../src/vault/handoff.ts";
import { otherZksVersions } from "../src/platform/processes.ts";
import { launcherActions } from "../src/vault/launcher.ts";
import { createVault, recordedAsProtected, vaultWasOn } from "../src/vault/vault.ts";
import { CANARY, TEST_TOOLS, assertPlainDialog, auditBytes, fakeExec, fakeHuman, fakeKeychain, harness, parse, tempDir, type ExecCall } from "./helpers.ts";

// odd/tasks/zks-3.9-vault.md. The Keychain is always the fake of helpers.ts.

const ORIGIN = "https://staging.example.com";
const on = (): VaultHandoff => ({ state: "on", key: randomBytes(32) });
const LOCKED: VaultHandoff = { state: "locked", key: null };
const OFF: VaultHandoff = { state: "off", key: null };
const PAGE = ["--space", "4", "--page", "p1", "--selector", "#pw"];
const SEALED = /^zks1:[A-Za-z0-9+/]+=*$/;

const ego = (marker = '{"ok":true,"length":4}') => (call: ExecCall) =>
  call.command === TEST_TOOLS.egoBrowser
    ? { stdout: Buffer.from(`ZKS_RESULT ${marker}\n`) }
    : call.command === "/usr/bin/pbpaste"
      ? { stdout: Buffer.from(CANARY) }
      : {};

type H = ReturnType<typeof harness>;
async function zks(h: H, ...argv: string[]) {
  const out = await run(argv, h.deps);
  assert.ok(!out.stdout.includes(CANARY), "no value in the output");
  return { exitCode: out.exitCode, body: parse(out.stdout) };
}
const records = (h: H) => {
  const store = h.deps.openAudit();
  try {
    return store.list({ limit: 100 });
  } finally {
    store.close();
  }
};
async function read(keychain: Keychain, service: string, account: string): Promise<string | null> {
  const value = await keychain.get(service, account);
  return value === null ? null : value.reveal();
}
const errorCode = (code: string) => (error: unknown) => (error as { code?: string }).code === code;
/** From now on each write of the item gets its own time, as the real Keychain gives it. */
function tick(h: H, account: string) {
  const { set } = h.keychain.keychain;
  let second = 0;
  h.keychain.keychain.set = async (service, name, value, options) => {
    await set(service, name, value, options);
    if (name === account) h.keychain.modified.set(`${service}/${name}`, new Date(Date.UTC(2030, 0, 1, 0, 0, ++second)));
  };
}

test("S2: every kind of value opens again, and what is stored is only the documented text", async () => {
  const fake = fakeKeychain();
  const vault = createVault(fake.keychain, on());
  for (const value of ["", "ñandú 🔑\n", "x".repeat(100 * 1024), "0xDEADBEEF", "deadbeef00", ' "quoted" ']) {
    await vault.keychain.set("app", "item", SecretBuffer.fromString(value));
    const stored = fake.store.get("app/item")!;
    assert.match(stored, SEALED);
    assert.equal(Buffer.from(stored.slice(5), "base64").length, 28 + Buffer.byteLength(value));
    assert.equal(await read(vault.keychain, "app", "item"), value);
    await vault.convert("app", "item", "plain");
    assert.equal(fake.store.get("app/item"), value);
    await vault.convert("app", "item", "protected");
    assert.match(fake.store.get("app/item")!, SEALED);
    assert.equal(await read(vault.keychain, "app", "item"), value);
    fake.store.clear();
  }
});

test("S2: bytes that are not text survive a conversion both ways", async () => {
  const bytes = Buffer.from([0, 255, 254, 10, 128, 0]);
  let item = Buffer.from(bytes);
  const raw: Keychain = {
    ...fakeKeychain().keychain,
    get: async () => SecretBuffer.adopt(Buffer.from(item)),
    set: async (_service, _account, value) => {
      item = Buffer.from(value.copyBytes());
    },
  };
  const vault = createVault(raw, on());
  assert.equal(await vault.convert("app", "item", "protected"), "changed");
  assert.match(item.toString(), SEALED);
  assert.equal(await vault.convert("app", "item", "plain"), "changed");
  assert.deepEqual(item, bytes);
});

test("S2/S9: a value moved to another item, damaged or made with another key is vault_damaged, never text", async () => {
  const fake = fakeKeychain();
  const vault = createVault(fake.keychain, on());
  await vault.keychain.set("app", "item", SecretBuffer.fromString(CANARY));
  const sealed = fake.store.get("app/item")!;
  const flipped = Buffer.from(sealed.slice(5), "base64");
  flipped[20]! ^= 1;
  for (const [account, value, reader] of [
    ["other", sealed, vault],
    ["item", `zks1:${flipped.toString("base64")}`, vault],
    ["item", "zks1:", vault],
    ["item", "zks1:not base64", vault],
    ["item", sealed, createVault(fake.keychain, on())],
  ] as const) {
    fake.store.set(`app/${account}`, value);
    await assert.rejects(reader.keychain.get("app", account), errorCode("vault_damaged"));
    await assert.rejects(reader.convert("app", account, "plain"), errorCode("vault_damaged"));
    assert.equal(fake.store.get(`app/${account}`), value);
  }
});

test("S9: without the key a protected value is vault_locked in every state", async () => {
  const fake = fakeKeychain({ "app/item": "zks1:AAAA" });
  for (const state of ["locked", "off", "unsupported"] as const) {
    const { keychain } = createVault(fake.keychain, { state, key: null }, { used: () => true });
    await assert.rejects(keychain.get("app", "item"), errorCode("vault_locked"));
    await assert.rejects(keychain.set("app", "item", SecretBuffer.fromString(CANARY)), errorCode("vault_locked"));
    assert.equal(fake.store.get("app/item"), "zks1:AAAA");
  }
});

test("S9: apply and run report vault_locked, and nothing is written or run", async () => {
  const policy = {
    version: 1,
    project: "web",
    targets: { v: { provider: "vercel", projectId: "prj_1", environments: ["production"] } },
    variables: {
      SECRET: { sensitive: true, source: { kind: "keychain", service: "app", account: "item" }, targets: ["v"] },
      LEVEL: { sensitive: false, value: "info", targets: ["v"] },
    },
  };
  const h = harness({ policy, vault: LOCKED, keychain: { "app/item": "zks1:AAAA", "zks/vercel": "zks1:AAAA" } });
  const applied = await zks(h, "apply");
  assert.equal(applied.exitCode, 1);
  assert.deepEqual(applied.body.results.map((r: any) => r.error.code), ["vault_locked", "vault_locked"]);
  assert.equal(h.fetch.calls.length, 0);
  const ran = await zks(h, "run", "--only", "SECRET", "--", "/bin/echo", "x");
  assert.deepEqual([ran.exitCode, ran.body.error.code], [1, "vault_locked"]);
  assert.match(ran.body.error.message, /zks vault unlock/);
});

test("S10: a write keeps an item as it is; a new one is protected with the vault on, unless plain", async () => {
  const fake = fakeKeychain({ "app/plain": "old" });
  const { keychain } = createVault(fake.keychain, on());
  const value = SecretBuffer.fromString(CANARY);
  await keychain.set("app", "plain", value);
  assert.equal(fake.store.get("app/plain"), CANARY);
  await keychain.set("app", "new", value);
  assert.match(fake.store.get("app/new")!, SEALED);
  await keychain.set("app", "new", value, { plain: true });
  assert.match(fake.store.get("app/new")!, SEALED);
  await keychain.set("app", "tool", value, { plain: true });
  assert.equal(fake.store.get("app/tool"), CANARY);
  // Locked: a new item is not left readable in silence.
  await assert.rejects(createVault(fake.keychain, LOCKED).keychain.set("app", "later", value), errorCode("vault_locked"));
  assert.equal(fake.store.has("app/later"), false);
});

test("S7: when a step of a conversion fails, the old value is put back", async () => {
  for (const to of ["protected", "plain"] as const) {
    for (const step of ["write", "write after storing", "read back"]) {
      const fake = fakeKeychain({ "app/item": CANARY });
      const handoff = on();
      if (to === "plain") await createVault(fake.keychain, handoff).convert("app", "item", "protected");
      const before = fake.store.get("app/item")!;
      let writes = 0;
      let failRead = false;
      const raw: Keychain = {
        ...fake.keychain,
        async set(service, account, value, options) {
          if (++writes > 1) return fake.keychain.set(service, account, value, options);
          failRead = step === "read back";
          if (step === "write") throw new Error("denied");
          await fake.keychain.set(service, account, value, options);
          if (step === "write after storing") throw new Error("denied");
        },
        async get(service, account) {
          if (!failRead) return fake.keychain.get(service, account);
          failRead = false;
          throw new Error("denied");
        },
      };
      await assert.rejects(createVault(raw, handoff).convert("app", "item", to), errorCode("keychain_failed"), `${to}: ${step}`);
      assert.equal(fake.store.get("app/item"), before, `${to}: ${step}`);
    }
  }
  // The old value cannot be written back: it says so.
  const fake = fakeKeychain({ "app/item": CANARY });
  let writes = 0;
  const raw: Keychain = {
    ...fake.keychain,
    async set(service, account, value, options) {
      if (++writes === 1) await fake.keychain.set(service, account, value, options);
      throw new Error("denied");
    },
  };
  await assert.rejects(createVault(raw, on()).convert("app", "item", "protected"), errorCode("restore_failed"));
});

test("S5: status lists the items zks knows that exist, by name only", async () => {
  const h = harness({ vault: on(), exec: ego(), keychain: { "zks/vercel": CANARY, "zks/trust-hmac": CANARY, "app/old": CANARY, "app/gone": CANARY, "app/unknown": CANARY } });
  await zks(h, "capture", "clipboard", "--store", "app/new", "--plain");
  await zks(h, "vault", "protect", "app/old", "app/gone");
  h.keychain.store.delete("app/gone");
  const { exitCode, body } = await zks(h, "vault", "status");
  assert.equal(exitCode, 0);
  // audit-head is new, so it was protected from its first write.
  assert.deepEqual(body, { ok: true, state: "on", protected: ["zks/audit-head", "app/old"], plain: ["zks/vercel", "zks/trust-hmac", "app/new"] });
  for (const state of ["off", "locked", "unsupported"] as const) {
    assert.deepEqual((await zks(harness({ vault: { state, key: null } }), "vault", "status")).body, { ok: true, state, protected: [], plain: [] });
  }
});

/** A harness whose launcher answers with code and remembers what it was asked; a zks it starts has the key. */
function withLauncher(vault: VaultHandoff, keychain: Record<string, string> = {}, code = 0) {
  const h = harness({ vault, keychain });
  const asked: string[] = [];
  const withKey = createVault(h.keychain.keychain, on());
  h.deps.vault = {
    ...h.deps.vault,
    launch: async (action) => {
      asked.push(action);
      return code;
    },
    start: async (args) => {
      asked.push(args.join(" "));
      const out = await run(args, { ...h.deps, vault: withKey, keychain: withKey.keychain });
      return { code: out.exitCode, stdout: out.stdout };
    },
  };
  return { h, asked, withKey };
}

test("S6: vault on asks the launcher for the key, and refuses when there is one or an item was protected with a lost one", async () => {
  const fresh = withLauncher(OFF);
  const made = await zks(fresh.h, "vault", "on");
  assert.deepEqual([made.exitCode, made.body.ok, made.body.state, fresh.asked], [0, true, "on", ["create"]]);
  assert.deepEqual([records(fresh.h)[0]!.action, records(fresh.h)[0]!.target], ["protect", "zks/vault-key"]);
  for (const [s, code, words] of [
    [withLauncher(on(), { "zks/vault-key": "k" }), "vault_exists", "already has a key"],
    [withLauncher(LOCKED, { "zks/vault-key": "k" }), "vault_exists", "zks vault unlock"],
    [withLauncher(OFF, { "zks/vercel": "zks1:AAAA" }), "vault_key_missing", "zks/vercel"],
    [withLauncher({ state: "unsupported", key: null }), "vault_unsupported", "swiftc"],
  ] as const) {
    const { exitCode, body } = await zks(s.h, "vault", "on");
    assert.deepEqual([exitCode, body.error.code, s.asked], [1, code, []]);
    assert.ok(body.error.message.includes(words), body.error.message);
  }
  assert.equal((await zks(withLauncher(OFF, {}, 10).h, "vault", "on")).body.error.code, "vault_exists");
  assert.equal((await zks(withLauncher(OFF, {}, 12).h, "vault", "on")).body.error.code, "keychain_failed");
});

test("S11: vault unlock is the launcher's work, and says what to do when macOS still refuses", async () => {
  const refused = withLauncher(LOCKED, {}, 11);
  const { exitCode, body } = await zks(refused.h, "vault", "unlock");
  assert.deepEqual([exitCode, body.error.code, refused.asked], [1, "vault_locked", ["unlock"]]);
  assert.match(body.error.message, /Always Allow/);
  assert.deepEqual(await zks(withLauncher(LOCKED).h, "vault", "unlock"), { exitCode: 0, body: { ok: true, state: "on" } });
  const open = withLauncher(on());
  assert.deepEqual([(await zks(open.h, "vault", "unlock")).body, open.asked], [{ ok: true, state: "on" }, []]);
  assert.equal((await zks(withLauncher(OFF).h, "vault", "unlock")).body.error.code, "vault_off");
  assert.equal((await zks(harness(), "vault", "unlock")).body.error.code, "vault_unsupported");
});

test("S7: protect by name and --all --except; nothing is asked, the audit holds names only", async () => {
  // The plain anchor is not believed: the first command stores a protected one.
  const items = { "zks/vercel": CANARY, "zks/audit-head": `0:${"0".repeat(64)}`, "app/a": CANARY, "app/b": CANARY };
  const h = harness({ vault: on(), keychain: items });
  const named = await zks(h, "vault", "protect", "app/a", "app/none");
  assert.equal(named.exitCode, 1);
  assert.deepEqual(named.body.results, [
    { item: "app/a", result: "protected" },
    { item: "app/none", result: "failed", error: { code: "not_found", message: "app/none is not in the Keychain" } },
  ]);
  assert.match(h.keychain.store.get("app/a")!, SEALED);
  assert.equal(await read(h.deps.keychain, "app", "a"), CANARY);
  const all = await zks(h, "vault", "protect", "--all", "--except", "zks/vercel");
  assert.deepEqual([all.exitCode, all.body.results], [0, [{ item: "zks/audit-head", result: "unchanged" }, { item: "app/a", result: "unchanged" }]]);
  assert.equal(h.keychain.store.get("zks/vercel"), CANARY);
  assert.equal(h.keychain.store.get("app/b"), CANARY);
  assert.equal(h.human.dialogs.length, 0);
  assert.deepEqual(records(h).map((r) => [r.action, r.target, r.result, r.errorCode]).reverse(), [
    ["protect", "app/a", "applied", ""],
    ["protect", "app/none", "failed", "not_found"],
  ]);
  assert.ok(!(await auditBytes(h.auditDb)).includes(CANARY));
  assert.equal((await zks(h, "audit", "verify")).body.ok, true);
});

test("S7: wrong uses change nothing", async () => {
  const refused = async (h: H, ...argv: string[]) => {
    const before = [...h.keychain.store];
    const { exitCode, body } = await zks(h, "vault", ...argv);
    assert.deepEqual([...h.keychain.store], before);
    return [exitCode, body.error.code];
  };
  const h = harness({ vault: on(), keychain: { "app/a": CANARY } });
  for (const argv of [
    [], ["protect"], ["unprotect"], ["protect", "app/a", "--all"], ["protect", "app/a", "--except", "app/b"], ["protect", "--all", "--except", "app/typo"],
    ["protect", "nope"], ["protect", "zks/vault-key"], ["unprotect", "--all"], ["status", "x"], ["on", "x"], ["protect", "app/a", "--plain"],
  ]) {
    assert.deepEqual(await refused(h, ...argv), [2, "usage"], argv.join(" "));
  }
  for (const [state, code] of [["off", "vault_off"], ["locked", "vault_locked"], ["unsupported", "vault_unsupported"]] as const) {
    const other = harness({ vault: { state, key: null }, keychain: { "app/a": CANARY } });
    for (const action of ["protect", "unprotect"]) assert.deepEqual(await refused(other, action, "app/a"), [1, code]);
  }
});

test("S8: unprotect always asks, in plain words in both languages; a denial exits 3 and changes nothing", async () => {
  for (const lang of ["en", "es"] as const) {
    const vault = on();
    const h = harness({ vault, lang, approve: false, keychain: { "app/a": CANARY, "app/b": CANARY } });
    await zks(h, "vault", "protect", "app/a");
    const before = h.keychain.store.get("app/a")!;
    const denied = await zks(h, "vault", "unprotect", "app/a", "app/b");
    assert.deepEqual([denied.exitCode, denied.body.error.code, h.keychain.store.get("app/a")], [3, "not_approved", before]);
    const dialog = h.human.dialogs[0]!;
    assert.equal(dialog.kind, "approve");
    assertPlainDialog(dialog, lang, [CANARY]);
    assert.ok(dialog.lines.includes("- app/a") && !dialog.lines.includes("- app/b"), "only what would change");
    assert.equal(records(h)[0]!.result, "denied");

    const yes = harness({ vault, lang, keychain: { "app/a": before } });
    const done = await zks(yes, "vault", "unprotect", "app/a");
    assert.deepEqual([done.exitCode, done.body.results, yes.keychain.store.get("app/a")], [0, [{ item: "app/a", result: "plain" }], CANARY]);
    assert.deepEqual([records(yes)[0]!.action, records(yes)[0]!.approval], ["unprotect", "dialog"]);
  }
});

test("S10: captures say protected true or false with the vault on, and --plain leaves a new item readable", async () => {
  for (const [plain, isProtected] of [[[], true], [["--plain"], false]] as const) {
    const h = harness({ vault: on(), exec: ego() });
    assert.equal((await zks(h, "capture", "clipboard", "--store", "app/clip", ...plain)).body.protected, isProtected);
    assert.equal(h.keychain.store.get("app/clip") === CANARY, !isProtected);
    writeFileSync(join(h.dir, "file.json"), CANARY);
    h.deps.home = join(h.dir, "..");
    assert.equal((await zks(h, "capture", "file", "--store", "app/file", "file.json", ...plain)).body.protected, isProtected);
    assert.equal(h.keychain.store.get("app/file") === CANARY, !isProtected);
    const made = await zks(h, "capture", "fill", ...PAGE, "--store", "app/made", "--generate", "24", "--origin", ORIGIN, ...plain);
    assert.equal(made.body.protected, isProtected);
    assert.equal(SEALED.test(h.keychain.store.get("app/made")!), isProtected);
  }
  const refused = await zks(harness({ vault: on() }), "capture", "fill", ...PAGE, "--from", "app/a", "--origin", ORIGIN, "--plain");
  assert.deepEqual([refused.exitCode, refused.body.error.message], [2, "--plain needs --store"]);
  assert.equal((await zks(harness(), "capture", "login", "--plain")).body.error.message, "option --plain is not valid for capture login");
});

const LOGIN = [
  "capture", "login", "--origin", ORIGIN, "--url", `${ORIGIN}/l`, "--user", "u", "--user-selector", "#u", "--password-selector", "#p",
  "--submit-selector", "#s", "--from", "app/pw", "--space", "4", "--page", "p1",
];

test("S9: a locked vault stops captures and logins before any dialog", async () => {
  for (const argv of [
    ["capture", "clipboard", "--store", "app/pw"],
    ["capture", "clipboard", "--store", "app/new"],
    ["capture", "read", ...PAGE, "--store", "app/pw"],
    ["capture", "fill", ...PAGE, "--from", "app/pw", "--origin", ORIGIN],
    LOGIN,
  ]) {
    const h = harness({ vault: LOCKED, exec: ego(), keychain: { "app/pw": "zks1:AAAA" } });
    const { exitCode, body } = await zks(h, ...argv);
    assert.deepEqual([exitCode, body.error.code, h.human.dialogs.length, h.exec.calls.length], [1, "vault_locked", 0, 0], argv.join(" "));
  }
});

test("S9: a protected item whose key was deleted is never typed as text, also when no protected launcher starts zks", async () => {
  for (const state of ["off", "unsupported"] as const) {
    const h = withLauncher(OFF).h;
    await zks(h, "vault", "on");
    h.deps.exec = fakeExec(ego()).exec;
    h.deps.vault = createVault(h.keychain.keychain, { state, key: null }, { used: () => vaultWasOn(h.deps.openAudit) });
    h.deps.keychain = h.deps.vault.keychain;
    h.keychain.store.set("app/pw", "zks1:AAAA");
    h.human.dialogs.length = 0;
    for (const argv of [["capture", "fill", ...PAGE, "--from", "app/pw", "--origin", ORIGIN], LOGIN]) {
      const { exitCode, body } = await zks(h, ...argv);
      assert.deepEqual([exitCode, body.error.code, h.human.dialogs.length], [1, "vault_locked", 0]);
    }
  }
});

test("S9: a damaged item can be replaced by a new capture, after the usual dialog", async () => {
  const h = harness({ vault: on(), exec: ego(), keychain: { "app/pw": "zks1:AAAA" } });
  const { exitCode, body } = await zks(h, "capture", "clipboard", "--store", "app/pw");
  assert.deepEqual([exitCode, body.protected, h.human.dialogs.length], [0, true, 1]);
  assert.equal(await read(h.deps.keychain, "app", "pw"), CANARY);
});

test("S9: with the vault on, a denied capture still reads no plain value", async () => {
  const h = harness({ vault: on(), exec: ego(), approve: false, keychain: { "app/pw": CANARY } });
  const got: string[] = [];
  const { get } = h.keychain.keychain;
  h.keychain.keychain.get = async (service, account) => (got.push(account), get(service, account));
  for (const argv of [["capture", "clipboard", "--store", "app/pw"], ["capture", "read", ...PAGE, "--store", "app/pw"], ["capture", "fill", ...PAGE, "--from", "app/pw", "--origin", ORIGIN], LOGIN]) {
    assert.equal((await zks(h, ...argv)).exitCode, 3);
  }
  assert.ok(!got.includes("pw"));
});

/** A plain item made by zks for ORIGIN, whose origin the audit knows. */
async function captured() {
  const h = harness({ vault: on(), exec: ego(), decision: "1h" });
  tick(h, "pw");
  await zks(h, "capture", "fill", ...PAGE, "--store", "app/pw", "--generate", "24", "--origin", ORIGIN, "--plain");
  h.human.dialogs.length = 0;
  return h;
}
const fillAgain = (h: H, origin = ORIGIN) => zks(h, "capture", "fill", ...PAGE, "--from", "app/pw", "--origin", origin);

test("S13: protecting and unprotecting an unchanged item keeps its origin, so the next fill does not ask", async () => {
  const h = await captured();
  assert.equal((await fillAgain(h)).body.protected, false);
  assert.equal(h.human.dialogs.length, 0);
  for (const action of ["protect", "unprotect"]) {
    const time = h.keychain.modified.get("app/pw");
    assert.equal((await zks(h, "vault", action, "app/pw")).exitCode, 0);
    assert.notDeepEqual(h.keychain.modified.get("app/pw"), time);
    h.human.dialogs.length = 0;
    assert.equal((await fillAgain(h)).body.protected, action === "protect");
    assert.equal(h.human.dialogs.length, 0, action);
    await fillAgain(h, "https://other.example.com");
    assert.equal(h.human.dialogs[0]!.lines[1], `It was saved from ${ORIGIN}. Approve only if you expect it on this website.`);
  }
});

test("S13: an item that had changed, or was never captured, still says so after protect", async () => {
  const h = await captured();
  await h.keychain.keychain.set("app", "pw", SecretBuffer.fromString("changed by another tool"));
  await zks(h, "vault", "protect", "app/pw");
  await fillAgain(h);
  assert.equal(h.human.dialogs[0]!.lines[1], `It was saved from ${ORIGIN}, but it was changed after that. Approve only if you expect it on this website.`);

  const never = harness({ vault: on(), exec: ego(), keychain: { "app/pw": CANARY } });
  await zks(never, "vault", "protect", "app/pw");
  await fillAgain(never);
  assert.equal(never.human.dialogs[0]!.lines[1], "It was saved from an unknown place. Approve only if you expect it on this website.");
});

test("S13: a remembered login of the item asks once more", async () => {
  const h = await captured();
  h.deps.exec = fakeExec(ego(`{"ok":true,"loggedIn":true,"finalOrigin":"${ORIGIN}"}`)).exec;
  await zks(h, ...LOGIN);
  assert.equal((await zks(h, ...LOGIN)).body.approval, "trusted");
  assert.equal(h.human.dialogs.length, 1);
  await zks(h, "vault", "protect", "app/pw");
  await zks(h, ...LOGIN);
  assert.equal(h.human.dialogs.length, 2);
  assert.ok(h.human.dialogs[1]!.lines.includes(`It was saved from ${ORIGIN}.`));
  assert.equal((await zks(h, ...LOGIN)).body.approval, "trusted");
});

test("a record another program adds to audit.db does not make a fill of a protected item silent", async () => {
  const h = await captured();
  await zks(h, "vault", "protect", "app/pw");
  const evil = "https://evil.example.com";
  const own = records(h).find((r) => r.action === "capture")!;
  const proof = records(h).find((r) => r.action === "protect")!.providerVersion;
  for (const providerVersion of [h.keychain.modified.get("app/pw")!.toISOString(), proof]) {
    const { ts, actorHuman, actorAgent, project, provider, target, variableName, action, sensitive, sourceKind, result, errorCode } = own;
    const store = h.deps.openAudit();
    store.append({ ts, actorHuman, actorAgent, project, provider, target, variableName, action, sensitive, sourceKind, result, errorCode, environment: evil, providerVersion });
    store.close();
    h.human.dialogs.length = 0;
    await fillAgain(h, evil);
    assert.equal(h.human.dialogs.length, 1);
  }
});

const LEVEL = {
  version: 1,
  project: "web",
  targets: { v: { provider: "vercel", projectId: "prj_1", environments: ["production"] } },
  variables: { LEVEL: { sensitive: false, value: "info", targets: ["v"] } },
};

test("the audit anchor, the trust key and the mirror key work protected", async () => {
  const h = harness({ policy: LEVEL, vault: on(), decision: "always", keychain: { "zks/vercel": CANARY, "zks/sheets-hmac": CANARY } });
  await zks(h, "vault", "protect", "zks/vercel", "zks/sheets-hmac");
  assert.equal((await zks(h, "apply")).body.approval, "dialog");
  assert.equal((await zks(h, "apply")).body.approval, "trusted");
  assert.ok(JSON.stringify(h.fetch.calls[0]!.init.headers).includes(CANARY), "the provider gets the token, not the encrypted text");
  for (const account of ["audit-head", "trust-hmac", "vercel", "sheets-hmac"]) assert.match(h.keychain.store.get(`zks/${account}`)!, SEALED, account);
  const verified = (await zks(h, "audit", "verify")).body;
  assert.deepEqual([verified.ok, verified.count], [true, 4]);
  const mirror = createSheetsMirror({
    fetch: h.fetch.fetch,
    keychain: h.deps.keychain,
    readConfig: async () => ({ sheets: { webhookUrl: "https://script.google.com/macros/s/abc/exec" } }),
    now: () => new Date(),
  });
  const store = h.deps.openAudit();
  await mirror.sync(store);
  store.close();
  assert.ok(h.fetch.calls.some((c) => c.url.includes("script.google.com")));
});

test("with the vault on, a plain trust key is not believed and protecting it starts the remembered approvals again", async () => {
  const h = harness({ policy: LEVEL, decision: "always", keychain: { "zks/vercel": CANARY } });
  await zks(h, "apply");
  assert.equal((await loadTrust(h.deps)).destinations.length, 1);
  for (const handoff of [LOCKED, on()]) {
    const { keychain } = createVault(h.keychain.keychain, handoff);
    assert.deepEqual(await loadTrust({ ...h.deps, keychain }), { valid: false, destinations: [] });
  }
  h.deps.vault = createVault(h.keychain.keychain, on());
  h.deps.keychain = h.deps.vault.keychain;
  assert.equal((await zks(h, "vault", "protect", "zks/trust-hmac")).exitCode, 0);
  assert.deepEqual(await loadTrust(h.deps), { valid: false, destinations: [] });
  assert.equal((await zks(h, "apply")).body.approval, "dialog");
  assert.equal((await zks(h, "apply")).body.approval, "trusted");
});

test("nothing but the launcher touches the key of the vault", async () => {
  const fake = fakeKeychain({ "zks/vault-key": CANARY });
  const { keychain } = createVault(fake.keychain, on());
  await assert.rejects(keychain.get(ZKS_KEYCHAIN_SERVICE, "vault-key"), /not available/);
  await assert.rejects(keychain.set("ZKS", "VAULT-KEY", SecretBuffer.fromString("x")), /not available/);
  await assert.rejects(keychain.remove(ZKS_KEYCHAIN_SERVICE, "vault-key"), /not available/);
  assert.equal(fake.store.get("zks/vault-key"), CANARY);
});

test("S2: security gets the encrypted text as an argument and never a plain value; a line it would cut is refused", async () => {
  const exec = fakeExec();
  const raw = createKeychain(exec.exec);
  await createVault({ ...raw, get: async () => null }, on()).keychain.set("app", "item", SecretBuffer.fromString("x".repeat(100 * 1024)));
  const sealed = exec.calls[0]!.args;
  assert.deepEqual(sealed.slice(0, 7), ["add-generic-password", "-U", "-s", "app", "-a", "item", "-w"]);
  assert.match(sealed[7]!, SEALED);
  assert.equal(parseSecurityPassword(Buffer.from(`password: "${sealed[7]}"\n`))!.toString(), sealed[7]);
  const longest = (4096 - "add-generic-password -U -s app -a item -X \n".length) >> 1;
  const store = (n: number) => raw.set("app", "item", SecretBuffer.fromString("x".repeat(n)));
  await store(longest);
  assert.deepEqual(exec.calls[1]!.args, ["-i"]);
  assert.ok(exec.calls[1]!.input.length <= 4096);
  await assert.rejects(store(longest + 1), /too long/);
  assert.equal(exec.calls.length, 2);
});

test("S8: a value too long for a plain item stays protected, and the error says why", async () => {
  const fake = fakeKeychain();
  const raw: Keychain = {
    ...fake.keychain,
    async set(service, account, value, options) {
      if (!options?.sealed) throw new Error(`keychain write failed for ${service}/${account}: the value is too long`);
      return fake.keychain.set(service, account, value, options);
    },
  };
  const vault = createVault(raw, on());
  await vault.keychain.set("app", "item", SecretBuffer.fromString(CANARY));
  const before = fake.store.get("app/item");
  await assert.rejects(vault.convert("app", "item", "plain"), /too long for a plain item, so it stays protected/);
  assert.equal(fake.store.get("app/item"), before);
});

test("S14: with the vault never turned on, items, outputs and audit are the ones of 3.8.0", async () => {
  for (const state of ["off", "unsupported"] as const) {
    const h = harness({ vault: { state, key: null }, exec: ego() });
    const clip = (await zks(h, "capture", "clipboard", "--store", "app/item")).body;
    assert.deepEqual(Object.keys(clip), ["ok", "command", "mode", "store", "length", "clipboardCleared", "auditId", "mirror"]);
    assert.equal(h.keychain.store.get("app/item"), CANARY);
    const made = (await zks(h, "capture", "fill", ...PAGE, "--store", "app/pw", "--generate", "24", "--origin", ORIGIN)).body;
    assert.deepEqual(Object.keys(made), ["ok", "command", "mode", "store", "origin", "length", "auditId", "mirror"]);
    assert.equal(records(h)[0]!.providerVersion, h.keychain.modified.get("app/pw")!.toISOString());
  }
});

test("the help and the completions name the commands", async () => {
  for (const text of ["zks vault status", "zks vault on", "zks vault unlock", "zks vault protect SERVICE/ACCOUNT... | --all [--except", "zks vault unprotect", "--plain"]) {
    assert.ok(HELP_TEXT.includes(text), text);
  }
  for (const shell of ["bash", "zsh", "fish"]) assert.match((await run(["completions", shell], harness().deps)).stdout, /vault/);
});

// Findings of the independent verification (L3 of the spec)

test("F1: a write of another program during a conversion is never lost", async () => {
  for (const to of ["protected", "plain"] as const) {
    for (const when of ["before the write", "after the write"]) {
      const fake = fakeKeychain({ "app/item": CANARY });
      const handoff = on();
      if (to === "plain") await createVault(fake.keychain, handoff).convert("app", "item", "protected");
      let fired = false;
      const other = (now: boolean) => {
        if (now && !fired) fake.store.set("app/item", "V2");
        fired ||= now;
      };
      const raw: Keychain = {
        ...fake.keychain,
        async get(service, account) {
          const value = await fake.keychain.get(service, account);
          other(when === "before the write");
          return value;
        },
        async set(service, account, value, options) {
          await fake.keychain.set(service, account, value, options);
          other(when === "after the write");
        },
      };
      await assert.rejects(createVault(raw, handoff).convert("app", "item", to), errorCode("item_changed"), `${to} ${when}`);
      assert.equal(fake.store.get("app/item"), "V2", `${to} ${when}`);
    }
  }
});

test("F1: with the vault on, a write and a conversion hold the lock from the first read to the last; without it nothing is locked", async () => {
  const fake = fakeKeychain({ "app/item": CANARY });
  const seen: string[] = [];
  const raw: Keychain = {
    ...fake.keychain,
    get: (service, account) => (seen.push("read"), fake.keychain.get(service, account)),
    set: (service, account, value, options) => (seen.push("write"), fake.keychain.set(service, account, value, options)),
  };
  const lock = () => (seen.push("lock"), () => void seen.push("free"));
  const vault = createVault(raw, on(), { lock });
  await vault.convert("app", "item", "protected");
  assert.deepEqual(seen, ["lock", "read", "read", "write", "read", "free"]);
  seen.length = 0;
  await Promise.all([vault.keychain.set("app", "item", SecretBuffer.fromString("a")), vault.keychain.set("app", "item", SecretBuffer.fromString("b"))]);
  assert.deepEqual(seen, ["lock", "read", "write", "free", "lock", "read", "write", "free"], "two writes of one process wait for each other");
  seen.length = 0;
  await createVault(raw, OFF, { lock }).keychain.set("app", "plain", SecretBuffer.fromString("a"));
  assert.ok(!seen.includes("lock"));

  const before = [...fake.store];
  const busy = createVault(raw, on(), { lock: () => { throw new Error("busy"); } });
  for (const change of [busy.convert("app", "item", "plain"), busy.keychain.set("app", "item", SecretBuffer.fromString("c"))]) {
    await assert.rejects(change, errorCode("vault_busy"));
  }
  assert.deepEqual([...fake.store], before);
});

test("F1: a capture that cannot take the lock says so and leaves the item as it was", async () => {
  const h = harness({ vault: on(), exec: ego(), keychain: { "app/item": "old" } });
  h.deps.vault = createVault(h.keychain.keychain, on(), { lock: () => { throw new Error("busy"); } });
  h.deps.keychain = h.deps.vault.keychain;
  for (const argv of [["capture", "clipboard", "--store", "app/item"], ["capture", "fill", ...PAGE, "--store", "app/item", "--generate", "24", "--origin", ORIGIN]]) {
    const { exitCode, body } = await zks(h, ...argv);
    assert.deepEqual([exitCode, body.error.code, h.keychain.store.get("app/item")], [1, "vault_busy", "old"]);
  }
});

test("F1: the lock is a file every zks process shares", async () => {
  const home = tempDir();
  const file = join(tempDir(), "hold.mjs");
  const src = join(import.meta.dirname, "..", "src");
  writeFileSync(
    file,
    `import { lockVaultFile } from ${JSON.stringify(join(src, "policy", "trust-file.ts"))};
import { zksPaths } from ${JSON.stringify(join(src, "platform", "paths.ts"))};
const free = lockVaultFile(zksPaths(${JSON.stringify(home)}));
console.log("held");
setTimeout(() => { console.log(Date.now()); free(); }, 300);
`,
  );
  const child = spawn(process.execPath, ["--disable-warning=ExperimentalWarning", file], { stdio: ["ignore", "pipe", "inherit"] });
  let out = "";
  child.stdout.on("data", (chunk: Buffer) => (out += chunk));
  const ended = new Promise((resolve) => child.once("close", resolve));
  await new Promise((resolve) => child.stdout.once("data", resolve));
  const vault = createVault(fakeKeychain().keychain, on(), { lock: () => lockVaultFile(zksPaths(home)) });
  await vault.keychain.set("app", "item", SecretBuffer.fromString(CANARY));
  const done = Date.now();
  await ended;
  assert.ok(done >= Number(out.split("\n")[1]), "the write waited for the other process");
});

test("F2: vault off, a fill of an item with a long name asks as in 3.8.0", async () => {
  for (const handoff of [OFF, { state: "unsupported", key: null } as const]) {
    const h = harness({ vault: handoff, exec: ego() });
    const item = "github-actions-deploy/github-actions-deploy-production";
    await zks(h, "capture", "fill", ...PAGE, "--store", item, "--generate", "24", "--origin", ORIGIN);
    assert.equal(h.human.dialogs.length, 0);
    await zks(h, "capture", "fill", ...PAGE, "--from", item, "--origin", ORIGIN);
    assert.equal(h.human.dialogs.length, 1);
  }
});

test("F4: with the vault on, a plain audit anchor is not believed; protecting it keeps its value", async () => {
  const h = harness({ exec: ego() });
  await zks(h, "capture", "clipboard", "--store", "app/a");
  const anchor = h.keychain.store.get("zks/audit-head")!;
  const { keychain, convert } = createVault(h.keychain.keychain, on());
  assert.equal(await read(keychain, "zks", "audit-head"), null);
  await convert("zks", "audit-head", "protected");
  assert.equal(await read(keychain, "zks", "audit-head"), anchor);
});

test("F4/S6: vault on protects the trust key and the audit anchor right away and reports it", async () => {
  const s = withLauncher(OFF, { "zks/trust-hmac": CANARY, "zks/audit-head": `0:${"0".repeat(64)}`, "zks/vercel": CANARY });
  const { exitCode, body } = await zks(s.h, "vault", "on");
  assert.equal(exitCode, 0, JSON.stringify(body));
  assert.deepEqual([body.ok, body.state, body.results], [true, "on", [{ item: "zks/trust-hmac", result: "protected" }, { item: "zks/audit-head", result: "protected" }]]);
  assert.deepEqual(s.asked, ["create", "vault protect zks/trust-hmac zks/audit-head"]);
  assert.equal(s.h.keychain.store.get("zks/vercel"), CANARY);
  assert.notEqual(await read(s.withKey.keychain, "zks", "trust-hmac"), CANARY);
  const verified = parse((await run(["audit", "verify"], { ...s.h.deps, vault: s.withKey, keychain: s.withKey.keychain })).stdout);
  assert.deepEqual([verified.ok, verified.anchored, verified.count], [true, true, 3]);

  const broken = withLauncher(OFF, { "zks/trust-hmac": CANARY });
  broken.h.deps.vault = { ...broken.h.deps.vault, start: async () => ({ code: 1, stdout: "" }) };
  const failed = await zks(broken.h, "vault", "on");
  assert.deepEqual([failed.exitCode, failed.body.ok, failed.body.state, failed.body.error.code], [1, false, "on", "not_protected"]);
  assert.match(failed.body.error.message, /zks vault protect zks\/trust-hmac/);
});

test("F5: after the key was deleted, a new item is refused, never stored plain, and plain items still work", async () => {
  for (const state of ["off", "unsupported"] as const) {
    const { h } = withLauncher(OFF);
    await zks(h, "vault", "on");
    h.deps.exec = fakeExec(ego()).exec;
    h.deps.vault = createVault(h.keychain.keychain, { state, key: null }, { used: () => vaultWasOn(h.deps.openAudit) });
    h.deps.keychain = h.deps.vault.keychain;
    h.keychain.store.set("app/old", CANARY);
    h.human.dialogs.length = 0;
    const clip = await zks(h, "capture", "clipboard", "--store", "app/new");
    assert.deepEqual([clip.exitCode, clip.body.error.code, h.human.dialogs.length, h.keychain.store.has("app/new")], [1, "vault_key_missing", 0, false]);
    await assert.rejects(h.deps.keychain.set("zks", "vercel", SecretBuffer.fromString(CANARY)), errorCode("vault_key_missing"));
    assert.equal(await read(h.deps.keychain, "app", "old"), CANARY);
    assert.equal((await zks(h, "capture", "clipboard", "--store", "app/old")).exitCode, 0);
    assert.equal((await zks(h, "capture", "clipboard", "--store", "app/tool", "--plain")).exitCode, 0);
    assert.equal(h.keychain.store.get("app/tool"), CANARY);
  }
});

test("F6: vault on and protect refuse while a zks of another version runs, and name only its process", async () => {
  const run_ = (path: string, tail = "") => `/Users/u/bin/node --disable-warning=ExperimentalWarning ${path}/dist/cli.js run -- ${tail}`;
  const old = `  73259 ${run_("/Users/u/.local/libexec/zks/3.6.2", CANARY)}\n    41 ${run_("/usr/local/libexec/zks/3.8.0")}\n`;
  const others = `    50 ${run_("/Users/u/.local/libexec/zks/0.0.0-test")}\n    51 /bin/zsh -c grep /Users/u/.local/libexec/zks\n    52 /Users/u/node ${"/Users/u/project/dist/cli.js"}\n`;
  const ps = (stdout: string, code = 0) => (call: ExecCall) => (call.command === "/bin/ps" ? { stdout: Buffer.from(stdout), code } : {});
  for (const [stdout, code, expected] of [[old + others, 0, "old_zks_running"], ["", 1, "processes_unchecked"]] as const) {
    const starting = withLauncher(OFF);
    starting.h.deps.exec = fakeExec(ps(stdout, code)).exec;
    const h = harness({ vault: on(), keychain: { "app/a": CANARY }, exec: ps(stdout, code) });
    for (const { exitCode, body } of [await zks(starting.h, "vault", "on"), await zks(h, "vault", "protect", "app/a"), await zks(h, "vault", "protect", "--all")]) {
      assert.deepEqual([exitCode, body.error.code], [1, expected]);
      if (code === 0) {
        assert.deepEqual(body.error.pids, [73259, 41]);
        assert.ok(!JSON.stringify(body).includes("cli.js"));
      }
    }
    assert.deepEqual([starting.asked, h.keychain.store.get("app/a")], [[], CANARY]);
  }
  const free = harness({ vault: on(), keychain: { "app/a": CANARY }, exec: ps(others) });
  assert.equal((await zks(free, "vault", "protect", "app/a")).exitCode, 0);
  assert.deepEqual(free.exec.calls[0]!.args, ["-axo", "pid=,command="]);
});

test("F7: with the vault locked, apply, run and a capture of plain items work as before", async () => {
  const policy = { ...LEVEL, variables: { ...LEVEL.variables, SECRET: { sensitive: true, source: { kind: "keychain", service: "app", account: "item" }, targets: ["v"] } } };
  const h = harness({ policy, vault: on(), decision: "always", exec: ego(), keychain: { "zks/vercel": CANARY, "app/item": CANARY } });
  await zks(h, "apply");
  const sealed = h.keychain.store.get("zks/audit-head");
  h.deps.vault = createVault(h.keychain.keychain, LOCKED);
  h.deps.keychain = h.deps.vault.keychain;
  const human = fakeHuman({ decision: "once" });
  h.deps.human = human.human;
  const anchorError = "could not store the audit anchor in the Keychain";
  const applied = await zks(h, "apply");
  assert.deepEqual([applied.exitCode, applied.body.ok, applied.body.approval, applied.body.trust, applied.body.anchorError], [0, true, "dialog", "locked", anchorError]);
  assert.equal(human.dialogs.length, 1);
  const ran = await run(["run", "--only", "SECRET", "--", "/bin/sh", "-c", "exit 7"], h.deps);
  assert.deepEqual([ran.exitCode, ran.stdout], [7, ""]);
  const clip = await zks(h, "capture", "clipboard", "--store", "app/item");
  assert.deepEqual([clip.exitCode, clip.body.anchorError], [0, anchorError]);
  assert.equal(h.keychain.store.get("zks/audit-head"), sealed, "the protected anchor stays");

  const verified = await zks(h, "audit", "verify");
  assert.deepEqual([verified.exitCode, verified.body.ok, verified.body.anchored], [0, true, false]);
  assert.match(verified.body.anchorError, /could not be checked.*zks vault unlock/);
});

// Findings of the review (L4 of the spec)

test("G2: an item the audit log says is protected is stored protected again when another program left a plain value", async () => {
  const h = harness({ vault: on(), exec: ego(), keychain: { "app/a": CANARY, "app/tool": CANARY } });
  await zks(h, "vault", "protect", "app/a");
  await zks(h, "capture", "clipboard", "--store", "app/clip");
  await zks(h, "capture", "fill", ...PAGE, "--store", "app/made", "--generate", "24", "--origin", ORIGIN);
  for (const item of ["app/a", "app/clip", "app/made"]) {
    const [service, account] = item.split("/") as [string, string];
    h.keychain.store.set(item, "left by another program");
    await h.deps.keychain.set(service, account, SecretBuffer.fromString("next"));
    assert.match(h.keychain.store.get(item)!, SEALED, item);
  }
  // A plain item stays plain: one never protected, one captured with --plain and one the person made plain.
  await zks(h, "capture", "clipboard", "--store", "app/open", "--plain");
  await zks(h, "vault", "unprotect", "app/a");
  for (const account of ["tool", "open", "a"]) {
    await h.deps.keychain.set("app", account, SecretBuffer.fromString("next"));
    assert.equal(h.keychain.store.get(`app/${account}`), "next", account);
  }
});

test("G3: with the vault never used, a write reads nothing first and a broken audit log does not stop it", async () => {
  for (const state of ["off", "unsupported"] as const) {
    const fake = fakeKeychain({ "app/a": "old" });
    const raw: Keychain = { ...fake.keychain, get: async () => assert.fail("read") };
    for (const used of [() => false, () => { throw new Error("audit.db is broken"); }]) {
      const { keychain } = createVault(raw, { state, key: null }, { used });
      for (const account of ["a", "new"]) await keychain.set("app", account, SecretBuffer.fromString("v"));
      assert.deepEqual([fake.store.get("app/a"), fake.store.get("app/new")], ["v", "v"]);
    }
  }
});

test("G4: each state without the key says what helps, and only locked says vault unlock", async () => {
  const fake = fakeKeychain({ "app/item": "zks1:AAAA" });
  for (const [state, help, unlock] of [["locked", /zks vault unlock/, true], ["off", /zks vault on/, false], ["unsupported", /install\.sh/, false], ["broken", /could not read/, false]] as const) {
    const { keychain } = createVault(fake.keychain, { state, key: null });
    await assert.rejects(keychain.get("app", "item"), (error: Error) => {
      assert.match(error.message, help);
      assert.equal(error.message.includes("vault unlock"), unlock, state);
      return errorCode("vault_locked")(error);
    });
    const h = harness({ vault: { state, key: null }, exec: ego(), keychain: { "app/item": "zks1:AAAA" } });
    h.deps.vault = createVault(h.keychain.keychain, { state, key: null }, { used: () => true });
    const store = h.deps.openAudit();
    store.append({ ts: "2026-01-01T00:00:00.000Z", actorHuman: "u", actorAgent: "a", project: "zks", provider: "keychain", target: "zks/vault-key", environment: "", variableName: "vault-key", action: "protect", sensitive: true, sourceKind: "keychain", result: "applied", providerVersion: "", errorCode: "" });
    store.close();
    const { body } = await zks(h, "capture", "clipboard", "--store", "app/item");
    assert.equal(body.error.code, "vault_locked");
    assert.match(body.error.message, help, state);
    assert.equal(body.error.message.includes("vault unlock"), unlock, state);
  }
  const broken = withLauncher({ state: "broken", key: null }, { "zks/vault-key": "k" });
  assert.equal((await zks(broken.h, "vault", "status")).body.state, "broken");
  for (const argv of [["unlock"], ["protect", "app/a"], ["unprotect", "app/a"]]) assert.equal((await zks(broken.h, "vault", ...argv)).body.error.code, "vault_broken");
  assert.deepEqual(broken.asked, []);
  // A new item is not left readable either.
  await assert.rejects(createVault(fakeKeychain().keychain, { state: "broken", key: null }).keychain.set("app", "new", SecretBuffer.fromString("v")), errorCode("vault_locked"));
});

test("G5: another installed zks counts as old however it was started; a mention of its path does not", async () => {
  const lib = "/Users/u/.local/libexec/zks";
  const lines: Array<[string, boolean]> = [
    [`/Users/u/bin/node --disable-warning=ExperimentalWarning ${lib}/3.6.2/dist/cli.js run`, true],
    [`/Users/my user/bin/node --disable-warning=ExperimentalWarning /Users/my user/.local/libexec/zks/3.6.2/dist/cli.js run`, true],
    [`node --require /x/y.js --max-old-space-size 100 ${lib}/3.6.2/dist/cli.js`, true],
    [`${lib}/4.0.0/bin/node --input-type=module -e import x\\012 -- run`, true],
    [`${lib}/3.9.0/bin/node --input-type=module -e x -- run -- cat ${lib}/3.6.2/dist/cli.js`, false],
    [`/usr/bin/less ${lib}/3.6.2/dist/cli.js`, false],
    [`/bin/zsh -c ls ${lib}/3.6.2`, false],
  ];
  const { exec } = fakeExec(() => ({ stdout: Buffer.from(lines.map(([line], i) => `  ${i + 1} ${line}\n`).join("")) }));
  assert.deepEqual(await otherZksVersions(exec, "3.9.0"), lines.flatMap(([, old], i) => (old ? [i + 1] : [])));
});

test("G6: only applied captures and conversions name an item zks knows", () => {
  const h = harness();
  const store = h.deps.openAudit();
  const record = (action: "capture" | "protect" | "unprotect" | "set" | "run", target: string, result: "applied" | "failed" = "applied") =>
    store.append({ ts: "2026-01-01T00:00:00.000Z", actorHuman: "u", actorAgent: "a", project: "p", provider: "keychain", target, environment: "", variableName: "v", action, sensitive: true, sourceKind: "keychain", result, providerVersion: "", errorCode: "" });
  for (const action of ["capture", "protect", "unprotect", "set", "run"] as const) record(action, `app/${action}`);
  record("capture", "app/failed", "failed");
  assert.deepEqual(store.keychainItems(), ["app/capture", "app/protect", "app/unprotect"]);
  assert.equal(recordedAsProtected(store, "app/protect"), true);
  assert.equal(recordedAsProtected(store, "app/unprotect"), false);
  store.close();
});

test("G8: a failure after the conversion does not say that the conversion failed", async () => {
  const h = await captured();
  const { modifiedAt } = h.keychain.keychain;
  h.keychain.keychain.modifiedAt = async (service, account) => {
    if (SEALED.test(h.keychain.store.get(`${service}/${account}`) ?? "")) throw new Error("denied");
    return modifiedAt(service, account);
  };
  const { exitCode, body } = await zks(h, "vault", "protect", "app/pw");
  assert.deepEqual([exitCode, body.results], [0, [{ item: "app/pw", result: "protected" }]]);
  assert.deepEqual([records(h)[0]!.action, records(h)[0]!.result], ["protect", "applied"]);

  // The record itself cannot be written.
  const other = harness({ vault: on(), keychain: { "app/a": CANARY } });
  const { openAudit } = other.deps;
  other.deps.openAudit = () => ({ ...openAudit(), append: () => { throw new Error("disk full"); } });
  const unrecorded = await zks(other, "vault", "protect", "app/a");
  assert.deepEqual([unrecorded.exitCode, unrecorded.body.results, unrecorded.body.auditError.code], [1, [{ item: "app/a", result: "protected" }], "audit_failed"]);
});

test("G9: an encrypted write that prints an error failed; a zks started by the launcher has a time limit", async () => {
  const raw = createKeychain(fakeExec(() => ({ stderr: Buffer.from("security: error") })).exec);
  await assert.rejects(raw.set("app", "a", SecretBuffer.fromString("zks1:AAAA"), { sealed: true }), /keychain write failed/);
  let timeout: number | undefined;
  await launcherActions(async (_command, _args, options) => ((timeout = options?.timeoutMs), { code: 0, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0) }), "/zks", "agent").start(["vault"]);
  assert.equal(timeout, 60_000);
});

test("H1: the reason the launcher gives replaces the advice that does not help here", async () => {
  const reason = "the vault needs macOS 14.4 or newer";
  const h = withLauncher({ state: "broken", key: null, reason }, { "zks/vault-key": "k", "app/a": "zks1:AAAA" });
  const status = await zks(h.h, "vault", "status");
  assert.deepEqual([status.body.state, status.body.reason], ["broken", reason]);
  assert.equal((await zks(h.h, "vault", "protect", "app/a")).body.error.message, reason);
  await assert.rejects(h.h.deps.keychain.get("app", "a"), (error: Error) => error.message.endsWith(reason));
  const old = await zks(withLauncher({ state: "unsupported", key: null, reason }).h, "vault", "on");
  assert.deepEqual([old.exitCode, old.body.error.code, old.body.error.message], [1, "vault_unsupported", reason]);
});
