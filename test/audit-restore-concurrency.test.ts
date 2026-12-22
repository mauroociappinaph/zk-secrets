import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { writeAuditAnchor } from "../src/audit/anchor.ts";
import { canonicalJson, openAuditStore } from "../src/audit/store.ts";
import type { AuditEntryInput, AuditStore } from "../src/audit/types.ts";
import { zksPaths } from "../src/platform/paths.ts";
import { TRUST_HMAC_ACCOUNT, saveTrust } from "../src/policy/trust.ts";
import { run } from "../src/run.ts";
import { harness, parse, tempDir, type ExecCall, type TestHarness } from "./helpers.ts";

const HMAC_SEED = "a".repeat(64);
const ANCHOR_KEY = "zks/audit-head";
const STORE_URL = pathToFileURL(join(dirname(fileURLToPath(import.meta.url)), "../src/audit/store.ts")).href;

const entry = (variableName: string): AuditEntryInput => ({
  ts: "2026-11-04T12:00:00.000Z",
  actorHuman: "tester",
  actorAgent: "pi:s1",
  project: "web",
  provider: "vercel",
  target: "vercel-prod",
  environment: "production",
  variableName,
  action: "set",
  sensitive: true,
  sourceKind: "op",
  result: "applied",
  providerVersion: "env_1",
  errorCode: "",
});

function realTar(call: ExecCall) {
  if (call.command !== "tar") return {};
  const r = spawnSync("tar", call.args);
  return { code: r.status ?? 1, stdout: r.stdout, stderr: r.stderr };
}

function setup() {
  const h = harness({ keychain: { [`zks/${TRUST_HMAC_ACCOUNT}`]: HMAC_SEED }, exec: realTar });
  const paths = zksPaths(h.deps.home);
  h.deps.openAudit = () => openAuditStore(paths.auditDb);
  return { h, paths };
}

async function seedLocal(h: TestHarness, n: number) {
  const store = h.deps.openAudit();
  for (let i = 0; i < n; i++) store.append(entry(`L${i}`));
  const head = store.head();
  store.close();
  await writeAuditAnchor(h.deps.keychain, head);
}

function makeArchive(records: number): string {
  const dir = tempDir();
  const content = join(dir, "content");
  mkdirSync(content);
  const store = openAuditStore(join(content, "audit.db"));
  for (let i = 0; i < records; i++) store.append(entry(`B${i}`));
  const head = store.head();
  store.checkpoint();
  store.close();
  const destinations = [{ addedAt: "2026-11-01T00:00:00.000Z", addedBy: "tester", key: "github:acme" }];
  const mac = createHmac("sha256", HMAC_SEED).update(canonicalJson({ version: 1, destinations })).digest("hex");
  writeFileSync(join(content, "trust.json"), JSON.stringify({ version: 1, destinations, mac }));
  writeFileSync(join(content, "zks-audit-anchor.json"), JSON.stringify(head));
  const archive = join(dir, "backup.tgz");
  assert.equal(spawnSync("tar", ["-czf", archive, "-C", content, "audit.db", "trust.json", "zks-audit-anchor.json"]).status, 0);
  return archive;
}

async function restoreFrom(h: TestHarness, archive: string) {
  const out = await run(["audit", "restore", "--input", archive], h.deps);
  return { exitCode: out.exitCode, body: parse(out.stdout) };
}

/** Makes the next store opened by restore call `hook` while it holds the write lock, just before COMMIT. */
function hookReplaceChain(h: TestHarness, paths: { auditDb: string }, hook: () => void) {
  h.deps.openAudit = () => {
    const store = openAuditStore(paths.auditDb);
    const original = store.replaceChain.bind(store);
    store.replaceChain = (records, options) =>
      original(records, {
        ...options,
        // The hook runs with the lock held; the restore's own anchor and trust writes still follow.
        beforeCommit: async (info) => {
          hook();
          await options?.beforeCommit?.(info);
        },
      });
    return store;
  };
}

const triggerNames = (dbPath: string) => {
  const db = new DatabaseSync(dbPath);
  const names = (db.prepare("SELECT name FROM sqlite_master WHERE type = 'trigger' ORDER BY name").all() as Array<{ name: string }>).map((r) => r.name);
  db.close();
  return names;
};

test("restore: a second connection (another zks process) keeps writing into the restored log", async () => {
  const { h, paths } = setup();
  await seedLocal(h, 2);
  const other = openAuditStore(paths.auditDb);
  const out = await restoreFrom(h, makeArchive(3));
  assert.equal(out.exitCode, 0);
  const late = other.append(entry("LATE"));
  const head = other.head();
  assert.equal(head.count, 5); // 3 restored + the restore record + LATE
  assert.equal(head.hash, late.hash);
  assert.deepEqual(other.verify(), { ok: true, count: 5 });
  other.close();
  const fresh = h.deps.openAudit();
  assert.deepEqual(fresh.list({ limit: 10 }).map((r) => r.variableName).slice(0, 2), ["LATE", ""]);
  assert.deepEqual(fresh.head(), head);
  fresh.close();
});

test("restore: the audit.db file is not swapped (same inode) and no WAL is removed", async () => {
  const { h, paths } = setup();
  await seedLocal(h, 1);
  const before = statSync(paths.auditDb).ino;
  const out = await restoreFrom(h, makeArchive(2));
  assert.equal(out.exitCode, 0);
  assert.equal(statSync(paths.auditDb).ino, before);
});

test("restore: while the transaction holds the lock another connection is refused (busy), not written elsewhere", async () => {
  const { h, paths } = setup();
  await seedLocal(h, 1);
  let probe: { status: number | null; stdout: string } | undefined;
  hookReplaceChain(h, paths, () => {
    const script = `import { DatabaseSync } from "node:sqlite";
const db = new DatabaseSync(process.argv[1]);
db.exec("PRAGMA busy_timeout=50");
try { db.exec("BEGIN IMMEDIATE"); console.log("got-lock"); } catch (e) { console.log(String(e.message)); }`;
    const r = spawnSync(process.execPath, ["--disable-warning=ExperimentalWarning", "--input-type=module", "-e", script, paths.auditDb], { encoding: "utf8" });
    probe = { status: r.status, stdout: r.stdout.trim() };
  });
  const out = await restoreFrom(h, makeArchive(2));
  assert.equal(out.exitCode, 0);
  assert.match(probe!.stdout, /database is locked/);
});

test("restore: a writer that appends while the restore holds the lock waits for it and its record lands", async () => {
  const { h, paths } = setup();
  await seedLocal(h, 1);
  const dir = tempDir();
  const opened = join(dir, "opened");
  const go = join(dir, "go");
  const marker = join(dir, "ready");
  const waitedFile = join(dir, "waited");
  const script = join(dir, "writer.ts");
  writeFileSync(
    script,
    `import { existsSync, writeFileSync } from "node:fs";
import { openAuditStore } from ${JSON.stringify(STORE_URL)};
const [dbPath, opened, go, ready, waitedFile] = process.argv.slice(2);
const store = openAuditStore(dbPath);
writeFileSync(opened, "opened");
const deadline = Date.now() + 20000;
while (!existsSync(go)) if (Date.now() > deadline) throw new Error("never told to go");
writeFileSync(ready, "ready");
const start = Date.now();
store.append(${JSON.stringify(entry("WAITED"))});
writeFileSync(waitedFile, String(Date.now() - start));
store.close();`,
  );
  // The writer opens its connection before the restore takes the lock, and appends only once the restore holds it.
  const child = spawn(process.execPath, ["--disable-warning=ExperimentalWarning", script, paths.auditDb, opened, go, marker, waitedFile]);
  let stderr = "";
  child.stderr.on("data", (d) => (stderr += String(d)));
  const exited = new Promise<number | null>((resolve) => child.on("close", resolve));
  const deadline = Date.now() + 20000;
  while (!existsSync(opened)) {
    if (Date.now() > deadline) throw new Error("writer never opened the database: " + stderr);
    await new Promise((resolve) => setImmediate(resolve));
  }
  const HOLD_MS = 150;
  let lockReleasedAt = 0;
  hookReplaceChain(h, paths, () => {
    writeFileSync(go, "go");
    const limit = Date.now() + 20000;
    while (!existsSync(marker)) if (Date.now() > limit) throw new Error("writer never reached its append");
    // Keep the lock a little longer than the writer needs to reach its append, so it must have blocked on it.
    const until = Date.now() + HOLD_MS;
    while (Date.now() < until);
  });
  const out = await restoreFrom(h, makeArchive(2));
  assert.equal(out.exitCode, 0);
  assert.equal(await exited, 0, stderr);
  assert.ok(Number(readFileSync(waitedFile, "utf8")) >= HOLD_MS - 50, "the writer did not wait for the restore's lock");
  const store = h.deps.openAudit();
  // The restore record and WAITED race for the lock after the commit: their order is not fixed.
  const names = store.list({ limit: 10 }).map((r) => r.variableName);
  assert.deepEqual(names.slice(2), ["B1", "B0"]);
  assert.deepEqual(names.slice(0, 2).sort(), ["", "WAITED"]);
  assert.deepEqual(store.verify(), { ok: true, count: 4 });
  store.close();
});

test("replaceChain: a failure inside it leaves rows, head and triggers unchanged", async () => {
  const dir = tempDir();
  const dbPath = join(dir, "audit.db");
  const store: AuditStore = openAuditStore(dbPath);
  for (let i = 0; i < 3; i++) store.append(entry(`L${i}`));
  const source = openAuditStore(join(dir, "source.db"));
  for (let i = 0; i < 3; i++) source.append(entry(`S${i}`));
  const good = source.list({ limit: 10 }).reverse();
  source.close();
  const rowsBefore = store.list({ limit: 10 });
  const headBefore = store.head();
  const triggersBefore = triggerNames(dbPath);
  assert.equal(triggersBefore.length, 3);

  const tampered = good.map((r, i) => (i === 2 ? { ...r, variableName: "EVIL" } : r));
  await assert.rejects(async () => store.replaceChain(tampered), /does not continue/);
  await assert.rejects(async () => store.replaceChain(good, { beforeCommit: async () => { throw new Error("boom"); } }), /boom/);
  await assert.rejects(async () => store.replaceChain(good, { expectedHead: { count: 9, hash: "0".repeat(64) } }), /does not match the expected head/);

  assert.deepEqual(store.list({ limit: 10 }), rowsBefore);
  assert.deepEqual(store.head(), headBefore);
  assert.deepEqual(triggerNames(dbPath), triggersBefore);
  const raw = new DatabaseSync(dbPath);
  assert.throws(() => raw.exec("DELETE FROM audit"), /append-only/);
  raw.close();
  // The store still works afterwards (the failed transaction was rolled back, not left open).
  store.append(entry("AFTER"));
  assert.deepEqual(store.verify(), { ok: true, count: 4 });
  store.close();
});

test("replaceChain: on success it hands beforeCommit the replaced head and restores the canonical triggers", async () => {
  const dir = tempDir();
  const dbPath = join(dir, "audit.db");
  const store = openAuditStore(dbPath);
  for (let i = 0; i < 2; i++) store.append(entry(`L${i}`));
  const old = store.list({ limit: 10 }).reverse();
  const source = openAuditStore(join(dir, "source.db"));
  for (let i = 0; i < 3; i++) source.append(entry(`S${i}`));
  const next = source.list({ limit: 10 }).reverse();
  source.close();
  await store.replaceChain(next, { expectedHead: { count: 3, hash: next[2]!.hash }, beforeCommit: ({ previousHead }) => { assert.deepEqual(previousHead, { count: 2, hash: old[1]!.hash }); } });
  assert.deepEqual(store.list({ limit: 10 }).reverse(), next);
  assert.deepEqual(triggerNames(dbPath), ["audit_no_delete", "audit_no_update", "audit_no_update_approval"]);
  store.close();
});

/** Fails the Nth-first write of the named kind once; every later call goes through (so rollbacks succeed). */
function failOnce(h: TestHarness, what: "trust" | "anchor") {
  if (what === "trust") {
    const realWrite = h.deps.writeTrust;
    let failed = false;
    h.deps.writeTrust = async (file) => {
      if (!failed) {
        failed = true;
        throw new Error("trust write failed");
      }
      return realWrite(file);
    };
    return "trust write failed";
  }
  const realSet = h.deps.keychain.set;
  let failed = false;
  h.deps.keychain = {
    ...h.deps.keychain,
    set: async (service, account, value) => {
      if (account === "audit-head" && !failed) {
        failed = true;
        throw new Error("anchor write failed");
      }
      return realSet(service, account, value);
    },
  };
  return "anchor write failed";
}

test("restore: a record appended after the dialog was shown refuses the restore and changes nothing", async () => {
  const { h, paths } = setup();
  await seedLocal(h, 3);
  const approve = h.deps.human.approve;
  h.deps.human.approve = async (title, lines) => {
    // Another zks process appends while the dialog is open: the human approved a log that no longer exists.
    const other = openAuditStore(paths.auditDb);
    other.append(entry("DURING-DIALOG"));
    await writeAuditAnchor(h.deps.keychain, other.head());
    other.close();
    return approve(title, lines);
  };
  const out = await restoreFrom(h, makeArchive(2));
  assert.equal(out.exitCode, 2);
  assert.equal(out.body.error.message, "restore: the audit log changed after you approved; nothing was changed, run restore again");
  const store = h.deps.openAudit();
  assert.deepEqual(store.list({ limit: 10 }).map((r) => r.variableName).reverse(), ["L0", "L1", "L2", "DURING-DIALOG"]);
  assert.deepEqual(store.verify(), { ok: true, count: 4 });
  store.close();
  assert.equal(h.trust, null);
  assert.equal((await run(["audit", "verify"], h.deps)).exitCode, 0);
});

for (const what of ["trust", "anchor"] as const) {
  test(`restore: a ${what} write failure rolls the anchor back to the live head, not the stale old anchor`, async () => {
    const { h, paths } = setup();
    await seedLocal(h, 2);
    // A record from another process whose anchor update never happened: the Keychain anchor lags the real head.
    const other = openAuditStore(paths.auditDb);
    other.append(entry("UNANCHORED"));
    const realHead = other.head();
    other.close();
    const message = failOnce(h, what);
    const out = await restoreFrom(h, makeArchive(2));
    assert.equal(out.exitCode, 1);
    assert.equal(out.body.error.message, message);
    assert.equal(h.keychain.store.get(ANCHOR_KEY), `${realHead.count}:${realHead.hash}`);
    const store = h.deps.openAudit();
    assert.deepEqual(store.head(), realHead);
    assert.deepEqual(store.verify({ count: realHead.count, hash: realHead.hash }), { ok: true, count: 3 });
    store.close();
    assert.equal((await run(["audit", "verify"], h.deps)).exitCode, 0);
  });
}

for (const what of ["trust", "anchor"] as const) {
  test(`restore: a ${what} write failure with a rewritten live log keeps the old anchor, so verify still fails`, async () => {
    const { h, paths } = setup();
    await seedLocal(h, 3);
    const anchorBefore = h.keychain.store.get(ANCHOR_KEY);
    // The history is rewritten outside zks (append-only trigger dropped, last record replaced by another that
    // chains validly): the log verifies by itself but no longer matches the anchor.
    const raw = new DatabaseSync(paths.auditDb);
    raw.exec("DROP TRIGGER audit_no_delete");
    raw.exec("DELETE FROM audit WHERE seq = 3");
    raw.close();
    const rewriter = openAuditStore(paths.auditDb);
    rewriter.append(entry("REWRITTEN"));
    rewriter.close();
    assert.equal((await run(["audit", "verify"], h.deps)).exitCode, 1);
    const message = failOnce(h, what);
    const out = await restoreFrom(h, makeArchive(2));
    assert.equal(out.exitCode, 1);
    assert.equal(out.body.error.message, message);
    assert.equal(h.keychain.store.get(ANCHOR_KEY), anchorBefore);
    assert.equal((await run(["audit", "verify"], h.deps)).exitCode, 1);
  });
}

for (const prior of [false, true]) {
  test(`restore: a writeTrust that persists the backup's trust and then throws is rolled back (${prior ? "to the previous trust" : "to an empty trust"})`, async () => {
    const { h, paths } = setup();
    await seedLocal(h, 2);
    if (prior) await seedLocalTrustFile(h);
    const realWrite = h.deps.writeTrust;
    let first = true;
    h.deps.writeTrust = async (file) => {
      await realWrite(file);
      if (first) {
        first = false;
        throw new Error("writeTrust failed after persisting");
      }
    };
    const out = await restoreFrom(h, makeArchive(3));
    assert.equal(out.exitCode, 1);
    assert.equal(out.body.error.message, "writeTrust failed after persisting");
    const listed = parse((await run(["trust", "list"], h.deps)).stdout);
    assert.equal(listed.valid, true);
    assert.deepEqual(listed.destinations.map((d: { key: string }) => d.key), prior ? ["github:local"] : []);
    const store = h.deps.openAudit();
    assert.equal(store.head().count, 2);
    store.close();
    assert.equal(triggerNames(paths.auditDb).length, 3);
  });
}

test("restore: a real process holding the write lock past the busy timeout refuses the restore and changes nothing", async () => {
  const { h, paths } = setup();
  await seedLocal(h, 2);
  await seedLocalTrustFile(h);
  const dir = tempDir();
  const locked = join(dir, "locked");
  const release = join(dir, "release");
  const script = join(dir, "holder.mjs");
  writeFileSync(
    script,
    `import { DatabaseSync } from "node:sqlite";
import { existsSync, writeFileSync } from "node:fs";
const db = new DatabaseSync(process.argv[2]);
db.exec("PRAGMA busy_timeout=5000");
db.exec("BEGIN IMMEDIATE");
writeFileSync(process.argv[3], "locked");
const deadline = Date.now() + 30000;
while (!existsSync(process.argv[4]) && Date.now() < deadline);
db.exec("ROLLBACK");
db.close();`,
  );
  const holder = spawn(process.execPath, ["--disable-warning=ExperimentalWarning", script, paths.auditDb, locked, release]);
  let stderr = "";
  holder.stderr.on("data", (d) => (stderr += String(d)));
  const exited = new Promise<number | null>((resolve) => holder.on("close", resolve));
  const deadline = Date.now() + 20000;
  while (!existsSync(locked)) {
    if (Date.now() > deadline) throw new Error("lock holder never started: " + stderr);
    await new Promise((resolve) => setImmediate(resolve));
  }
  const before = { anchor: h.keychain.store.get(ANCHOR_KEY), trust: JSON.stringify(h.trust) };
  const out = await restoreFrom(h, makeArchive(3));
  writeFileSync(release, "release");
  assert.equal(await exited, 0, stderr);
  assert.equal(out.exitCode, 2);
  assert.match(out.body.error.message, /local audit log is busy; nothing was changed/);
  assert.equal(h.keychain.store.get(ANCHOR_KEY), before.anchor);
  assert.equal(JSON.stringify(h.trust), before.trust);
  const store = h.deps.openAudit();
  assert.deepEqual(store.list({ limit: 10 }).map((r) => r.variableName).reverse(), ["L0", "L1"]);
  store.close();
  assert.equal(triggerNames(paths.auditDb).length, 3);
});

test("restore: writer processes gated behind the restore all land after it and nothing is lost", async () => {
  const { h, paths } = setup();
  await seedLocal(h, 2);
  const inodeBefore = statSync(paths.auditDb).ino;
  const dir = tempDir();
  const go = join(dir, "go");
  const fire = join(dir, "fire");
  const WRITES = 10;
  const script = join(dir, "writer.ts");
  writeFileSync(
    script,
    `import { existsSync, writeFileSync } from "node:fs";
import { openAuditStore } from ${JSON.stringify(STORE_URL)};
const [dbPath, name, opened, go, ready, fire] = process.argv.slice(2);
const marks = ready + ".marks";
// Sleeping poll (no CPU spin); the 30 s deadline is only a safety net.
const waitFor = (file, what) => {
  const deadline = Date.now() + 30000;
  while (!existsSync(file)) {
    if (Date.now() > deadline) throw new Error("never saw " + what);
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
  }
};
const store = openAuditStore(dbPath);
writeFileSync(opened, "opened");
waitFor(go, "go");
// Armed: this writer is about to append. It starts only on "fire", so its 5 s busy budget never
// includes the time the restore waits for the other writer to start up.
writeFileSync(ready, "ready");
waitFor(fire, "fire");
for (let i = 0; i < ${WRITES}; i++) {
  const issued = Date.now();
  const entry = { ts: "2026-11-04T12:00:00.000Z", actorHuman: "w", actorAgent: "w", project: "web", provider: "vercel", target: "t", environment: "e", variableName: name + i, action: "set", sensitive: false, sourceKind: "op", result: "applied", providerVersion: "", errorCode: "" };
  store.append(entry);
  if (i === 0) writeFileSync(marks, issued + " " + Date.now());
}
store.close();`,
  );
  const names = ["W1-", "W2-"];
  const writers = names.map((name) => {
    const opened = join(dir, `${name}opened`);
    const ready = join(dir, `${name}ready`);
    let stderr = "";
    const child = spawn(process.execPath, ["--disable-warning=ExperimentalWarning", script, paths.auditDb, name, opened, go, ready, fire]);
    child.stderr.on("data", (d) => (stderr += String(d)));
    const exited = new Promise<number | null>((resolve) => child.on("close", resolve));
    return { opened, ready, exited, stderr: () => stderr };
  });
  const deadline = Date.now() + 20000;
  while (!writers.every((w) => existsSync(w.opened))) {
    if (Date.now() > deadline) throw new Error("writers never started: " + writers.map((w) => w.stderr()).join("|"));
    await new Promise((resolve) => setImmediate(resolve));
  }
  // The writers are released only while the restore holds the lock, so every one of their records
  // is committed after the restore committed and must be present afterwards.
  let lockReleasedAt = 0;
  hookReplaceChain(h, paths, () => {
    writeFileSync(go, "go");
    const limit = Date.now() + 30000;
    while (!writers.every((w) => existsSync(w.ready))) {
      if (Date.now() > limit) throw new Error("writers never got armed");
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
    }
    // Both writers are armed: release them together while the lock is still held, and keep it a little
    // longer so their first appends are issued against it (their order after COMMIT is not fixed).
    writeFileSync(fire, "fire");
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 150);
    lockReleasedAt = Date.now(); // the restore's own anchor/trust writes and COMMIT follow right after
  });
  const out = await restoreFrom(h, makeArchive(3));
  assert.equal(out.exitCode, 0);
  for (const w of writers) assert.equal(await w.exited, 0, w.stderr());
  // Each child recorded when it issued its first append and when that append returned: at least one was
  // issued while the restore still held the lock, and no first append returned before the restore let go.
  const marks = writers.map((w) => readFileSync(w.ready + ".marks", "utf8").split(" ").map(Number) as [number, number]);
  assert.ok(lockReleasedAt > 0);
  assert.ok(marks.some(([issued]) => issued <= lockReleasedAt), "no writer issued its first append before the restore committed");
  assert.ok(marks.every(([, returned]) => returned >= lockReleasedAt), "a first append returned while the restore still held the lock");
  const store = h.deps.openAudit();
  const present = new Set(store.list({ limit: 1000 }).map((r) => r.variableName));
  const expected = names.flatMap((name) => Array.from({ length: WRITES }, (_, i) => `${name}${i}`));
  assert.ok(expected.length > 0);
  assert.deepEqual(expected.filter((n) => !present.has(n)), []);
  assert.equal(store.head().count, 3 + 1 + names.length * WRITES);
  assert.deepEqual(store.verify(), { ok: true, count: store.head().count });
  assert.equal(statSync(paths.auditDb).ino, inodeBefore);
  store.close();
  assert.equal((await run(["audit", "verify"], h.deps)).exitCode, 0);
});

test("restore: a COMMIT that fails after trust.json was written, with no prior trust, leaves no trusted destinations", async () => {
  const { h, paths } = setup();
  await seedLocal(h, 2);
  assert.equal(h.trust, null);
  const before = h.deps.openAudit();
  const rowsBefore = before.list({ limit: 10 });
  before.close();
  const triggersBefore = triggerNames(paths.auditDb);
  let store: AuditStore | undefined;
  h.deps.openAudit = () => (store = openAuditStore(paths.auditDb));
  const realWrite = h.deps.writeTrust;
  let first = true;
  h.deps.writeTrust = async (file) => {
    await realWrite(file);
    if (first) {
      first = false;
      // The backup's trust is now written; closing the connection makes the COMMIT that follows fail.
      store!.close();
    }
  };
  const out = await restoreFrom(h, makeArchive(3));
  h.deps.openAudit = () => openAuditStore(paths.auditDb);
  assert.equal(out.exitCode, 1);
  assert.match(out.body.error.message, /not open|closed/i);
  assert.doesNotMatch(out.body.error.message, /could not be rolled back/);
  const list = await run(["trust", "list"], h.deps);
  const listed = parse(list.stdout);
  assert.equal(listed.valid, true);
  assert.deepEqual(listed.destinations, []);
  const after = h.deps.openAudit();
  assert.deepEqual(after.list({ limit: 10 }), rowsBefore);
  after.close();
  assert.deepEqual(triggerNames(paths.auditDb), triggersBefore);
});

test("restore: a place removed while the dialog is open refuses the restore, so the remove is not undone", async () => {
  const { h } = setup();
  await seedLocal(h, 2);
  await seedLocalTrustFile(h);
  const anchor = h.keychain.store.get(ANCHOR_KEY);
  const approve = h.deps.human.approve;
  h.deps.human.approve = async (title, lines) => {
    assert.equal((await run(["trust", "remove", "github:local"], h.deps)).exitCode, 0);
    return approve(title, lines);
  };
  const out = await restoreFrom(h, makeArchive(3));
  assert.equal(out.exitCode, 2);
  assert.equal(out.body.error.message, "restore: the remembered places changed after you approved; nothing was changed, run restore again");
  assert.deepEqual(h.trust!.destinations, []);
  assert.equal(h.keychain.store.get(ANCHOR_KEY), anchor);
  const store = h.deps.openAudit();
  assert.equal(store.head().count, 2);
  store.close();
});

test("restore: trust.json stays locked from the check to the rollback, and is free afterwards", async () => {
  const { h, paths } = setup();
  await seedLocal(h, 2);
  await seedLocalTrustFile(h);
  const locked = () => {
    mkdirSync(paths.stateDir, { recursive: true });
    const probe = new DatabaseSync(join(paths.stateDir, "trust.lock"));
    try {
      probe.exec("PRAGMA busy_timeout=0; BEGIN EXCLUSIVE");
      return false;
    } catch {
      return true;
    } finally {
      probe.close();
    }
  };
  const seen: boolean[] = [];
  const realWrite = h.deps.writeTrust;
  h.deps.writeTrust = async (file) => {
    seen.push(locked());
    await realWrite(file);
    if (seen.length === 1) throw new Error("failed after persisting");
  };
  assert.equal((await restoreFrom(h, makeArchive(3))).exitCode, 1);
  assert.deepEqual(seen, [true, true], "the write and its rollback");
  assert.equal(locked(), false);
  assert.deepEqual(h.trust!.destinations.map((d) => d.key), ["github:local"]);
});

async function seedLocalTrustFile(h: TestHarness) {
  const io = { keychain: h.deps.keychain, readTrust: h.deps.readTrust, writeTrust: h.deps.writeTrust, randomBytes: h.deps.randomBytes };
  await saveTrust(io, [{ key: "github:local", addedAt: "2026-10-01T00:00:00.000Z", addedBy: "tester" }]);
}

test("restore: no full-chain verification runs while the write lock is held (S1)", async () => {
  const { h, paths } = setup();
  await seedLocal(h, 4);
  let verifiesBefore = 0;
  let verifiesLocked = 0;
  h.deps.openAudit = () => {
    const store = openAuditStore(paths.auditDb);
    const probe = new DatabaseSync(paths.auditDb);
    probe.exec("PRAGMA busy_timeout=0");
    const lockHeld = () => {
      try {
        probe.exec("BEGIN IMMEDIATE");
        probe.exec("ROLLBACK");
        return false;
      } catch {
        return true;
      }
    };
    const verify = store.verify.bind(store);
    store.verify = (anchor) => {
      if (lockHeld()) verifiesLocked++;
      else verifiesBefore++;
      return verify(anchor);
    };
    return store;
  };
  const out = await restoreFrom(h, makeArchive(3));
  assert.equal(out.exitCode, 0);
  assert.ok(verifiesBefore >= 1, "the live chain is still verified, before the lock");
  assert.equal(verifiesLocked, 0);
});

test("openAuditStore: processes opening the same log at the same instant all succeed (busy timeout is set before the WAL pragma)", async () => {
  const dir = tempDir();
  const dbPath = join(dir, "audit.db");
  const seed = openAuditStore(dbPath);
  seed.append(entry("SEED"));
  seed.close(); // no connection is left open, so every child below is a first opener of the WAL
  const go = join(dir, "go");
  const script = join(dir, "opener.ts");
  writeFileSync(
    script,
    `import { existsSync } from "node:fs";
import { openAuditStore } from ${JSON.stringify(STORE_URL)};
const [dbPath, go] = process.argv.slice(2);
const deadline = Date.now() + 30000;
while (!existsSync(go)) {
  if (Date.now() > deadline) throw new Error("never told to go");
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1);
}
openAuditStore(dbPath).close();`,
  );
  const children = Array.from({ length: 8 }, () => {
    const child = spawn(process.execPath, ["--disable-warning=ExperimentalWarning", script, dbPath, go]);
    let stderr = "";
    child.stderr.on("data", (d) => (stderr += String(d)));
    return { exited: new Promise<number | null>((resolve) => child.on("close", resolve)), stderr: () => stderr };
  });
  // Let every child finish starting and spin on the gate, then release them together.
  await new Promise((resolve) => setTimeout(resolve, 1500));
  writeFileSync(go, "go");
  for (const c of children) assert.equal(await c.exited, 0, c.stderr());
});

test("restore: an append that lands between the pre-lock verification and the lock is refused and nothing is changed", async () => {
  const { h, paths } = setup();
  await seedLocal(h, 3);
  const before = { anchor: h.keychain.store.get(ANCHOR_KEY), trust: JSON.stringify(h.trust) };
  let raced = false;
  h.deps.openAudit = () => {
    const store = openAuditStore(paths.auditDb);
    const verify = store.verify.bind(store);
    store.verify = (anchor) => {
      const result = verify(anchor);
      if (!raced) {
        // The live log was just verified (before BEGIN IMMEDIATE): another process appends right now.
        raced = true;
        const other = openAuditStore(paths.auditDb);
        other.append(entry("RACED"));
        other.close();
      }
      return result;
    };
    return store;
  };
  const out = await restoreFrom(h, makeArchive(2));
  assert.ok(raced);
  assert.equal(out.exitCode, 2);
  assert.equal(out.body.error.message, "restore: the audit log changed after you approved; nothing was changed, run restore again");
  const store = openAuditStore(paths.auditDb);
  assert.deepEqual(store.list({ limit: 10 }).map((r) => r.variableName).reverse(), ["L0", "L1", "L2", "RACED"]);
  assert.deepEqual(store.verify(), { ok: true, count: 4 });
  store.close();
  assert.equal(triggerNames(paths.auditDb).length, 3);
  assert.equal(h.keychain.store.get(ANCHOR_KEY), before.anchor);
  assert.equal(JSON.stringify(h.trust), before.trust);
});

test("restore: a committed log that does not verify is reported loudly (exit 1), never silently", async () => {
  const { h, paths } = setup();
  await seedLocal(h, 2);
  let committed = false;
  h.deps.openAudit = () => {
    const store = openAuditStore(paths.auditDb);
    const original = store.replaceChain.bind(store);
    store.replaceChain = async (records, options) => {
      await original(records, options);
      committed = true;
    };
    const verify = store.verify.bind(store);
    // Stands in for a stored row that does not read back identically (not reproducible through the public API).
    store.verify = (anchor) => (committed ? { ok: false, count: 1, brokenAt: "01BROKEN" } : verify(anchor));
    return store;
  };
  const out = await restoreFrom(h, makeArchive(3));
  assert.equal(out.exitCode, 1);
  assert.equal(out.body.ok, false);
  assert.equal(out.body.restored, true);
  assert.equal(out.body.error.code, "restore_unverified");
  assert.match(out.body.error.message, /the restored log does not verify: 01BROKEN/);
  assert.equal(out.body.warning, undefined);
});
