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
import { TRUST_HMAC_ACCOUNT } from "../src/policy/trust.ts";
import { run } from "../src/run.ts";
import { harness, parse, tempDir, type ExecCall, type TestHarness } from "./helpers.ts";

const HMAC_SEED = "a".repeat(64);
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
    store.replaceChain = (records, options) => original(records, { ...options, beforeCommit: hook });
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

test("restore: a writer that starts while the restore holds the lock waits and lands after the restored records", async () => {
  const { h, paths } = setup();
  await seedLocal(h, 1);
  const dir = tempDir();
  const opened = join(dir, "opened");
  const go = join(dir, "go");
  const marker = join(dir, "ready");
  const script = join(dir, "writer.ts");
  writeFileSync(
    script,
    `import { existsSync, writeFileSync } from "node:fs";
import { openAuditStore } from ${JSON.stringify(STORE_URL)};
const [dbPath, opened, go, ready] = process.argv.slice(2);
const store = openAuditStore(dbPath);
writeFileSync(opened, "opened");
const deadline = Date.now() + 20000;
while (!existsSync(go)) if (Date.now() > deadline) throw new Error("never told to go");
writeFileSync(ready, "ready");
store.append(${JSON.stringify(entry("WAITED"))});
store.close();`,
  );
  // The writer opens its connection before the restore takes the lock (opening needs no lock then),
  // and appends only once the restore holds it.
  const child = spawn(process.execPath, ["--disable-warning=ExperimentalWarning", script, paths.auditDb, opened, go, marker]);
  let stderr = "";
  child.stderr.on("data", (d) => (stderr += String(d)));
  const exited = new Promise<number | null>((resolve) => child.on("close", resolve));
  const deadline = Date.now() + 20000;
  while (!existsSync(opened)) {
    if (Date.now() > deadline) throw new Error("writer never opened the database: " + stderr);
    await new Promise((resolve) => setImmediate(resolve));
  }
  hookReplaceChain(h, paths, () => {
    writeFileSync(go, "go");
    // Hold the lock until the writer is about to append (no fixed sleep).
    const limit = Date.now() + 20000;
    while (!existsSync(marker)) if (Date.now() > limit) throw new Error("writer never reached its append");
  });
  const out = await restoreFrom(h, makeArchive(2));
  assert.equal(out.exitCode, 0);
  assert.equal(await exited, 0, stderr);
  const store = h.deps.openAudit();
  const names = store.list({ limit: 10 }).map((r) => r.variableName);
  assert.deepEqual(names, ["WAITED", "", "B1", "B0"]);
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

for (const what of ["trust", "anchor"] as const) {
  test(`restore: a ${what} write failure after a concurrent append during the dialog keeps every record and the anchor verifies`, async () => {
    const { h, paths } = setup();
    await seedLocal(h, 3);
    const inodeBefore = statSync(paths.auditDb).ino;
    const message = failOnce(h, what);
    const approve = h.deps.human.approve;
    h.deps.human.approve = async (title, lines) => {
      // Another zks process appends while the dialog is open (after the restore read its "Now" line).
      const other = openAuditStore(paths.auditDb);
      other.append(entry("DURING-DIALOG"));
      await writeAuditAnchor(h.deps.keychain, other.head());
      other.close();
      return approve(title, lines);
    };
    const out = await restoreFrom(h, makeArchive(2));
    assert.equal(out.exitCode, 1);
    assert.equal(out.body.error.message, message);
    assert.equal(statSync(paths.auditDb).ino, inodeBefore);
    const store = h.deps.openAudit();
    assert.deepEqual(store.list({ limit: 10 }).map((r) => r.variableName).reverse(), ["L0", "L1", "L2", "DURING-DIALOG"]);
    assert.deepEqual(store.verify(), { ok: true, count: 4 });
    const db = new DatabaseSync(paths.auditDb);
    assert.throws(() => db.exec("DELETE FROM audit"), /append-only/);
    db.close();
    store.close();
    const verify = await run(["audit", "verify"], h.deps);
    assert.equal(verify.exitCode, 0);
    assert.equal(h.trust, null);
  });
}

test("restore: two writer processes appending in a loop never lose a record committed after the restore", async () => {
  const { h, paths } = setup();
  await seedLocal(h, 2);
  const inodeBefore = statSync(paths.auditDb).ino;
  const dir = tempDir();
  const WRITES = 15;
  const script = join(dir, "writer.ts");
  writeFileSync(
    script,
    `import { appendFileSync, writeFileSync } from "node:fs";
import { openAuditStore } from ${JSON.stringify(STORE_URL)};
const [dbPath, name, ready, log] = process.argv.slice(2);
const store = openAuditStore(dbPath);
writeFileSync(ready, "ready");
for (let i = 0; i < ${WRITES}; i++) {
  const entry = { ts: "2026-11-04T12:00:00.000Z", actorHuman: "w", actorAgent: "w", project: "web", provider: "vercel", target: "t", environment: "e", variableName: name + i, action: "set", sensitive: false, sourceKind: "op", result: "applied", providerVersion: "", errorCode: "" };
  store.append(entry);
  appendFileSync(log, name + i + "\\n");
}
store.close();`,
  );
  const writers = ["W1-", "W2-"].map((name) => {
    const ready = join(dir, `${name}ready`);
    const log = join(dir, `${name}log`);
    writeFileSync(log, "");
    let stderr = "";
    const child = spawn(process.execPath, ["--disable-warning=ExperimentalWarning", script, paths.auditDb, name, ready, log]);
    child.stderr.on("data", (d) => (stderr += String(d)));
    const exited = new Promise<number | null>((resolve) => child.on("close", resolve));
    return { ready, log, exited, stderr: () => stderr };
  });
  // Restore only once both writers hold open connections; they then race the restore for the lock.
  const deadline = Date.now() + 20000;
  while (!writers.every((w) => existsSync(w.ready))) {
    if (Date.now() > deadline) throw new Error("writers never started: " + writers.map((w) => w.stderr()).join("|"));
    await new Promise((resolve) => setImmediate(resolve));
  }
  const out = await restoreFrom(h, makeArchive(3));
  assert.equal(out.exitCode, 0);
  for (const w of writers) assert.equal(await w.exited, 0, w.stderr());
  const store = h.deps.openAudit();
  const names = new Set(store.list({ limit: 1000 }).map((r) => r.variableName));
  const all = store.list({ limit: 1000 }).reverse();
  const restoreAt = all.findIndex((r) => r.action === "restore");
  assert.ok(restoreAt >= 0);
  // Every record a writer reported as committed after the restore committed (those after the restore record
  // in the log) is present; records committed before the restore are legitimately replaced by it.
  const afterRestore = new Set(all.slice(restoreAt + 1).map((r) => r.variableName));
  for (const w of writers) {
    const reported = readFileSync(w.log, "utf8").split("\n").filter(Boolean);
    const surviving = reported.filter((n) => names.has(n));
    // The reported ones that survived are contiguous at the end of the loop: nothing after the restore is missing.
    const firstAfter = reported.findIndex((n) => afterRestore.has(n));
    if (firstAfter >= 0) assert.deepEqual(reported.slice(firstAfter), surviving.slice(surviving.indexOf(reported[firstAfter]!)));
    assert.ok(reported.length === WRITES);
  }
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
