import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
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
  const { statSync } = await import("node:fs");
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
  const marker = join(dir, "ready");
  const script = join(dir, "writer.ts");
  writeFileSync(
    script,
    `import { writeFileSync } from "node:fs";
import { openAuditStore } from ${JSON.stringify(STORE_URL)};
const store = openAuditStore(process.argv[2]);
writeFileSync(process.argv[3], "ready");
store.append(${JSON.stringify(entry("WAITED"))});
store.close();`,
  );
  let child: ReturnType<typeof spawn> | undefined;
  let stderr = "";
  const exited = new Promise<number | null>((resolve) => {
    hookReplaceChain(h, paths, () => {
      child = spawn(process.execPath, ["--disable-warning=ExperimentalWarning", script, paths.auditDb, marker]);
      child.stderr!.on("data", (d) => (stderr += String(d)));
      child.on("close", resolve);
      // Hold the lock until the writer has opened the database and is about to append (no fixed sleep).
      const deadline = Date.now() + 20000;
      while (!existsSync(marker)) if (Date.now() > deadline) throw new Error("writer never started");
    });
  });
  const out = await restoreFrom(h, makeArchive(2));
  assert.equal(out.exitCode, 0);
  assert.equal(await exited, 0, stderr);
  assert.equal(readFileSync(marker, "utf8"), "ready");
  const store = h.deps.openAudit();
  const names = store.list({ limit: 10 }).map((r) => r.variableName);
  assert.deepEqual(names, ["WAITED", "", "B1", "B0"]);
  assert.deepEqual(store.verify(), { ok: true, count: 4 });
  store.close();
});

test("replaceChain: a failure inside it leaves rows, head and triggers unchanged", () => {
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
  assert.throws(() => store.replaceChain(tampered), /does not continue/);
  assert.throws(() => store.replaceChain(good, { beforeCommit: () => { throw new Error("boom"); } }), /boom/);
  assert.throws(() => store.replaceChain(good, { expectedHead: { count: 9, hash: "0".repeat(64) } }), /does not match the expected head/);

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

test("replaceChain: on success it returns the replaced records and restores the canonical triggers", () => {
  const dir = tempDir();
  const dbPath = join(dir, "audit.db");
  const store = openAuditStore(dbPath);
  for (let i = 0; i < 2; i++) store.append(entry(`L${i}`));
  const old = store.list({ limit: 10 }).reverse();
  const source = openAuditStore(join(dir, "source.db"));
  for (let i = 0; i < 3; i++) source.append(entry(`S${i}`));
  const next = source.list({ limit: 10 }).reverse();
  source.close();
  assert.deepEqual(store.replaceChain(next, { expectedHead: { count: 3, hash: next[2]!.hash } }), old);
  assert.deepEqual(store.list({ limit: 10 }).reverse(), next);
  assert.deepEqual(triggerNames(dbPath), ["audit_no_delete", "audit_no_update", "audit_no_update_approval"]);
  store.close();
});
