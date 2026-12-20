import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { writeAuditAnchor } from "../src/audit/anchor.ts";
import { GENESIS_HASH, canonicalJson, computeHash, openAuditStore } from "../src/audit/store.ts";
import type { AuditEntryInput, AuditRecord } from "../src/audit/types.ts";
import { zksPaths } from "../src/platform/paths.ts";
import { TRUST_HMAC_ACCOUNT, saveTrust } from "../src/policy/trust.ts";
import { MAX_LINES } from "../src/gate/dialog.ts";
import { UsageError, run } from "../src/run.ts";
import { harness, parse, tempDir, type ExecCall, type TestHarness } from "./helpers.ts";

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

/** Real tar, so backup/restore round-trip through an actual archive. */
function realTar(call: ExecCall) {
  if (call.command !== "tar") return {};
  const r = spawnSync("tar", call.args);
  return { code: r.status ?? 1, stdout: r.stdout, stderr: r.stderr };
}

const ANCHOR_KEY = "zks/audit-head";
const HMAC_SEED = "a".repeat(64);

function setup(options: { approve?: boolean; exec?: (call: ExecCall) => Record<string, unknown> } = {}) {
  const h = harness({
    approve: options.approve,
    keychain: { [`zks/${TRUST_HMAC_ACCOUNT}`]: HMAC_SEED },
    exec: (call) => options.exec?.(call) ?? realTar(call),
  });
  const paths = zksPaths(h.deps.home);
  h.deps.openAudit = () => openAuditStore(paths.auditDb);
  return { h, paths };
}

/** Appends n local records and stores the anchor, like any zks command would. */
async function seedLocal(h: TestHarness, n: number) {
  const store = h.deps.openAudit();
  for (let i = 0; i < n; i++) store.append(entry(`L${i}`));
  const head = store.head();
  store.close();
  await writeAuditAnchor(h.deps.keychain, head);
  return head;
}

function snapshot(h: TestHarness) {
  const store = h.deps.openAudit();
  const head = store.head();
  const ids = store.list({ limit: 1000 }).map((r) => r.auditId);
  store.close();
  return { head, ids, anchor: h.keychain.store.get(ANCHOR_KEY), trust: JSON.stringify(h.trust) };
}

type Unhashed = Omit<AuditRecord, "hash" | "mirroredAt">;

function seal(base: Unhashed): AuditRecord {
  return { ...base, hash: computeHash(base.prevHash, base), mirroredAt: "" };
}

/** A valid chain of n records continuing prevHash, oldest first. */
function forge(prevHash: string, n: number, project = "web"): AuditRecord[] {
  const out: AuditRecord[] = [];
  let prev = prevHash;
  for (let i = 0; i < n; i++) {
    const record = seal({
      ...entry(`I${i}`),
      project,
      ts: `2026-10-0${i + 1}T00:00:00.000Z`,
      actorHuman: "someone",
      approval: "",
      auditId: `01FORGED${i}`.padEnd(26, "0"),
      prevHash: prev,
    });
    out.push(record);
    prev = record.hash;
  }
  return out;
}

async function importFile(h: TestHarness, records: unknown, extra: string[] = []) {
  h.files.set(join(h.dir, "in.json"), JSON.stringify(records));
  const out = await run(["audit", "import", "--input", "in.json", ...extra], h.deps);
  return { exitCode: out.exitCode, body: parse(out.stdout) };
}

test("import: a record with a tampered hash is refused and nothing changes", async () => {
  const { h } = setup();
  const head = await seedLocal(h, 2);
  const before = snapshot(h);
  const records = forge(head.hash, 3);
  records[1] = { ...records[1]!, variableName: "EVIL" };
  const { exitCode, body } = await importFile(h, records);
  assert.equal(exitCode, 2);
  assert.equal(body.ok, false);
  assert.match(body.error.message, /record 2 has a hash that does not match its content/);
  assert.deepEqual(snapshot(h), before);
  assert.equal(h.human.approvals.length, 0);
});

test("import: a broken prevHash link is refused", async () => {
  const { h } = setup();
  const head = await seedLocal(h, 1);
  const before = snapshot(h);
  const [first] = forge(head.hash, 1);
  // Properly hashed, but chained to a predecessor that is not the previous record.
  const { hash: _h, mirroredAt: _m, ...rest } = first!;
  const orphan = seal({ ...rest, auditId: "01ORPHAN".padEnd(26, "0"), prevHash: "1".repeat(64) });
  const { exitCode, body } = await importFile(h, [first, orphan]);
  assert.equal(exitCode, 2);
  assert.match(body.error.message, /record 2 does not link to the previous record/);
  assert.deepEqual(snapshot(h), before);
});

test("import: a chain that does not start at the local head is refused", async () => {
  const { h } = setup();
  await seedLocal(h, 2);
  const before = snapshot(h);
  const { exitCode, body } = await importFile(h, forge(GENESIS_HASH, 2));
  assert.equal(exitCode, 2);
  assert.match(body.error.message, /first record does not continue the local audit chain/);
  assert.deepEqual(snapshot(h), before);
});

test("import: denial exits 3, imports nothing and audits the denial", async () => {
  const { h } = setup({ approve: false });
  const head = await seedLocal(h, 1);
  const before = snapshot(h);
  const out = await importFile(h, forge(head.hash, 2));
  assert.equal(out.exitCode, 3);
  assert.equal(out.body.error.code, "not_approved");
  assert.equal(h.human.approvals.length, 1);
  const after = snapshot(h);
  assert.equal(after.head.count, head.count + 1);
  assert.equal(after.ids.length, before.ids.length + 1);
  const store = h.deps.openAudit();
  const [last] = store.list({ limit: 1 });
  assert.deepEqual([last!.action, last!.result, last!.errorCode], ["import", "denied", "not_approved"]);
  assert.deepEqual(store.list({ limit: 100 }).filter((r) => r.action === "import").length, 1);
  assert.ok(!store.list({ limit: 100 }).some((r) => r.variableName.startsWith("I")));
  assert.deepEqual(store.verify(), { ok: true, count: 2 });
  store.close();
  assert.equal(h.keychain.store.get(ANCHOR_KEY), `${after.head.count}:${after.head.hash}`);
});

test("import: approval appends the records verbatim, audits the import and updates the anchor", async () => {
  const { h } = setup();
  const head = await seedLocal(h, 1);
  const forged = forge(head.hash, 3);
  // Newest first, as `audit export` writes them.
  const out = await importFile(h, [...forged].reverse());
  assert.equal(out.exitCode, 0);
  assert.equal(out.body.imported, 3);
  assert.equal(out.body.newCount, 5);
  assert.match(h.human.approvals[0]!.join("\n"), /3 audit record\(s\)[\s\S]*Projects: web/);
  const store = h.deps.openAudit();
  assert.deepEqual(store.verify({ count: 5, hash: out.body.newHash }), { ok: true, count: 5 });
  const records = store.list({ limit: 10 });
  assert.deepEqual([records[0]!.action, records[0]!.result, records[0]!.provider], ["import", "applied", "audit"]);
  const imported = records.find((r) => r.auditId === forged[0]!.auditId)!;
  assert.equal(imported.ts, forged[0]!.ts);
  assert.equal(imported.actorHuman, "someone");
  assert.equal(imported.hash, forged[0]!.hash);
  store.close();
  assert.equal(h.keychain.store.get(ANCHOR_KEY), `${out.body.newCount}:${out.body.newHash}`);
});

// ---- backup / restore ----

/** Builds an archive in a scratch dir: audit.db with n records, a signed trust.json and the anchor. */
function makeArchive(options: { records: number; prefix?: AuditRecord[]; trustCount?: number; mirrored?: boolean; anchorAt?: number; divergeFrom?: number; breakChain?: boolean; noopDeleteTrigger?: boolean; trustSeed?: string; anchorCount?: number }): string {
  const dir = tempDir();
  const content = join(dir, "content");
  mkdirSync(content);
  const store = openAuditStore(join(content, "audit.db"));
  if (options.prefix) store.appendChain(options.prefix);
  for (let i = 0; i < options.records; i++) store.append(entry(`B${i}`));
  if (options.mirrored) store.markMirrored(store.list({ limit: 2 }).map((r) => r.auditId), "2026-11-05T00:00:00.000Z");
  const head = options.anchorAt === undefined ? store.head() : { count: options.anchorAt, hash: store.list({ limit: 100 }).reverse()[options.anchorAt - 1]!.hash };
  store.checkpoint();
  store.close();
  if (options.breakChain) {
    const db = new DatabaseSync(join(content, "audit.db"));
    db.exec("DROP TRIGGER audit_no_update");
    db.exec("UPDATE audit SET variable_name = 'EVIL' WHERE seq = 1");
    db.close();
  }
  if (options.noopDeleteTrigger) {
    const db = new DatabaseSync(join(content, "audit.db"));
    db.exec("DROP TRIGGER audit_no_delete");
    db.exec("CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit BEGIN SELECT 1; END");
    db.close();
  }
  const destinations = Array.from({ length: options.trustCount ?? 1 }, (_, i) => ({
    addedAt: "2026-11-01T00:00:00.000Z",
    addedBy: "tester",
    key: i === 0 ? "github:acme" : `github:acme-${i}`,
  }));
  const mac = createHmac("sha256", options.trustSeed ?? HMAC_SEED)
    .update(canonicalJson({ version: 1, destinations }))
    .digest("hex");
  writeFileSync(join(content, "trust.json"), JSON.stringify({ version: 1, destinations, mac }));
  writeFileSync(join(content, "zks-audit-anchor.json"), JSON.stringify({ count: options.anchorCount ?? head.count, hash: head.hash }));
  const archive = join(dir, "backup.tgz");
  const r = spawnSync("tar", ["-czf", archive, "-C", content, "audit.db", "trust.json", "zks-audit-anchor.json"]);
  assert.equal(r.status, 0);
  return archive;
}

async function restoreFrom(h: TestHarness, archive: string) {
  const out = await run(["audit", "restore", "--input", archive], h.deps);
  return { exitCode: out.exitCode, body: parse(out.stdout) };
}

/** The scratch directory restore extracted into (the parent of the -C directory it gave tar). */
function restoreWorkDir(h: TestHarness): string {
  const call = h.exec.calls.find((c) => c.command === "tar" && c.args[0] === "-xzf")!;
  return dirname(call.args[call.args.indexOf("-C") + 1]!);
}

async function seedLocalTrust(h: TestHarness) {
  const io = { keychain: h.deps.keychain, readTrust: h.deps.readTrust, writeTrust: h.deps.writeTrust, randomBytes: h.deps.randomBytes };
  await saveTrust(io, [{ key: "github:local", addedAt: "2026-10-01T00:00:00.000Z", addedBy: "tester" }]);
}

test("restore: a broken audit chain is refused and nothing changes", async () => {
  const { h } = setup();
  await seedLocal(h, 2);
  await seedLocalTrust(h);
  const before = snapshot(h);
  const out = await restoreFrom(h, makeArchive({ records: 3, breakChain: true }));
  assert.equal(out.exitCode, 2);
  assert.match(out.body.error.message, /audit chain does not verify/);
  assert.deepEqual(snapshot(h), before);
  assert.equal(h.human.approvals.length, 0);
  assert.equal(existsSync(restoreWorkDir(h)), false);
});

test("restore: an archive whose anchor is ahead of its records is refused", async () => {
  const { h } = setup();
  await seedLocal(h, 1);
  const before = snapshot(h);
  const out = await restoreFrom(h, makeArchive({ records: 2, anchorCount: 5 }));
  assert.equal(out.exitCode, 2);
  assert.deepEqual(snapshot(h), before);
});

test("restore: trust.json signed with another key is refused and trust stays", async () => {
  const { h } = setup();
  await seedLocal(h, 1);
  await seedLocalTrust(h);
  const before = snapshot(h);
  const out = await restoreFrom(h, makeArchive({ records: 2, trustSeed: "b".repeat(64) }));
  assert.equal(out.exitCode, 2);
  assert.match(out.body.error.message, /trust\.json signature does not verify/);
  assert.deepEqual(snapshot(h), before);
  assert.equal(existsSync(restoreWorkDir(h)), false);
});

test("restore: denial exits 3 and leaves audit.db, trust.json and the anchor unchanged", async () => {
  const { h } = setup({ approve: false });
  await seedLocal(h, 2);
  await seedLocalTrust(h);
  const before = snapshot(h);
  const out = await restoreFrom(h, makeArchive({ records: 3 }));
  assert.equal(out.exitCode, 3);
  assert.equal(out.body.error.code, "not_approved");
  assert.equal(h.human.approvals.length, 1);
  assert.deepEqual(snapshot(h), before);
  assert.equal(existsSync(restoreWorkDir(h)), false);
});

test("restore: approval replaces audit.db, trust.json and the anchor from a verified backup", async () => {
  const { h } = setup();
  await seedLocal(h, 2);
  await seedLocalTrust(h);
  const out = await restoreFrom(h, makeArchive({ records: 3 }));
  assert.equal(out.exitCode, 0);
  assert.equal(out.body.restored, true);
  assert.match(h.human.approvals[0]!.join("\n"), /Backup: 3 audit record\(s\), 1 trusted destination\(s\):\n {2}github:acme/);
  const store = h.deps.openAudit();
  const names = store.list({ limit: 10 }).map((r) => r.variableName);
  assert.deepEqual(names.slice(1).reverse(), ["B0", "B1", "B2"]);
  assert.equal(store.head().count, 4); // 3 restored + the restore itself
  assert.deepEqual(store.verify(), { ok: true, count: 4 });
  assert.equal(h.keychain.store.get(ANCHOR_KEY), `4:${store.head().hash}`);
  store.close();
  assert.deepEqual(h.trust?.destinations.map((d) => d["key"]), ["github:acme"]);
  assert.equal(existsSync(restoreWorkDir(h)), false);
});

function writeLocalTrustFile(h: TestHarness, trustFile: string) {
  mkdirSync(dirname(trustFile), { recursive: true });
  writeFileSync(trustFile, JSON.stringify(h.trust ?? { version: 1, destinations: [], mac: "x" }));
}

test("backup: the anchor is staged in a private temp dir, not a fixed /tmp path, and the dir is removed", async () => {
  let stagingMode = 0;
  let anchorMode = 0;
  const { h, paths } = setup({
    exec: (call) => {
      if (call.command === "tar") {
        const staging = call.args[call.args.lastIndexOf("-C") + 1]!;
        stagingMode = statSync(staging).mode & 0o777;
        anchorMode = statSync(join(staging, call.args.at(-1)!)).mode & 0o777;
      }
      return realTar(call);
    },
  });
  await seedLocal(h, 2);
  writeLocalTrustFile(h, paths.trustFile);
  const archive = join(tempDir(), "out.tgz");
  const out = await run(["audit", "backup", "--output", archive], h.deps);
  assert.equal(out.exitCode, 0);
  const call = h.exec.calls.find((c) => c.command === "tar")!;
  assert.ok(!call.args.some((a) => a.startsWith("/tmp/zks-audit-anchor")), "no fixed anchor path");
  assert.ok(!call.args.includes("/tmp"), "no fixed /tmp directory");
  const staging = call.args[call.args.lastIndexOf("-C") + 1]!;
  assert.ok(staging.startsWith(tmpdir()) && staging.includes("zks-backup-"));
  assert.equal(stagingMode, 0o700);
  assert.equal(anchorMode, 0o600);
  assert.equal(existsSync(staging), false);
  const listing = spawnSync("tar", ["-tzf", archive]).stdout.toString();
  assert.deepEqual(listing.trim().split("\n").sort(), ["audit.db", "trust.json", "zks-audit-anchor.json"]);
});

test("backup then restore round-trips after the local log moved on", async () => {
  const { h, paths } = setup();
  const head = await seedLocal(h, 2);
  await seedLocalTrust(h);
  writeLocalTrustFile(h, paths.trustFile);
  const archive = join(tempDir(), "out.tgz");
  assert.equal((await run(["audit", "backup", "--output", archive], h.deps)).exitCode, 0);
  await seedLocal(h, 1);
  const out = await restoreFrom(h, archive);
  assert.equal(out.exitCode, 0);
  const store = h.deps.openAudit();
  assert.equal(store.head().count, head.count + 1);
  assert.equal(store.verify().ok, true);
  store.close();
});

test("import: a text that looks compressed is refused and the log stays readable", async () => {
  const { h } = setup();
  const head = await seedLocal(h, 1);
  const before = snapshot(h);
  const { exitCode, body } = await importFile(h, forge(head.hash, 1, "gz:AAAA"));
  assert.equal(exitCode, 2);
  assert.match(body.error.message, /cannot be stored safely/);
  assert.deepEqual(snapshot(h), before);
  const list = await run(["audit", "list"], h.deps);
  assert.equal(list.exitCode, 0);
  assert.equal((await run(["audit", "verify"], h.deps)).exitCode, 0);
});

test("import: a record appended by another connection during the dialog fails the import and keeps the anchor", async () => {
  const { h } = setup();
  const head = await seedLocal(h, 1);
  const anchorBefore = h.keychain.store.get(ANCHOR_KEY);
  const approve = h.deps.human.approve;
  h.deps.human.approve = async (title, lines) => {
    const other = h.deps.openAudit();
    other.append(entry("RACE"));
    other.close();
    return approve(title, lines);
  };
  const { exitCode, body } = await importFile(h, forge(head.hash, 2));
  assert.equal(exitCode, 2);
  assert.match(body.error.message, /does not continue/);
  assert.equal(h.keychain.store.get(ANCHOR_KEY), anchorBefore);
  const store = h.deps.openAudit();
  assert.ok(!store.list({ limit: 100 }).some((r) => r.variableName.startsWith("I")));
  assert.equal(store.head().count, head.count + 1);
  store.close();
});

test("restore: an anchor write failure with no prior trust.json leaves trust.json absent", async () => {
  const { h } = setup();
  await seedLocal(h, 2);
  assert.equal(h.trust, null);
  const before = snapshot(h);
  const realSet = h.deps.keychain.set;
  h.deps.keychain = {
    ...h.deps.keychain,
    set: async (service, account, value) => {
      if (account === "audit-head") throw new Error("keychain locked");
      return realSet(service, account, value);
    },
  };
  const out = await restoreFrom(h, makeArchive({ records: 3 }));
  assert.equal(out.exitCode, 1);
  assert.equal(h.trust, null);
  assert.deepEqual(snapshot(h), before);
  assert.equal(existsSync(restoreWorkDir(h)), false);
});

test("restore: a replaced append-only trigger in the archive is not carried over", async () => {
  const { h, paths } = setup();
  await seedLocal(h, 1);
  const out = await restoreFrom(h, makeArchive({ records: 2, noopDeleteTrigger: true }));
  assert.equal(out.exitCode, 0);
  const db = new DatabaseSync(paths.auditDb);
  assert.throws(() => db.exec("DELETE FROM audit"), /append-only/);
  db.close();
});

test("import: --project refuses a file with records of other projects and writes nothing", async () => {
  const { h } = setup();
  const head = await seedLocal(h, 1);
  const before = snapshot(h);
  const mixed = [...forge(head.hash, 1, "web")];
  const out = await importFile(h, mixed, ["--project", "other"]);
  assert.equal(out.exitCode, 2);
  assert.match(out.body.error.message, /other projects/);
  assert.deepEqual(snapshot(h), before);
  assert.equal(h.human.approvals.length, 0);
});

test("import: an empty file is refused", async () => {
  const { h } = setup();
  await seedLocal(h, 1);
  const before = snapshot(h);
  const out = await importFile(h, []);
  assert.equal(out.exitCode, 2);
  assert.match(out.body.error.message, /no records/);
  assert.deepEqual(snapshot(h), before);
});

test("restore: records beyond the anchor are refused with a clear message", async () => {
  const { h } = setup();
  await seedLocal(h, 1);
  const before = snapshot(h);
  const out = await restoreFrom(h, makeArchive({ records: 3, anchorAt: 2 }));
  assert.equal(out.exitCode, 2);
  assert.match(out.body.error.message, /holds records beyond the backup anchor/);
  assert.deepEqual(snapshot(h), before);
});

test("backup: no Keychain anchor is refused and nothing is written", async () => {
  const { h, paths } = setup();
  const store = h.deps.openAudit();
  store.append(entry("X"));
  store.close();
  writeLocalTrustFile(h, paths.trustFile);
  const archive = join(tempDir(), "out.tgz");
  const out = await run(["audit", "backup", "--output", archive], h.deps);
  assert.equal(out.exitCode, 2);
  assert.match(parse(out.stdout).error.message, /no audit anchor/);
  assert.equal(existsSync(archive), false);
  assert.equal(h.exec.calls.some((c) => c.command === "tar"), false);
});

test("backup: an anchor that lags the database is refused and no archive is written", async () => {
  const { h, paths } = setup();
  await seedLocal(h, 2);
  const store = h.deps.openAudit();
  store.append(entry("UNANCHORED"));
  store.close();
  writeLocalTrustFile(h, paths.trustFile);
  const archive = join(tempDir(), "out.tgz");
  const out = await run(["audit", "backup", "--output", archive], h.deps);
  assert.equal(out.exitCode, 2);
  assert.match(parse(out.stdout).error.message, /does not match the Keychain anchor/);
  assert.equal(existsSync(archive), false);
  assert.equal(h.exec.calls.some((c) => c.command === "tar"), false);
});

test("backup: a checkpoint blocked by a reader is refused", async () => {
  const { h, paths } = setup();
  await seedLocal(h, 2);
  const reader = new DatabaseSync(paths.auditDb);
  reader.exec("BEGIN");
  reader.prepare("SELECT COUNT(*) FROM audit").get();
  const writer = h.deps.openAudit();
  writer.append(entry("LATE"));
  await writeAuditAnchor(h.deps.keychain, writer.head());
  writer.close();
  writeLocalTrustFile(h, paths.trustFile);
  const archive = join(tempDir(), "out.tgz");
  const out = await run(["audit", "backup", "--output", archive], h.deps);
  reader.exec("COMMIT");
  reader.close();
  assert.equal(out.exitCode, 2);
  assert.match(parse(out.stdout).error.message, /could not be fully written/);
  assert.equal(existsSync(archive), false);
});

test("restore: a divergent backup shows the warning and records the previous head", async () => {
  const { h } = setup();
  await seedLocal(h, 2);
  const previous = snapshot(h).head;
  const out = await restoreFrom(h, makeArchive({ records: 3 }));
  assert.equal(out.exitCode, 0);
  const text = h.human.approvals[0]!.join("\n");
  assert.match(text, /history differs from this log at record 1/);
  const store = h.deps.openAudit();
  const [last] = store.list({ limit: 1 });
  assert.equal(last!.action, "restore");
  assert.match(last!.providerVersion, new RegExp(`previous ${previous.count}:${previous.hash}`));
  store.close();
});

test("restore: an older backup that is a prefix of the local log shows OLDER and no divergence warning", async () => {
  const { h, paths } = setup();
  await seedLocal(h, 2);
  const archive = join(tempDir(), "out.tgz");
  writeLocalTrustFile(h, paths.trustFile);
  await seedLocalTrust(h);
  writeLocalTrustFile(h, paths.trustFile);
  assert.equal((await run(["audit", "backup", "--output", archive], h.deps)).exitCode, 0);
  await seedLocal(h, 1);
  // Restore the older backup over a log that extends it: the local chain has the backup as a prefix.
  const out = await restoreFrom(h, archive);
  assert.equal(out.exitCode, 0);
  const text = h.human.approvals[0]!.join("\n");
  assert.doesNotMatch(text, /differs/);
  assert.match(text, /OLDER/);
});

test("import: the dialog shows actors, dates, actions and approvals with control characters stripped", async () => {
  const { h } = setup();
  const head = await seedLocal(h, 1);
  const out = await importFile(h, forge(head.hash, 2, "web\nEVIL\u202e"));
  assert.equal(out.exitCode, 0);
  const lines = h.human.approvals[0]!;
  for (const line of lines) assert.doesNotMatch(line, /[^\x20-\x7E]/);
  const text = lines.join("\n");
  assert.match(text, /web\?EVIL\?/);
  assert.match(text, /Actors: someone\/pi:s1/);
  assert.match(text, /From 2026-10-01T00:00:00.000Z to 2026-10-02T00:00:00.000Z/);
  assert.match(text, /Actions: set/);
  assert.match(text, /Approval claimed: none/);
});

test("restore: records keep their mirroredAt from the verified backup", async () => {
  const { h } = setup();
  await seedLocal(h, 1);
  const out = await restoreFrom(h, makeArchive({ records: 3, mirrored: true }));
  assert.equal(out.exitCode, 0);
  const store = h.deps.openAudit();
  const byName = new Map(store.list({ limit: 10 }).map((r) => [r.variableName, r.mirroredAt]));
  store.close();
  assert.equal(byName.get("B2"), "2026-11-05T00:00:00.000Z");
  assert.equal(byName.get("B1"), "2026-11-05T00:00:00.000Z");
  assert.equal(byName.get("B0"), "");
});

test("restore: a failure after the restore committed that only affects the restore record still reports success with a warning", async () => {
  const { h, paths } = setup();
  await seedLocal(h, 1);
  h.deps.openAudit = () => {
    const store = openAuditStore(paths.auditDb);
    store.append = () => {
      throw new Error("db busy");
    };
    return store;
  };
  const out = await restoreFrom(h, makeArchive({ records: 3 }));
  h.deps.openAudit = () => openAuditStore(paths.auditDb);
  assert.equal(out.exitCode, 0);
  assert.equal(out.body.ok, true);
  assert.equal(out.body.restored, true);
  assert.match(out.body.warning, /restore record/);
  const store = h.deps.openAudit();
  assert.equal(store.head().count, 3);
  assert.equal(h.keychain.store.get(ANCHOR_KEY), `3:${store.head().hash}`);
  store.close();
});
test("restore: a failure inside the replace transaction changes nothing and leaves no extra file", async () => {
  const { h, paths } = setup();
  await seedLocal(h, 1);
  await seedLocalTrust(h);
  const before = snapshot(h);
  const filesBefore = readdirSync(dirname(paths.auditDb)).sort();
  h.deps.openAudit = () => {
    const store = openAuditStore(paths.auditDb);
    const original = store.replaceChain.bind(store);
    store.replaceChain = (records, options) => original(records, { ...options, beforeCommit: () => { throw new Error("disk full"); } });
    return store;
  };
  const out = await restoreFrom(h, makeArchive({ records: 2 }));
  h.deps.openAudit = () => openAuditStore(paths.auditDb);
  assert.equal(out.exitCode, 1);
  assert.match(out.body.error.message, /disk full/);
  assert.deepEqual(snapshot(h), before);
  assert.deepEqual(readdirSync(dirname(paths.auditDb)).sort(), filesBefore);
  const db = new DatabaseSync(paths.auditDb);
  assert.throws(() => db.exec("DELETE FROM audit"), /append-only/);
  db.close();
});
test("restore: a rollback step that fails is reported and the original error is kept", async () => {
  const { h } = setup();
  await seedLocal(h, 1);
  const before = snapshot(h);
  h.deps.keychain = {
    ...h.deps.keychain,
    set: async () => {
      throw new Error("keychain locked");
    },
  };
  const out = await restoreFrom(h, makeArchive({ records: 2 }));
  assert.equal(out.exitCode, 1);
  assert.match(out.body.error.message, /keychain locked/);
  assert.match(out.body.error.message, /could not be rolled back: Keychain anchor/);
  assert.deepEqual(snapshot(h), before);
});

test("restore: a local log that is a strict prefix of a longer backup shows neither OLDER nor divergence", async () => {
  const { h } = setup();
  await seedLocal(h, 2);
  const local = h.deps.openAudit();
  const prefix = local.list({ limit: 10 }).reverse();
  local.close();
  const out = await restoreFrom(h, makeArchive({ prefix, records: 1 }));
  assert.equal(out.exitCode, 0);
  const text = h.human.approvals[0]!.join("\n");
  assert.doesNotMatch(text, /OLDER|differs/);
  assert.match(text, /Backup: 3 audit record\(s\)/);
});

test("restore: the divergence warning survives the dialog line cap with many destinations", async () => {
  const { h } = setup();
  await seedLocal(h, 3);
  const out = await restoreFrom(h, makeArchive({ records: 2, trustCount: 40 }));
  assert.equal(out.exitCode, 0);
  const lines = h.human.approvals[0]!;
  assert.ok(lines.length <= MAX_LINES, `${lines.length} lines`);
  assert.match(lines[1]!, /differs from this log at record 1/);
  assert.ok(lines.some((l) => /OLDER/.test(l)));
  assert.ok(lines.some((l) => /and 25 more/.test(l)));
});

test("restore: when every rollback step succeeds the original error and its exit code stand", async () => {
  const { h } = setup();
  await seedLocal(h, 1);
  const before = snapshot(h);
  const realSet = h.deps.keychain.set;
  let failed = false;
  h.deps.keychain = {
    ...h.deps.keychain,
    set: async (service, account, value) => {
      if (account === "audit-head" && !failed) {
        failed = true;
        throw new UsageError("keychain refused");
      }
      return realSet(service, account, value);
    },
  };
  const out = await restoreFrom(h, makeArchive({ records: 2 }));
  assert.equal(out.exitCode, 2);
  assert.equal(out.body.error.message, "keychain refused");
  assert.deepEqual(snapshot(h), before);
});

test("restore: when the audit.db rollback fails it is named with the original error", async () => {
  const { h, paths } = setup();
  await seedLocal(h, 1);
  const realSet = h.deps.keychain.set;
  let anchorFailed = false;
  h.deps.keychain = {
    ...h.deps.keychain,
    set: async (service, account, value) => {
      // Only the restore's own anchor write fails; the rollback's write goes through.
      if (account === "audit-head" && !anchorFailed) {
        anchorFailed = true;
        throw new Error("keychain locked");
      }
      return realSet(service, account, value);
    },
  };
  h.deps.openAudit = () => {
    const store = openAuditStore(paths.auditDb);
    const original = store.replaceChain.bind(store);
    let calls = 0;
    store.replaceChain = (records, options) => {
      // The first call is the restore; the second is its rollback.
      if (++calls === 2) throw new Error("rollback refused");
      return original(records, options);
    };
    return store;
  };
  const out = await restoreFrom(h, makeArchive({ records: 2 }));
  assert.equal(out.exitCode, 1);
  assert.equal(out.body.error.message, "keychain locked; could not be rolled back: audit.db");
});

test("restore: an anchor failure after the commit puts the previous rows and triggers back", async () => {
  const { h, paths } = setup();
  await seedLocal(h, 2);
  const before = snapshot(h);
  const realSet = h.deps.keychain.set;
  let anchorFailed = false;
  h.deps.keychain = {
    ...h.deps.keychain,
    set: async (service, account, value) => {
      // Only the restore's own anchor write fails; the rollback's write goes through.
      if (account === "audit-head" && !anchorFailed) {
        anchorFailed = true;
        throw new Error("keychain locked");
      }
      return realSet(service, account, value);
    },
  };
  const out = await restoreFrom(h, makeArchive({ records: 3 }));
  assert.equal(out.exitCode, 1);
  assert.equal(out.body.error.message, "keychain locked");
  assert.deepEqual(snapshot(h), before);
  const db = new DatabaseSync(paths.auditDb);
  assert.throws(() => db.exec("DELETE FROM audit"), /append-only/);
  db.close();
});
test("import: a non-empty mirroredAt in the file is dropped so the records are still mirrored locally", async () => {
  const { h } = setup();
  const head = await seedLocal(h, 1);
  const forged = forge(head.hash, 2).map((r) => ({ ...r, mirroredAt: "2026-10-09T00:00:00.000Z" }));
  const out = await importFile(h, forged);
  assert.equal(out.exitCode, 0);
  const store = h.deps.openAudit();
  const imported = store.list({ limit: 10 }).filter((r) => r.variableName.startsWith("I"));
  assert.equal(imported.length, 2);
  assert.ok(imported.every((r) => r.mirroredAt === ""));
  assert.ok(store.pendingMirror(100).some((r) => r.variableName === "I0"));
  store.close();
});

test("backup: a local chain that does not verify is refused and nothing is written", async () => {
  const { h, paths } = setup();
  await seedLocal(h, 2);
  const db = new DatabaseSync(paths.auditDb);
  db.exec("DROP TRIGGER audit_no_update");
  db.exec("UPDATE audit SET variable_name = 'EVIL' WHERE seq = 1");
  db.close();
  writeLocalTrustFile(h, paths.trustFile);
  const archive = join(tempDir(), "out.tgz");
  const out = await run(["audit", "backup", "--output", archive], h.deps);
  assert.equal(out.exitCode, 2);
  assert.match(parse(out.stdout).error.message, /audit chain does not verify/);
  assert.equal(existsSync(archive), false);
  assert.equal(h.exec.calls.some((c) => c.command === "tar"), false);
});

test("restore: a local log that stays locked refuses the restore and changes nothing", async () => {
  const { h, paths } = setup();
  await seedLocal(h, 2);
  const before = snapshot(h);
  h.deps.openAudit = () => {
    const store = openAuditStore(paths.auditDb);
    store.replaceChain = () => {
      throw new Error("database is locked");
    };
    return store;
  };
  const out = await restoreFrom(h, makeArchive({ records: 3 }));
  h.deps.openAudit = () => openAuditStore(paths.auditDb);
  assert.equal(out.exitCode, 2);
  assert.match(out.body.error.message, /local audit log is busy; nothing was changed/);
  assert.deepEqual(snapshot(h), before);
});
