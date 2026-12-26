import { createHash, randomBytes } from "node:crypto";
import { chmodSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { AuditAnchor, AuditEntryInput, AuditRecord, AuditStore, AuditVerification, WrittenDestination } from "./types.ts";
import { compressText, decompressText } from "../compression/compressor.ts";

export const GENESIS_HASH = "0".repeat(64);
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/** Text fields that benefit from compression (URLs, paths, emails, project names). */
const COMPRESSIBLE_FIELDS = new Set<string>([
  "target", "environment", "variableName", "actorHuman", "actorAgent", "project", "providerVersion",
]);

const COLUMNS: Array<[keyof AuditRecord, string]> = [
  ["auditId", "audit_id"],
  ["ts", "ts"],
  ["actorHuman", "actor_human"],
  ["actorAgent", "actor_agent"],
  ["project", "project"],
  ["provider", "provider"],
  ["target", "target"],
  ["environment", "environment"],
  ["variableName", "variable_name"],
  ["action", "action"],
  ["sensitive", "sensitive"],
  ["sourceKind", "source_kind"],
  ["result", "result"],
  ["providerVersion", "provider_version"],
  ["errorCode", "error_code"],
  ["approval", "approval"],
  ["prevHash", "prev_hash"],
  ["hash", "hash"],
  ["mirroredAt", "mirrored_at"],
];

const SCHEMA = `
CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  ${COLUMNS.map(([, col]) => `${col} ${col === "sensitive" ? "INTEGER" : "TEXT"} NOT NULL${col === "approval" ? " DEFAULT ''" : ""}`).join(",\n  ")}
);
CREATE UNIQUE INDEX IF NOT EXISTS audit_id_idx ON audit(audit_id);
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
WHEN ${COLUMNS.filter(([, col]) => col !== "mirrored_at")
  .map(([, col]) => `NEW.${col} IS NOT OLD.${col}`)
  .concat("NEW.seq IS NOT OLD.seq")
  .join(" OR ")}
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
`;

/**
 * Databases created before approval modes have no approval column and an update trigger that
 * does not cover it: add both. Old rows get '' and keep their hashes (see computeHash).
 */
const APPROVAL_MIGRATION = "ALTER TABLE audit ADD COLUMN approval TEXT NOT NULL DEFAULT ''";
const APPROVAL_TRIGGER = `
CREATE TRIGGER IF NOT EXISTS audit_no_update_approval BEFORE UPDATE ON audit
WHEN NEW.approval IS NOT OLD.approval
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
`;

/** JSON with sorted keys, so the hash does not depend on property order. */
export function canonicalJson(value: Record<string, unknown>): string {
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(value).sort()) sorted[key] = value[key];
  return JSON.stringify(sorted);
}

/** The approval field is hashed only when set, so records written before it existed still verify. */
export function computeHash(prevHash: string, record: Omit<AuditRecord, "hash" | "mirroredAt">): string {
  const { approval, ...rest } = record;
  const hashed: Record<string, unknown> = approval ? { ...rest, approval } : rest;
  return createHash("sha256").update(`${prevHash}\n${canonicalJson(hashed)}`).digest("hex");
}

export function newAuditId(now = Date.now()): string {
  let time = "";
  let t = now;
  for (let i = 0; i < 10; i++) {
    time = CROCKFORD[t % 32] + time;
    t = Math.floor(t / 32);
  }
  const random = [...randomBytes(16)].map((b) => CROCKFORD[b % 32]).join("");
  return time + random;
}

type Row = Record<string, string | number | bigint | null>;

function fromRow(row: Row): AuditRecord {
  const record: Record<string, unknown> = {};
  for (const [field, col] of COLUMNS) {
    const raw = col === "sensitive" ? Number(row[col]) === 1 : String(row[col] ?? "");
    record[field] = typeof raw === "string" && COMPRESSIBLE_FIELDS.has(field) ? decompressText(raw) : raw;
  }
  return record as unknown as AuditRecord;
}

function withoutChainFields(record: AuditRecord): Omit<AuditRecord, "hash" | "mirroredAt"> {
  const { hash: _hash, mirroredAt: _mirroredAt, ...rest } = record;
  return rest;
}

/** The live log was written to between its verification and the write lock; nothing was changed. */
export class AuditChangedError extends Error {
  constructor() {
    super("the audit log changed while the restore was being prepared; nothing was changed");
    this.name = "AuditChangedError";
  }
}

export function openAuditStore(dbPath: string): AuditStore {
  mkdirSync(dirname(dbPath), { recursive: true, mode: 0o700 });
  const db = new DatabaseSync(dbPath);
  chmodSync(dbPath, 0o600);
  // The busy timeout comes first: switching to WAL takes locks, and processes opening the log at the same instant would otherwise fail with "database is locked".
  db.exec("PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL;");
  db.exec(SCHEMA);
  const columns = (db.prepare("PRAGMA table_info(audit)").all() as Row[]).map((c) => String(c.name));
  if (!columns.includes("approval")) db.exec(APPROVAL_MIGRATION);
  db.exec(APPROVAL_TRIGGER);

  const insert = db.prepare(
    `INSERT INTO audit (${COLUMNS.map(([, c]) => c).join(", ")}) VALUES (${COLUMNS.map(() => "?").join(", ")})`,
  );
  const lastHash = db.prepare("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1");
  const countRows = db.prepare("SELECT COUNT(*) AS n FROM audit");
  const lastCapture = db.prepare(
    "SELECT environment, ts, provider_version FROM audit WHERE action IN ('capture', 'protect', 'unprotect') AND result = 'applied' AND target = ? " +
      "AND source_kind IN ('capture-read', 'capture-generate') ORDER BY seq DESC LIMIT 1",
  );
  const keychainItems = db.prepare("SELECT DISTINCT target FROM audit WHERE provider = 'keychain' AND result = 'applied' AND action IN ('capture', 'protect', 'unprotect')");
  const lastStored = db.prepare(
    "SELECT action, provider_version FROM audit WHERE provider = 'keychain' AND result = 'applied' AND target = ? " +
      "AND (action IN ('protect', 'unprotect') OR (action = 'capture' AND source_kind <> 'capture-from')) ORDER BY seq DESC LIMIT 1",
  );
  const writtenDestinations = db.prepare(
    "SELECT a.provider, a.target, a.environment, a.variable_name, a.ts, g.writes FROM audit a JOIN (" +
      "SELECT MAX(seq) AS seq, COUNT(*) AS writes FROM audit WHERE project = ? AND result = 'applied' AND action IN ('set', 'rotate') " +
      "GROUP BY provider, target, variable_name) g ON a.seq = g.seq ORDER BY a.variable_name, a.target, a.provider",
  );

  const toParams = (record: AuditRecord) =>
    COLUMNS.map(([field]) => {
      const value = record[field];
      if (typeof value === "boolean") return value ? 1 : 0;
      if (typeof value === "string" && COMPRESSIBLE_FIELDS.has(field)) return compressText(value);
      return value;
    });

  /** Checks a record's text fields and its link and hash against `prev`; O(1) per record, touches no database. */
  const checkRecord = (record: AuditRecord, prev: string): void => {
    // A text that already looks compressed would be stored raw and then fail to read back forever.
    for (const field of COMPRESSIBLE_FIELDS) {
      const value = record[field as keyof AuditRecord];
      if (typeof value !== "string") continue;
      let roundTrips = false;
      try {
        roundTrips = decompressText(compressText(value)) === value;
      } catch {
        roundTrips = false;
      }
      if (!roundTrips) throw new Error(`audit record ${record.auditId} has a ${field} that cannot be stored safely`);
    }
    if (record.prevHash !== prev || computeHash(prev, withoutChainFields(record)) !== record.hash) {
      throw new Error(`audit chain does not continue at ${record.auditId}`);
    }
  };

  /** Inserts the records after `start`, checking each one; the caller owns the transaction. Returns the new head hash. */
  const insertChain = (records: AuditRecord[], start: string): string => {
    let prev = start;
    for (const original of records) {
      const record: AuditRecord = { ...original };
      checkRecord(record, prev);
      insert.run(...toParams(record));
      prev = record.hash;
    }
    return prev;
  };

  const store: AuditStore = {
    async replaceChain(records, options = {}) {
      // Everything O(n) that only reads happens BEFORE the write lock, so a long log never makes a concurrent
      // writer wait past busy_timeout: the live chain against the caller's anchor, and the new records in memory.
      const previousHead = store.head();
      // True only when the live chain is intact and contains the caller's anchor (previousHead then extends it).
      const anchorVerified = options.anchor ? store.verify(options.anchor).ok : false;
      let prev = GENESIS_HASH;
      for (const record of records) {
        checkRecord(record, prev);
        prev = record.hash;
      }
      // BEGIN IMMEDIATE waits (busy_timeout) for other writers, then blocks them until COMMIT/ROLLBACK.
      db.exec("BEGIN IMMEDIATE");
      try {
        // O(1): the log verified above must still be the one that is replaced.
        const lockedHead = store.head();
        if (lockedHead.count !== previousHead.count || lockedHead.hash !== previousHead.hash) throw new AuditChangedError();
        // Dropping the append-only triggers is safe only here: it happens in this same transaction,
        // after the human approved the restore, and the canonical triggers are re-created before
        // COMMIT. Any failure rolls the whole transaction back, which brings the triggers back with it.
        for (const trigger of ["audit_no_delete", "audit_no_update", "audit_no_update_approval"]) db.exec(`DROP TRIGGER IF EXISTS ${trigger}`);
        db.exec("DELETE FROM audit");
        db.exec("DELETE FROM sqlite_sequence WHERE name = 'audit'");
        // The records were checked above (and the backup in a scratch database before the dialog): insert only.
        for (const record of records) insert.run(...toParams({ ...record }));
        db.exec(SCHEMA);
        db.exec(APPROVAL_TRIGGER);
        // O(1) guard: the rows now stored end exactly at the last verified record.
        const head = store.head();
        if (head.count !== records.length || head.hash !== prev) throw new Error("the replaced audit log does not match the records given");
        if (options.expectedHead && (head.count !== options.expectedHead.count || head.hash !== options.expectedHead.hash)) {
          throw new Error("the replaced audit log does not match the expected head");
        }
        // Awaited with the lock still held (node:sqlite keeps the transaction open across awaits on
        // this connection): the caller's other writes (Keychain, trust.json) happen before COMMIT, and if
        // any of them throws, the ROLLBACK leaves rows, triggers and every concurrent writer's records untouched.
        await options.beforeCommit?.({ previousHead, anchorVerified });
        db.exec("COMMIT");
      } catch (error) {
        // An error SQLite already rolled back itself (e.g. SQLITE_FULL) leaves no transaction: do not mask the original error.
        if (db.isTransaction) db.exec("ROLLBACK");
        throw error;
      }
    },
    appendChain(records: AuditRecord[]): void {
      db.exec("BEGIN IMMEDIATE");
      try {
        insertChain(records, String((lastHash.get() as Row | undefined)?.hash ?? GENESIS_HASH));
        db.exec("COMMIT");
      } catch (error) {
        if (db.isTransaction) db.exec("ROLLBACK");
        throw error;
      }
    },
    checkpoint(): boolean {
      const row = db.prepare("PRAGMA wal_checkpoint(TRUNCATE)").get() as Row;
      return Number(row.busy) === 0;
    },
    append(entry: AuditEntryInput): AuditRecord {
      // Outside the try: ROLLBACK only runs after a BEGIN that succeeded.
      db.exec("BEGIN IMMEDIATE");
      try {
        const prevHash = String((lastHash.get() as Row | undefined)?.hash ?? GENESIS_HASH);
        const base = { ...entry, approval: entry.approval ?? ("" as const), auditId: newAuditId(), prevHash };
        const record: AuditRecord = { ...base, hash: computeHash(prevHash, base), mirroredAt: "" };
        insert.run(...toParams(record));
        db.exec("COMMIT");
        return record;
      } catch (error) {
        if (db.isTransaction) db.exec("ROLLBACK");
        throw error;
      }
    },
    list(options = {}) {
      const limit = options.limit ?? 50;
      const rows = options.project
        ? db.prepare("SELECT * FROM audit WHERE project = ? ORDER BY seq DESC LIMIT ?").all(options.project, limit)
        : db.prepare("SELECT * FROM audit ORDER BY seq DESC LIMIT ?").all(limit);
      return (rows as Row[]).map(fromRow);
    },
    head(): AuditAnchor {
      return {
        count: Number((countRows.get() as Row).n),
        hash: String((lastHash.get() as Row | undefined)?.hash ?? GENESIS_HASH),
      };
    },
    verify(anchor?: AuditAnchor): AuditVerification {
      let prev = GENESIS_HASH;
      let count = 0;
      let hashAtAnchor = anchor && anchor.count === 0 ? GENESIS_HASH : undefined;
      for (const row of db.prepare("SELECT * FROM audit ORDER BY seq ASC").iterate() as Iterable<Row>) {
        const record = fromRow(row);
        if (record.prevHash !== prev || computeHash(prev, withoutChainFields(record)) !== record.hash) {
          return { ok: false, count, brokenAt: record.auditId };
        }
        prev = record.hash;
        count++;
        if (anchor && count === anchor.count) hashAtAnchor = record.hash;
      }
      if (anchor && (count < anchor.count || hashAtAnchor !== anchor.hash)) return { ok: false, count, brokenAt: "truncated" };
      return { ok: true, count };
    },
    lastCaptureOrigin(target) {
      const row = lastCapture.get(target) as Row | undefined;
      return row === undefined ? null : String(row.environment ?? "");
    },
    lastCapture(target) {
      const row = lastCapture.get(target) as Row | undefined;
      return row === undefined
        ? null
        : // A time alone is always stored as it is; with the proof of a protected item it may be compressed.
          { origin: String(row.environment ?? ""), ts: String(row.ts ?? ""), itemModified: decompressText(String(row.provider_version ?? "")) };
    },
    lastStored(target) {
      const row = lastStored.get(compressText(target)) as Row | undefined;
      return row === undefined ? null : { action: String(row.action), providerVersion: decompressText(String(row.provider_version ?? "")) };
    },
    keychainItems: () => (keychainItems.all() as Row[]).map((row) => decompressText(String(row.target))).sort(),
    writtenDestinations(project): WrittenDestination[] {
      return (writtenDestinations.all(project) as Row[]).map((row) => ({
        provider: String(row.provider ?? ""),
        target: String(row.target ?? ""),
        environment: String(row.environment ?? ""),
        variableName: String(row.variable_name ?? ""),
        lastWrittenAt: String(row.ts ?? ""),
        writes: Number(row.writes),
      }));
    },
    pendingMirror(limit) {
      const rows = db.prepare("SELECT * FROM audit WHERE mirrored_at = '' ORDER BY seq ASC LIMIT ?").all(limit);
      return (rows as Row[]).map(fromRow);
    },
    markMirrored(auditIds, ts) {
      const update = db.prepare("UPDATE audit SET mirrored_at = ? WHERE audit_id = ? AND mirrored_at = ''");
      // Outside the try: ROLLBACK only runs after a BEGIN that succeeded.
      db.exec("BEGIN IMMEDIATE");
      try {
        for (const id of auditIds) update.run(ts, id);
        db.exec("COMMIT");
      } catch (error) {
        if (db.isTransaction) db.exec("ROLLBACK");
        throw error;
      }
    },
    close() {
      db.close();
    },
  };
  return store;
}
