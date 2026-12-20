import { createHash, randomBytes } from "node:crypto";
import { isIP } from "node:net";
import type { Keychain } from "../platform/keychain.ts";
import type { DbCredentialSource, DbEngine } from "../policy/types.ts";
import { SourceError } from "./source-error.ts";

export type { DbCredentialSource, DbEngine };

/** The created credential. `url` is the secret; the caller must not print it. */
export interface DBCredentialResult {
  username: string;
  url: string;
  ttlMs: number;
  expiresAt: Date;
}

/** A minimal SQL client, so tests can inject a fake without a database. */
export interface DbClient {
  query(sql: string): Promise<Array<Record<string, unknown>>>;
  end(): Promise<void>;
}

export interface DbConnectOptions {
  engine: DbEngine;
  host: string;
  port: number;
  database: string;
  user: string;
  password: string;
  tls: "require" | "disable";
  /** PEM CA bundle the admin connection trusts besides Node's store (tls "require" only). */
  ca?: string;
}

export type DbConnect = (options: DbConnectOptions) => Promise<DbClient>;

export interface DbCredentialDeps {
  keychain: Keychain;
  connect?: DbConnect;
  now?: () => number;
  /** The policy variable the credential belongs to: sweeps never touch another variable's users. */
  scope?: string;
  /** PEM contents of `source.ca`, read by the resolver (inside the project); never read from disk here. */
  ca?: string;
  /** Receives a housekeeping failure (never blocks the credential): a stable code and a message without values. */
  warn?: (code: "db_sweep_failed" | "db_drop_failed", message: string) => void;
}

export const DEFAULT_TTL = "1h";
/** MySQL user names are at most 32 characters: zks_ + 8 readable + 6 tag + _ + 12 random = 31. */
const DB_PART_MAX = 8;
const RANDOM_PART = /^[0-9a-f]{12}$/;

/** Parses a TTL string like "1h", "30m", "1d", "90s" into milliseconds. */
export function parseTTL(ttl: string): number {
  const match = /^(\d+)([smhd])$/.exec(ttl);
  if (!match) throw new SourceError("invalid_ttl", `Invalid TTL: ${ttl}`);
  const mult: Record<string, number> = { s: 1, m: 60, h: 3600, d: 86400 };
  const value = parseInt(match[1]!, 10) * mult[match[2]!]! * 1000;
  if (value <= 0) throw new SourceError("invalid_ttl", `Invalid TTL: ${ttl}`);
  return value;
}

/**
 * The user name prefix zks uses for exactly one database and variable: up to 8 readable characters
 * plus a tag hashed from the exact (case-sensitive) database name and the variable, so app, app_x,
 * names sharing a start and two variables on the same database never match each other.
 */
export function userPrefix(database: string, scope = ""): string {
  const readable = database.toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, DB_PART_MAX);
  return `zks_${readable}${createHash("sha256").update(`${database}\0${scope}`).digest("hex").slice(0, 6)}_`;
}

/** True only for a user zks created for this database and variable: its prefix followed by exactly 12 hex. */
export function isZksUserOf(database: string, user: string, scope = ""): boolean {
  const prefix = userPrefix(database, scope);
  return user.startsWith(prefix) && RANDOM_PART.test(user.slice(prefix.length));
}

/** Generates a random database user name: zks_<database><tag>_<12 hex>, at most 32 characters. */
export function generateDbUser(database = "db", scope = ""): string {
  return userPrefix(database, scope) + randomBytes(6).toString("hex");
}

/**
 * The name the new user logs in with. Supabase's pooler (Supavisor) routes logins by `user.<ref>`,
 * which the admin user already carries; a direct connection uses the bare name.
 */
export function loginName(source: DbCredentialSource, user: string): string {
  const dot = source.username.indexOf(".");
  return source.host.toLowerCase().endsWith(".pooler.supabase.com") && dot > 0 ? user + source.username.slice(dot) : user;
}

/** Generates a random database password (base64url, so it never needs quoting). */
export function generateDbPassword(bytes = 32): string {
  return randomBytes(bytes).toString("base64url");
}

/** Double-quoted PostgreSQL identifier. */
export function pgIdent(value: string): string {
  return `"${value.replace(/"/g, '""')}"`;
}

/** Single-quoted PostgreSQL literal (standard_conforming_strings: backslashes are literal). */
export function pgLiteral(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

/** Backtick-quoted MySQL identifier. */
export function mysqlIdent(value: string): string {
  return `\`${value.replace(/`/g, "``")}\``;
}

/** Single-quoted MySQL literal; MySQL treats backslash as an escape character by default. */
export function mysqlLiteral(value: string): string {
  return `'${value.replace(/\\/g, "\\\\").replace(/'/g, "''")}'`;
}

/** `'user'@'%'`, the account form MySQL expects. */
export function mysqlAccount(user: string): string {
  return `${mysqlLiteral(user)}@'%'`;
}

/** The SQL that creates a PostgreSQL role valid until `expiresAt` with the requested grants. */
export function postgresCreateSql(database: string, user: string, password: string, expiresAt: Date, grants: "read" | "write"): string[] {
  const role = pgIdent(user);
  const until = expiresAt.toISOString().replace(/\.\d{3}Z$/, "Z");
  const tables = grants === "write" ? "SELECT, INSERT, UPDATE, DELETE" : "SELECT";
  const sql = [
    `CREATE ROLE ${role} WITH LOGIN NOINHERIT PASSWORD ${pgLiteral(password)} VALID UNTIL ${pgLiteral(until)}`,
    `GRANT CONNECT ON DATABASE ${pgIdent(database)} TO ${role}`,
    `GRANT USAGE ON SCHEMA public TO ${role}`,
    `GRANT ${tables} ON ALL TABLES IN SCHEMA public TO ${role}`,
  ];
  if (grants === "write") sql.push(`GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ${role}`);
  return sql;
}

/**
 * The SQL that removes a zks PostgreSQL role: a non-superuser admin (Supabase, RDS) first takes
 * membership, which DROP OWNED needs. Objects the role created are dropped with it, never reassigned:
 * handing them to the admin would let a short-lived role plant a SECURITY DEFINER function that
 * later runs with the admin's privileges.
 */
export function postgresDropSql(user: string): string[] {
  const role = pgIdent(user);
  return [`GRANT ${role} TO CURRENT_USER`, `DROP OWNED BY ${role}`, `DROP ROLE IF EXISTS ${role}`];
}

export function mysqlEventName(user: string): string {
  return `zks_expire_${user}`;
}

/**
 * The SQL that creates the one-shot event dropping a MySQL user after `ttlSeconds` (server clock,
 * so a skewed zks clock cannot schedule it in the past), then the user and its grants. MySQL has
 * no time-based account expiry, so the event is what enforces the TTL; it exists before the user.
 * The event also ends the open sessions of the user it dropped (DROP USER leaves them running).
 */
export function mysqlCreateSql(
  database: string,
  user: string,
  password: string,
  ttlSeconds: number,
  grants: "read" | "write",
  tls: "require" | "disable",
): { event: string[]; user: string[]; grants: string[] } {
  const account = mysqlAccount(user);
  const tables = grants === "write" ? "SELECT, INSERT, UPDATE, DELETE" : "SELECT";
  // In GRANT ... ON db.*, _ and % are wildcards: escape them so only this database matches.
  const grantDb = mysqlIdent(database.replace(/[_%]/g, "\\$&"));
  return {
    event: [
      [
        `CREATE EVENT ${mysqlIdent(database)}.${mysqlIdent(mysqlEventName(user))} ON SCHEDULE AT CURRENT_TIMESTAMP + INTERVAL ${ttlSeconds} SECOND ON COMPLETION NOT PRESERVE DO BEGIN`,
        "DECLARE done INT DEFAULT 0;",
        "DECLARE pid BIGINT UNSIGNED;",
        `DECLARE sessions CURSOR FOR SELECT ID FROM information_schema.PROCESSLIST WHERE USER = ${mysqlLiteral(user)};`,
        "DECLARE CONTINUE HANDLER FOR NOT FOUND SET done = 1;",
        `DROP USER IF EXISTS ${account};`,
        "OPEN sessions;",
        "kill_loop: LOOP",
        "FETCH sessions INTO pid;",
        "IF done THEN LEAVE kill_loop; END IF;",
        // Only the KILL error is ignored (thread already gone, or no CONNECTION_ADMIN): the loop goes on.
        // DROP USER above is outside this block, so its failure still aborts the event.
        "BEGIN DECLARE CONTINUE HANDLER FOR SQLEXCEPTION BEGIN END; KILL pid; END;",
        "END LOOP;",
        "CLOSE sessions;",
        "END",
      ].join(" "),
    ],
    user: [`CREATE USER ${account} IDENTIFIED BY ${mysqlLiteral(password)}${tls === "require" ? " REQUIRE SSL" : ""}`],
    grants: [`GRANT ${tables} ON ${grantDb}.* TO ${account}`],
  };
}

export function mysqlDropSql(database: string, user: string): string[] {
  return [
    `DROP EVENT IF EXISTS ${mysqlIdent(database)}.${mysqlIdent(mysqlEventName(user))}`,
    `DROP USER IF EXISTS ${mysqlAccount(user)}`,
  ];
}

/** The connection URL delivered to the targets. */
/** The only PostgreSQL TLS form Prisma's Rust engine (Prisma 6 app, Prisma CLI) verifies: chain and host name. */
export const PRISMA_PG_TLS: Readonly<Record<string, string>> = Object.freeze({ sslmode: "require", sslaccept: "strict" });

export function connectionUrl(
  engine: DbEngine,
  host: string,
  port: number,
  database: string,
  user: string,
  password: string,
  tls: "require" | "disable",
  urlParams?: Record<string, string>,
): string {
  const auth = `${encodeURIComponent(user)}:${encodeURIComponent(password)}`;
  const at = `${host.includes(":") ? `[${host}]` : host}:${port}/${encodeURIComponent(database)}`;
  if (urlParams) {
    const query = Object.entries(urlParams).map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join("&");
    return `${engine === "mysql" ? "mysql" : "postgresql"}://${auth}@${at}${query ? `?${query}` : ""}`;
  }
  if (engine === "mysql") return `mysql://${auth}@${at}${tls === "require" ? "?ssl-mode=VERIFY_IDENTITY" : ""}`;
  return `postgresql://${auth}@${at}?sslmode=${tls === "require" ? "verify-full" : "disable"}`;
}

/** mysql2 checks the host name only with verifyIdentity; rejectUnauthorized alone accepts any trusted certificate. */
export function mysqlTlsOptions(tls: "require" | "disable", ca?: string): Record<string, unknown> {
  // Without TLS, MySQL 8's caching_sha2_password sends the password RSA-encrypted with a key the
  // server hands over; that is only acceptable because tls "disable" is limited to localhost.
  return tls === "require" ? { ssl: { rejectUnauthorized: true, verifyIdentity: true, ...(ca ? { ca } : {}) } } : { allowPublicKeyRetrieval: true };
}

/** pg verifies the host name by default; SNI (servername) is only valid for a DNS name. */
export function pgTlsOptions(host: string, tls: "require" | "disable", ca?: string): { ssl: false | Record<string, unknown> } {
  if (tls === "disable") return { ssl: false };
  return { ssl: { rejectUnauthorized: true, ...(isIP(host) ? {} : { servername: host }), ...(ca ? { ca } : {}) } };
}

/** Connects with the pg or mysql2 driver. TLS verifies the certificate and the host name. */
export const defaultConnect: DbConnect = async (options) => {
  if (options.engine === "mysql") {
    const mysql = await import("mysql2/promise");
    const connection = await mysql.createConnection({
      host: options.host,
      port: options.port,
      database: options.database,
      user: options.user,
      password: options.password,
      multipleStatements: false,
      ...mysqlTlsOptions(options.tls, options.ca),
    });
    return {
      async query(sql) {
        const [rows] = await connection.query(sql);
        return Array.isArray(rows) ? (rows as Array<Record<string, unknown>>) : [];
      },
      end: () => connection.end(),
    };
  }
  const { default: pg } = await import("pg");
  const client = new pg.Client({
    host: options.host,
    port: options.port,
    database: options.database,
    user: options.user,
    password: options.password,
    ...pgTlsOptions(options.host, options.tls, options.ca),
  });
  await client.connect();
  return {
    async query(sql) {
      return (await client.query(sql)).rows as Array<Record<string, unknown>>;
    },
    end: () => client.end(),
  };
};

/** Reads the admin password from the Keychain and opens an admin connection. */
async function connectAdmin(source: DbCredentialSource, deps: DbCredentialDeps): Promise<DbClient> {
  const engine = source.engine ?? "postgres";
  const secret = await deps.keychain.get(source.admin.service, source.admin.account);
  if (!secret) {
    throw new SourceError(
      "source_missing",
      `db-credential for ${source.database}: Keychain item ${source.admin.service}/${source.admin.account} with the admin password not found`,
    );
  }
  try {
    return await (deps.connect ?? defaultConnect)({
      engine,
      host: source.host,
      port: source.port ?? (engine === "mysql" ? 3306 : 5432),
      database: source.database,
      user: source.username,
      password: secret.reveal(),
      tls: source.tls ?? "require",
      ...(deps.ca ? { ca: deps.ca } : {}),
    });
  } finally {
    secret.dispose();
  }
}

/** Driver errors can quote the SQL they ran; report only the error class and code. */
function safeFailure(database: string, action: string, error: unknown): SourceError {
  if (error instanceof SourceError) return error;
  const code = typeof (error as { code?: unknown })?.code === "string" ? ` (${(error as { code: string }).code})` : "";
  return new SourceError("source_failed", `db-credential for ${database}: ${action} failed${code}`);
}

async function runAll(client: DbClient, sql: string[]): Promise<void> {
  for (const statement of sql) await client.query(statement);
}

async function dropQuietly(client: DbClient, sql: string[]): Promise<void> {
  for (const statement of sql) await client.query(statement).catch(() => undefined);
}

async function mysqlZksUsers(client: DbClient, database: string, scope: string): Promise<string[]> {
  const prefix = userPrefix(database, scope);
  return (await client.query(`SELECT User AS user FROM mysql.user WHERE Host = '%' AND LEFT(User, ${prefix.length}) = ${mysqlLiteral(prefix)}`))
    .map((r) => String(r.user))
    .filter((u) => isZksUserOf(database, u, scope));
}

/**
 * Ends the open sessions of zks users of this variable whose account is already gone (the expiry
 * event drops the user and, when its KILL was refused, leaves the session). Best effort, like the
 * KILL after DROP USER: it needs CONNECTION_ADMIN and read access to the process list.
 */
async function killOrphanSessions(client: DbClient, source: DbCredentialSource, scope: string): Promise<void> {
  if ((source.engine ?? "postgres") !== "mysql") return;
  try {
    const prefix = userPrefix(source.database, scope);
    // Process list first, accounts second: a user created in between by a concurrent apply is in the
    // later read, so its valid session is never killed; a user absent from it is really gone.
    const sessions = await client.query(
      `SELECT ID AS id, USER AS user FROM information_schema.PROCESSLIST WHERE LEFT(USER, ${prefix.length}) = ${mysqlLiteral(prefix)}`,
    );
    const existing = new Set(await mysqlZksUsers(client, source.database, scope));
    for (const s of sessions) {
      const user = String(s.user);
      if (isZksUserOf(source.database, user, scope) && !existing.has(user)) await client.query(`KILL ${Number(s.id)}`).catch(() => undefined);
    }
  } catch {
    // Not fatal: the sweep itself still runs.
  }
}

/** The zks users of `database` that `sweep` removes: expired ones, or every one with `all`. */
async function sweepable(client: DbClient, source: DbCredentialSource, all: boolean, scope = ""): Promise<string[]> {
  const prefix = userPrefix(source.database, scope);
  if ((source.engine ?? "postgres") === "postgres") {
    const rows = await client.query(
      `SELECT rolname FROM pg_roles WHERE starts_with(rolname, ${pgLiteral(prefix)})` +
        (all ? "" : " AND rolvaliduntil IS NOT NULL AND rolvaliduntil < now()"),
    );
    return rows.map((r) => String(r.rolname)).filter((u) => isZksUserOf(source.database, u, scope));
  }
  const users = await mysqlZksUsers(client, source.database, scope);
  if (all) return users;
  // The expiry event drops itself after running; a zks user without its event outlived its TTL.
  const events = new Set(
    (await client.query(`SELECT EVENT_NAME AS name FROM information_schema.EVENTS WHERE EVENT_SCHEMA = ${mysqlLiteral(source.database)}`)).map((r) =>
      String(r.name),
    ),
  );
  return users.filter((u) => !events.has(mysqlEventName(u)));
}

export interface SweepResult {
  dropped: string[];
  /** Users found but not dropped, with the driver's error code (never its message). */
  failed: Array<{ user: string; code: string }>;
}

async function dropUsers(client: DbClient, source: DbCredentialSource, users: string[]): Promise<SweepResult> {
  const result: SweepResult = { dropped: [], failed: [] };
  for (const user of users) {
    try {
      if ((source.engine ?? "postgres") === "postgres") {
        // Ends open sessions too; needs pg_signal_backend or superuser, so a refusal is not fatal.
        await client.query(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = ${pgLiteral(user)}`).catch(() => undefined);
        await runAll(client, postgresDropSql(user));
      } else {
        await runAll(client, mysqlDropSql(source.database, user));
        // DROP USER leaves open sessions running; end them (best effort, needs CONNECTION_ADMIN).
        const sessions = await client.query(`SELECT ID AS id FROM information_schema.PROCESSLIST WHERE USER = ${mysqlLiteral(user)}`).catch(() => []);
        for (const s of sessions) await client.query(`KILL ${Number(s.id)}`).catch(() => undefined);
      }
      result.dropped.push(user);
    } catch (error) {
      const code = (error as { code?: unknown })?.code;
      result.failed.push({ user, code: typeof code === "string" ? code : "drop_failed" });
    }
  }
  return result;
}

/**
 * Drops the zks users of the source's database: expired ones, or with `all` every one (revoke).
 * Returns the dropped and the failed user names, never a password.
 */
export async function sweepDbCredentials(source: DbCredentialSource, deps: DbCredentialDeps, all = false): Promise<SweepResult> {
  let client: DbClient | undefined;
  try {
    client = await connectAdmin(source, deps);
    await killOrphanSessions(client, source, deps.scope ?? "");
    return await dropUsers(client, source, await sweepable(client, source, all, deps.scope));
  } catch (error) {
    throw safeFailure(source.database, "sweep", error);
  } finally {
    await client?.end().catch(() => undefined);
  }
}

/**
 * Creates a short-lived database user and returns its connection URL.
 * PostgreSQL enforces the TTL with VALID UNTIL; MySQL with a one-shot event that drops the user,
 * so MySQL fails closed when the event scheduler is off. Expired zks users of the same database
 * are dropped first. Nothing here prints SQL or values.
 */
export async function resolveDBCredential(source: DbCredentialSource, deps: DbCredentialDeps): Promise<DBCredentialResult> {
  const engine = source.engine ?? "postgres";
  const tls = source.tls ?? "require";
  const grants = source.grants ?? "read";
  const ttlMs = parseTTL(source.ttl ?? DEFAULT_TTL);
  const expiresAt = new Date((deps.now ?? Date.now)() + ttlMs);
  const user = generateDbUser(source.database, deps.scope);
  const password = generateDbPassword();
  let client: DbClient | undefined;
  let created = false;
  try {
    client = await connectAdmin(source, deps);
    if (engine === "mysql") {
      const rows = await client.query("SELECT @@GLOBAL.event_scheduler AS scheduler");
      if (String(rows[0]?.scheduler ?? "").toUpperCase() !== "ON") {
        throw new SourceError(
          "db_expiry_unavailable",
          `db-credential for ${source.database}: the MySQL event scheduler is off, so the credential could not expire; set event_scheduler=ON`,
        );
      }
    }
    // Housekeeping: an admin allowed to create users but not to list them still gets its credential.
    await killOrphanSessions(client, source, deps.scope ?? "");
    try {
      const swept = await dropUsers(client, source, await sweepable(client, source, false, deps.scope));
      for (const f of swept.failed) deps.warn?.("db_drop_failed", `db-credential for ${source.database}: dropping ${f.user} failed (${f.code})`);
    } catch (error) {
      const code = (error as { code?: unknown })?.code;
      deps.warn?.(
        "db_sweep_failed",
        `db-credential for ${source.database}: listing expired users failed${typeof code === "string" ? ` (${code})` : ""}; expired users may pile up, run zks db-credential sweep`,
      );
    }
    if (engine === "postgres") {
      const [create, ...grantSql] = postgresCreateSql(source.database, user, password, expiresAt, grants);
      await client.query(create!);
      created = true;
      await runAll(client, grantSql);
    } else {
      const sql = mysqlCreateSql(source.database, user, password, ttlMs / 1000, grants, tls);
      await runAll(client, sql.event);
      created = true;
      await runAll(client, sql.user);
      await runAll(client, sql.grants);
    }
    const port = source.port ?? (engine === "mysql" ? 3306 : 5432);
    // For Prisma's Rust engine (client "prisma"), verify-full means "prefer": its verifying form is the default.
    const params = source.urlParams ?? (engine === "postgres" && tls === "require" && source.client === "prisma" ? PRISMA_PG_TLS : undefined);
    return { username: user, url: connectionUrl(engine, source.host, port, source.database, loginName(source, user), password, tls, params), ttlMs, expiresAt };
  } catch (error) {
    if (created && client) await dropQuietly(client, engine === "postgres" ? postgresDropSql(user) : mysqlDropSql(source.database, user));
    throw safeFailure(source.database, "creating the credential", error);
  } finally {
    await client?.end().catch(() => undefined);
  }
}
