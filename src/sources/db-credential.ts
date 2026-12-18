import { randomBytes } from "node:crypto";
import { SecretBuffer } from "../secret/secret-buffer.ts";
import { SourceError } from "./resolve.ts";

/** Parses a TTL string like "1h", "30m", "1d", "90s" into milliseconds. */
export function parseTTL(ttl: string): number {
  const match = /^(\d+)([smhd])$/.exec(ttl);
  if (!match) throw new SourceError("invalid_ttl", `Invalid TTL: ${ttl}`);
  const val = parseInt(match[1]!, 10);
  const unit = match[2]!;
  const mult: Record<string, number> = { s: 1, m: 60, h: 3600, d: 86400 };
  const multiplier = mult[unit];
  if (!multiplier) throw new SourceError("invalid_ttl", `Invalid TTL unit: ${unit}`);
  return val * multiplier * 1000;
}

/** Converts a TTL string like "1h", "30m", "1d", "90s" into a PostgreSQL interval literal (e.g. "1 hour", "30 minutes"). */
export function ttlToInterval(ttl: string): string {
  const match = /^(\d+)([smhd])$/.exec(ttl);
  if (!match) throw new SourceError("invalid_ttl", `Invalid TTL: ${ttl}`);
  const val = parseInt(match[1]!, 10);
  const unit = match[2]!;
  const unitName: Record<string, string> = { s: "second", m: "minute", h: "hour", d: "day" };
  const unitNameStr = unitName[unit];
  if (!unitNameStr) throw new SourceError("invalid_ttl", `Invalid TTL unit: ${unit}`);
  const plural = val === 1 ? unitNameStr : unitNameStr + "s";
  return `${val} ${plural}`;
}

/** Generates a random database username prefixed with zks_. */
export function generateDbUser(database?: string): string {
  const suffix = randomBytes(6).toString("hex");
  return `zks_${database ? database.replace(/[^a-z0-9_]/gi, "_") : "db"}_${suffix}`;
}

/** Generates a random database password. */
export function generateDbPassword(bytes: number = 32): string {
  return randomBytes(bytes).toString("base64url");
}

/** Interface for a dynamic database credential result. */
export interface DBCredentialResult {
  username: string;
  password: string;
  ttlMs: number;
  expiresAt: Date;
}

/** Supported database engines for dynamic credential generation. */
export type DbEngine = "postgres" | "mysql";

/**
 * Configuration for a database credential source.
 */
export interface DbCredentialSource {
  kind: "db-credential";
  engine?: DbEngine;
  database: string;
  host: string;
  port?: number;
  username?: string;
  password?: string;
  ttl?: string;
}

/**
 * Creates a temporary database credential in PostgreSQL or MySQL.
 *
 * Connects as an admin user (from env vars DB_ADMIN_USER / DB_ADMIN_PASSWORD),
 * creates a role/user with `VALID UNTIL <ttl>`, grants minimal privileges,
 * and returns the password. The caller is responsible for rotating/revoking
 * the role when the TTL expires.
 *
 * Supported engines: "postgres" (default), "mysql".
 */
export async function resolveDBCredential(source: DbCredentialSource): Promise<DBCredentialResult> {
  const engine = source.engine ?? "postgres";
  const host = source.host;
  const port = source.port ?? (engine === "mysql" ? 3306 : 5432);
  const database = source.database;
  const ttl = source.ttl ?? "1h";
  const ttlMs = parseTTL(ttl);
  const expiresAt = new Date(Date.now() + ttlMs);

  const dbUser = generateDbUser(database);
  const dbPassword = generateDbPassword();

  const adminUser = source.username ?? process.env.DB_ADMIN_USER;
  const adminPassword = source.password ?? process.env.DB_ADMIN_PASSWORD;

  if (!adminUser || !adminPassword) {
    throw new SourceError(
      "source_missing",
      `db-credential for ${database}: set DB_ADMIN_USER and DB_ADMIN_PASSWORD env vars`,
    );
  }

  try {
    if (engine === "postgres") {
      return await resolvePostgresCredential({
        host,
        port,
        database,
        user: adminUser,
        password: adminPassword,
        dbUser,
        dbPassword,
        ttl,
      });
    } else if (engine === "mysql") {
      return await resolveMysqlCredential({
        host,
        port,
        database,
        user: adminUser,
        password: adminPassword,
        dbUser,
        dbPassword,
        ttl,
      });
    } else {
      throw new SourceError(
        "source_invalid",
        `db-credential engine "${engine}" is not supported. Use "postgres" or "mysql".`,
      );
    }
  } catch (error) {
    if (error instanceof SourceError) throw error;
    throw new SourceError(
      "source_failed",
      `db-credential for ${database}: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
}

/** Escape a SQL identifier by doubling internal double quotes and wrapping in double quotes. */
function quoteIdent(value: string): string {
  return `"` + value.replace(/"/g, '""') + `"`;
}

/** Escape a SQL string literal by doubling internal single quotes and wrapping in single quotes. */
function quoteLiteral(value: string): string {
  return `'` + value.replace(/'/g, "''") + `'`;
}

async function resolvePostgresCredential({
  host,
  port,
  database,
  user: adminUser,
  password: adminPassword,
  dbUser,
  dbPassword,
  ttl,
}: {
  host: string;
  port: number;
  database: string;
  user: string;
  password: string;
  dbUser: string;
  dbPassword: string;
  ttl: string;
}): Promise<DBCredentialResult> {
  const { Pool } = await import("pg");

  const pool = new Pool({
    host,
    port,
    database,
    user: adminUser,
    password: adminPassword,
  });

  try {
    // Use escaped identifiers for dbUser (role name) and database, and escaped
    // string literal for the password. PostgreSQL does not accept parameter
    // placeholders ($1) for identifiers or PASSWORD values in CREATE ROLE.
    const intervalStr = ttlToInterval(ttl);
    const expiresAt = new Date(Date.now() + parseTTL(ttl));
    const expiresAtStr = expiresAt.toISOString().replace(/\.\d{3}Z$/, 'Z'); // Remove milliseconds for PostgreSQL compatibility
    const sql = `CREATE ROLE ${quoteIdent(dbUser)} WITH LOGIN PASSWORD ${quoteLiteral(dbPassword)} VALID UNTIL '${expiresAtStr}'`;
    console.log("DEBUG SQL:", sql);
    await pool.query(sql);

    // Grant minimal privileges
    await pool.query(`GRANT CONNECT ON DATABASE ${quoteIdent(database)} TO ${quoteIdent(dbUser)}`);
    await pool.query(`GRANT USAGE ON SCHEMA public TO ${quoteIdent(dbUser)}`);

    return {
      username: dbUser,
      password: dbPassword,
      ttlMs: parseTTL(ttl),
      expiresAt: new Date(Date.now() + parseTTL(ttl)),
    };
  } finally {
    await pool.end();
  }
}

async function resolveMysqlCredential({
  host,
  port,
  database,
  user: adminUser,
  password: adminPassword,
  dbUser,
  dbPassword,
  ttl,
}: {
  host: string;
  port: number;
  database: string;
  user: string;
  password: string;
  dbUser: string;
  dbPassword: string;
  ttl: string;
}): Promise<DBCredentialResult> {
  const mysql = await import("mysql2/promise");

  const connection = await mysql.createConnection({
    host,
    port,
    database,
    user: adminUser,
    password: adminPassword,
  });

  try {
    // Create user with limited lifetime (MySQL does not support built-in expiration,
    // so we create the user and document that the caller should revoke after TTL).
    // Use escaped identifiers for dbUser (role name) and database, and escaped
    // string literal for the password.
    await connection.query(
      `CREATE USER IF NOT EXISTS ${quoteIdent(dbUser)}@'%' IDENTIFIED BY ${quoteLiteral(dbPassword)}`,
    );

    // Grant minimal privileges
    await connection.query(
      `GRANT SELECT, INSERT, UPDATE, DELETE ON ${quoteIdent(database)}.* TO ${quoteIdent(dbUser)}@'%'`,
    );

    return {
      username: dbUser,
      password: dbPassword,
      ttlMs: parseTTL(ttl),
      expiresAt: new Date(Date.now() + parseTTL(ttl)),
    };
  } finally {
    await connection.end();
  }
}
