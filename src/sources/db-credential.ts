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

/**
 * Creates a temporary database credential in PostgreSQL.
 *
 * Connects as an admin user (from Keychain or env), creates a role with
 * VALID UNTIL <ttl>, grants minimal privileges, and returns the password.
 * The caller is responsible for rotating/revoking the role when the TTL expires.
 */
export async function resolveDBCredential(source: {
  database: string;
  host: string;
  port?: number;
  username?: string;
  ttl?: string;
}): Promise<DBCredentialResult> {
  const {
    Pool,
  } = await import("pg");

  const adminUser = source.username ?? process.env.DB_ADMIN_USER;
  const adminPassword = process.env.DB_ADMIN_PASSWORD;
  const host = source.host;
  const port = source.port ?? 5432;
  const database = source.database;
  const ttl = source.ttl ?? "1h";
  const ttlMs = parseTTL(ttl);
  const expiresAt = new Date(Date.now() + ttlMs);

  const dbUser = generateDbUser(database);
  const dbPassword = generateDbPassword();

  if (!adminUser || !adminPassword) {
    throw new SourceError(
      "source_missing",
      `db-credential for ${database}: set DB_ADMIN_USER and DB_ADMIN_PASSWORD env vars`,
    );
  }

  let client;
  try {
    client = new Pool({
      host,
      port,
      database,
      user: adminUser,
      password: adminPassword,
    });

    // Create role with limited lifetime
    await client.query(
      `CREATE ROLE "${dbUser}" WITH LOGIN PASSWORD $1 VALID UNTIL NOW + INTERVAL '${ttl}'`,
      [dbPassword],
    );

    // Grant minimal privileges
    await client.query(`GRANT CONNECT ON DATABASE "${database}" TO "${dbUser}"`);
    await client.query(`GRANT USAGE ON SCHEMA public TO "${dbUser}"`);

    return {
      username: dbUser,
      password: dbPassword,
      ttlMs,
      expiresAt,
    };
  } catch (error) {
    throw new SourceError(
      "source_failed",
      `db-credential for ${database}: ${error instanceof Error ? error.message : String(error)}`,
    );
  } finally {
    await client?.end?.();
  }
}
