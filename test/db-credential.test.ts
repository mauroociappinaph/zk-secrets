import assert from "node:assert/strict";
import { test, describe } from "node:test";
import {
  parseTTL,
  generateDbUser,
  generateDbPassword,
  resolveDBCredential,
} from "../src/sources/db-credential.ts";
import { SourceError } from "../src/sources/resolve.ts";

describe("parseTTL", () => {
  test("parses seconds", () => {
    assert.equal(parseTTL("90s"), 90 * 1000);
  });

  test("parses minutes", () => {
    assert.equal(parseTTL("30m"), 30 * 60 * 1000);
  });

  test("parses hours", () => {
    assert.equal(parseTTL("1h"), 60 * 60 * 1000);
  });

  test("parses days", () => {
    assert.equal(parseTTL("1d"), 24 * 60 * 60 * 1000);
  });

  test("rejects invalid TTL", () => {
    assert.throws(() => parseTTL("invalid"), SourceError);
    assert.throws(() => parseTTL("abc"), SourceError);
    assert.throws(() => parseTTL("1x"), SourceError);
  });
});

describe("generateDbUser", () => {
  test("generates a prefixed username", () => {
    const user = generateDbUser("myapp");
    assert.match(user, /^zks_myapp_[0-9a-f]{12}$/);
  });

  test("generates a default username when no database given", () => {
    const user = generateDbUser();
    assert.match(user, /^zks_db_[0-9a-f]{12}$/);
  });

  test("generates different users on each call", () => {
    const u1 = generateDbUser("test");
    const u2 = generateDbUser("test");
    assert.notEqual(u1, u2);
  });
});

describe("generateDbPassword", () => {
  test("generates a base64url password of default length", () => {
    const pw = generateDbPassword();
    assert.match(pw, /^[A-Za-z0-9_-]{43,44}$/); // 32 bytes = 43 or 44 base64url chars
  });

  test("generates custom length", () => {
    const pw = generateDbPassword(16);
    assert.match(pw, /^[A-Za-z0-9_-]{22}$/); // 16 bytes = 22 base64url chars
  });
});

describe("resolveDBCredential (PostgreSQL)", () => {
  const testPolicy = {
    kind: "db-credential" as const,
    database: "engram_cloud",
    host: "localhost",
    port: 5433,
    username: "engram",
    password: "engram_dev",
    ttl: "1h",
  };

  test("creates a temporary PostgreSQL role", async () => {
    const result = await resolveDBCredential(testPolicy);

    assert.match(result.username, /^zks_engram_cloud_[0-9a-f]{12}$/);
    assert.match(result.password, /^[A-Za-z0-9_-]{43,44}$/);
    assert.equal(result.ttlMs, 60 * 60 * 1000);
    assert.ok(result.expiresAt instanceof Date);
    assert.ok(result.expiresAt.getTime() > Date.now());
  });
});
