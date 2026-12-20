import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readFile } from "node:fs/promises";
import { test, describe } from "node:test";
import {
  connectionUrl,
  generateDbPassword,
  generateDbUser,
  isZksUserOf,
  mysqlEventName,
  mysqlTlsOptions,
  pgTlsOptions,
  userPrefix,
  parseTTL,
  resolveDBCredential,
  sweepDbCredentials,
  type DbConnect,
  type DbConnectOptions,
  type DbCredentialSource,
} from "../src/sources/db-credential.ts";
import { SourceError, resolveValue } from "../src/sources/resolve.ts";
import { run } from "../src/run.ts";
import { TEST_TOOLS, auditBytes, fakeExec, fakeHuman, fakeKeychain, harness, parse } from "./helpers.ts";

const ADMIN_PASSWORD = "admin-pw-CANARY-7731";
const NOW = Date.parse("2026-12-20T12:00:00.000Z");
const APP = userPrefix("app");
const OLD = `${APP}aaaaaaaaaaaa`;
/** What the CLI uses: the variable DATABASE_URL scopes the user names. */
const VAR_APP = userPrefix("app", "DATABASE_URL");
const VAR_OLD = `${VAR_APP}aaaaaaaaaaaa`;

function pgSource(extra: Partial<DbCredentialSource> = {}): DbCredentialSource {
  return {
    kind: "db-credential",
    database: "app",
    host: "db.example.com",
    username: "postgres",
    admin: { service: "db-admin", account: "app" },
    ...extra,
  };
}

/** A fake SQL server: records every statement and answers the few SELECTs zks sends. */
function fakeDb(options: { scheduler?: string; roles?: string[]; users?: string[]; events?: string[]; sessions?: number[]; processes?: Array<{ id: number; user: string }>; failOn?: RegExp } = {}) {
  const sql: string[] = [];
  const connects: DbConnectOptions[] = [];
  let ended = 0;
  const connect: DbConnect = async (opts) => {
    connects.push(opts);
    return {
      async query(q) {
        sql.push(q);
        if (options.failOn?.test(q)) throw Object.assign(new Error(`driver says: ${q}`), { code: "42501" });
        if (q.includes("event_scheduler")) return [{ scheduler: options.scheduler ?? "ON" }];
        if (q.includes("FROM pg_roles")) return (options.roles ?? []).map((rolname) => ({ rolname }));
        if (q.includes("FROM mysql.user")) return (options.users ?? []).map((user) => ({ user }));
        if (q.includes("information_schema.EVENTS")) return (options.events ?? []).map((name) => ({ name }));
        if (q.includes("information_schema.PROCESSLIST") && q.includes("LEFT(USER")) return (options.processes ?? []).map((p) => ({ id: p.id, user: p.user }));
        if (q.includes("information_schema.PROCESSLIST")) return (options.sessions ?? []).map((id) => ({ id }));
        return [];
      },
      async end() {
        ended++;
      },
    };
  };
  return { connect, sql, connects, ended: () => ended };
}

function deps(db: ReturnType<typeof fakeDb>, items: Record<string, string> = { "db-admin/app": ADMIN_PASSWORD }) {
  return { keychain: fakeKeychain(items).keychain, connect: db.connect, now: () => NOW };
}

/** Runs fn while capturing everything written to stdout, stderr and console. */
async function captureOutput<T>(fn: () => Promise<T>): Promise<{ result?: T; error?: unknown; output: string }> {
  const chunks: string[] = [];
  const out = process.stdout.write.bind(process.stdout);
  const err = process.stderr.write.bind(process.stderr);
  const methods = ["log", "info", "warn", "error", "debug"] as const;
  const saved = methods.map((m) => console[m]);
  const sink = (chunk: unknown) => {
    chunks.push(String(chunk));
    return true;
  };
  process.stdout.write = sink as typeof process.stdout.write;
  process.stderr.write = sink as typeof process.stderr.write;
  for (const m of methods) console[m] = (...args: unknown[]) => chunks.push(args.map(String).join(" "));
  try {
    return { result: await fn(), output: chunks.join("") };
  } catch (error) {
    return { error, output: chunks.join("") };
  } finally {
    process.stdout.write = out;
    process.stderr.write = err;
    methods.forEach((m, i) => (console[m] = saved[i]!));
  }
}

describe("parseTTL", () => {
  test("parses s, m, h and d", () => {
    assert.equal(parseTTL("90s"), 90_000);
    assert.equal(parseTTL("30m"), 1_800_000);
    assert.equal(parseTTL("1h"), 3_600_000);
    assert.equal(parseTTL("1d"), 86_400_000);
  });

  test("rejects invalid or zero TTLs", () => {
    for (const ttl of ["invalid", "1x", "0h", ""]) assert.throws(() => parseTTL(ttl), SourceError, ttl);
  });
});

describe("generated names", () => {
  test("user names are zks_<db, 8 chars><6 hex tag>_<12 hex>, at most 32 characters (MySQL limit)", () => {
    assert.match(generateDbUser("myapp"), /^zks_myapp[0-9a-f]{6}_[0-9a-f]{12}$/);
    assert.match(generateDbUser(), /^zks_db[0-9a-f]{6}_[0-9a-f]{12}$/);
    const long = generateDbUser("a_really_long_database_name_here");
    assert.ok(long.length <= 32, long);
    assert.notEqual(generateDbUser("x"), generateDbUser("x"));
  });

  test("S10: two variables on the same database never match each other's users", () => {
    const write = `${userPrefix("app", "DATABASE_URL_WRITE")}0123456789ab`;
    assert.ok(isZksUserOf("app", write, "DATABASE_URL_WRITE"));
    assert.ok(!isZksUserOf("app", write, "DATABASE_URL"));
  });

  test("S10: a database's users never match another database, even one sharing its start or differing in case", () => {
    assert.notEqual(userPrefix("customer_portal_prod"), userPrefix("customer_portal_staging"));
    assert.notEqual(userPrefix("App"), userPrefix("app"));
    assert.ok(isZksUserOf("app", `${APP}0123456789ab`));
    assert.ok(!isZksUserOf("app", `${userPrefix("app_x")}0123456789ab`));
    assert.ok(!isZksUserOf("app", `${APP}x_0123456789ab`));
    assert.ok(!isZksUserOf("app", `${APP}0123456789ab; DROP`));
  });

  test("passwords are base64url", () => {
    assert.match(generateDbPassword(), /^[A-Za-z0-9_-]{43}$/);
    assert.match(generateDbPassword(16), /^[A-Za-z0-9_-]{22}$/);
  });
});

describe("S1: nothing is printed", () => {
  test("a PostgreSQL resolve writes nothing to stdout, stderr or console", async () => {
    const db = fakeDb();
    const { result, output } = await captureOutput(() => resolveDBCredential(pgSource(), deps(db)));
    assert.ok(result);
    assert.equal(output, "");
  });

  test("a driver error is reported without the SQL, the password or the driver text", async () => {
    const db = fakeDb({ failOn: /^GRANT/ });
    const { error, output } = await captureOutput(() => resolveDBCredential(pgSource(), deps(db)));
    assert.equal(output, "");
    assert.ok(error instanceof SourceError);
    assert.equal(error.code, "source_failed");
    assert.equal(error.message, "db-credential for app: creating the credential failed (42501)");
    const create = db.sql.find((q) => q.startsWith("CREATE ROLE"))!;
    const password = /PASSWORD '([^']+)'/.exec(create)![1]!;
    assert.ok(!error.message.includes(password));
  });
});

describe("S4: the admin password comes only from the Keychain", () => {
  test("the Keychain item named by admin is the connection password", async () => {
    const db = fakeDb();
    await resolveDBCredential(pgSource({ port: 6543, username: "postgres.abcd" }), deps(db));
    assert.deepEqual(db.connects, [
      { engine: "postgres", host: "db.example.com", port: 6543, database: "app", user: "postgres.abcd", password: ADMIN_PASSWORD, tls: "require" },
    ]);
  });

  test("a missing Keychain item fails before connecting", async () => {
    const db = fakeDb();
    await assert.rejects(resolveDBCredential(pgSource(), deps(db, {})), (e: unknown) => {
      assert.ok(e instanceof SourceError);
      assert.equal(e.code, "source_missing");
      assert.equal(e.message, "db-credential for app: Keychain item db-admin/app with the admin password not found");
      return true;
    });
    assert.equal(db.connects.length, 0);
  });

  test("environment variables are not a fallback", async () => {
    process.env.DB_ADMIN_USER = "env-user";
    process.env.DB_ADMIN_PASSWORD = "env-password";
    try {
      const db = fakeDb();
      await assert.rejects(resolveDBCredential(pgSource(), deps(db, {})), SourceError);
      assert.equal(db.connects.length, 0);
    } finally {
      delete process.env.DB_ADMIN_USER;
      delete process.env.DB_ADMIN_PASSWORD;
    }
  });
});

describe("PostgreSQL", () => {
  test("creates a NOINHERIT login role valid until the TTL, with read grants and a verify-full URL", async () => {
    const db = fakeDb();
    const result = await resolveDBCredential(pgSource({ ttl: "30m" }), deps(db));
    assert.ok(isZksUserOf("app", result.username), result.username);
    assert.equal(result.ttlMs, 1_800_000);
    assert.equal(result.expiresAt.toISOString(), "2026-12-20T12:30:00.000Z");
    const role = `"${result.username}"`;
    const statements = db.sql.filter((q) => !q.startsWith("SELECT"));
    assert.equal(statements.length, 4);
    assert.match(statements[0]!, new RegExp(`^CREATE ROLE ${role} WITH LOGIN NOINHERIT PASSWORD '[A-Za-z0-9_-]{43}' VALID UNTIL '2026-12-20T12:30:00Z'$`));
    assert.deepEqual(statements.slice(1), [
      `GRANT CONNECT ON DATABASE "app" TO ${role}`,
      `GRANT USAGE ON SCHEMA public TO ${role}`,
      `GRANT SELECT ON ALL TABLES IN SCHEMA public TO ${role}`,
    ]);
    const password = /PASSWORD '([^']+)'/.exec(statements[0]!)![1]!;
    assert.equal(result.url, `postgresql://${result.username}:${password}@db.example.com:5432/app?sslmode=verify-full`);
    assert.equal(db.ended(), 1);
  });

  test("S10: write grants add DML and sequences", async () => {
    const db = fakeDb();
    const result = await resolveDBCredential(pgSource({ grants: "write" }), deps(db));
    const role = `"${result.username}"`;
    assert.ok(db.sql.includes(`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ${role}`));
    assert.ok(db.sql.includes(`GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ${role}`));
  });

  test("S10: expired zks roles are dropped before the new one is created; other names are never touched", async () => {
    const db = fakeDb({ roles: [OLD, `${userPrefix("app_x")}aaaaaaaaaaaa`, `${APP}evil; DROP`, "postgres"] });
    await resolveDBCredential(pgSource(), deps(db));
    const select = db.sql.find((q) => q.includes("FROM pg_roles"))!;
    assert.equal(select, `SELECT rolname FROM pg_roles WHERE starts_with(rolname, '${APP}') AND rolvaliduntil IS NOT NULL AND rolvaliduntil < now()`);
    const drops = db.sql.filter((q) => /OWNED|DROP ROLE|terminate|TO CURRENT_USER/.test(q));
    assert.deepEqual(drops, [
      `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '${OLD}'`,
      `GRANT "${OLD}" TO CURRENT_USER`,
      `DROP OWNED BY "${OLD}"`,
      `DROP ROLE IF EXISTS "${OLD}"`,
    ]);
    assert.ok(db.sql.indexOf(drops[3]!) < db.sql.findIndex((q) => q.startsWith("CREATE ROLE")));
    // Objects of an expired role are dropped, never handed to the admin (a planted SECURITY DEFINER
    // function would then run with the admin's privileges).
    assert.ok(!db.sql.some((q) => q.includes("REASSIGN")));
  });

  test("S10: a failing housekeeping sweep does not block the new credential", async () => {
    const db = fakeDb({ failOn: /FROM pg_roles/ });
    const result = await resolveDBCredential(pgSource(), deps(db));
    assert.ok(db.sql.some((q) => q.startsWith(`CREATE ROLE "${result.username}"`)));
  });

  test("a failed grant drops the role it just created", async () => {
    const db = fakeDb({ failOn: /^GRANT USAGE/ });
    await assert.rejects(resolveDBCredential(pgSource(), deps(db)), SourceError);
    const user = /CREATE ROLE "([^"]+)"/.exec(db.sql.find((q) => q.startsWith("CREATE ROLE"))!)![1]!;
    assert.ok(db.sql.includes(`DROP ROLE IF EXISTS "${user}"`));
  });

  test("S10: tls disable is passed to the driver and the URL", async () => {
    const db = fakeDb();
    const result = await resolveDBCredential(pgSource({ host: "127.0.0.1", tls: "disable" }), deps(db));
    assert.equal(db.connects[0]!.tls, "disable");
    assert.ok(result.url.endsWith("@127.0.0.1:5432/app?sslmode=disable"));
  });
});

describe("S2: MySQL", () => {
  const mysqlSource = (extra: Partial<DbCredentialSource> = {}) => pgSource({ engine: "mysql", username: "root", ...extra });

  test("quotes with backticks and 'user'@'%', schedules the drop on the server clock before creating the user, requires SSL", async () => {
    const db = fakeDb();
    const result = await resolveDBCredential(mysqlSource({ ttl: "2h" }), deps(db));
    const user = result.username;
    const statements = db.sql.filter((q) => !q.startsWith("SELECT"));
    assert.equal(
      statements[0],
      [
        `CREATE EVENT \`app\`.\`zks_expire_${user}\` ON SCHEDULE AT CURRENT_TIMESTAMP + INTERVAL 7200 SECOND ON COMPLETION NOT PRESERVE DO BEGIN`,
        "DECLARE done INT DEFAULT 0;",
        "DECLARE pid BIGINT UNSIGNED;",
        `DECLARE sessions CURSOR FOR SELECT ID FROM information_schema.PROCESSLIST WHERE USER = '${user}';`,
        "DECLARE CONTINUE HANDLER FOR NOT FOUND SET done = 1;",
        `DROP USER IF EXISTS '${user}'@'%';`,
        "OPEN sessions;",
        "kill_loop: LOOP",
        "FETCH sessions INTO pid;",
        "IF done THEN LEAVE kill_loop; END IF;",
        "BEGIN DECLARE CONTINUE HANDLER FOR SQLEXCEPTION BEGIN END; KILL pid; END;",
        "END LOOP;",
        "CLOSE sessions;",
        "END",
      ].join(" "),
    );
    assert.match(statements[1]!, new RegExp(`^CREATE USER '${user}'@'%' IDENTIFIED BY '[A-Za-z0-9_-]{43}' REQUIRE SSL$`));
    assert.deepEqual(statements.slice(2), [`GRANT SELECT ON \`app\`.* TO '${user}'@'%'`]);
    assert.ok(!db.sql.some((q) => /"/.test(q)), "no double-quoted identifiers");
    const password = /BY '([^']+)'/.exec(statements[1]!)![1]!;
    assert.equal(result.url, `mysql://${user}:${password}@db.example.com:3306/app?ssl-mode=VERIFY_IDENTITY`);
    assert.equal(db.connects[0]!.port, 3306);
  });

  test("fails closed when the event scheduler is off: no user is created", async () => {
    const db = fakeDb({ scheduler: "OFF" });
    await assert.rejects(resolveDBCredential(mysqlSource(), deps(db)), (e: unknown) => {
      assert.ok(e instanceof SourceError);
      assert.equal(e.code, "db_expiry_unavailable");
      return true;
    });
    assert.ok(!db.sql.some((q) => q.startsWith("CREATE")));
  });

  test("a failed event creates no user; a failed grant drops the user and its event", async () => {
    const noEvent = fakeDb({ failOn: /^CREATE EVENT/ });
    await assert.rejects(resolveDBCredential(mysqlSource(), deps(noEvent)), SourceError);
    assert.ok(!noEvent.sql.some((q) => q.startsWith("CREATE USER") || q.startsWith("GRANT")));
    const noGrant = fakeDb({ failOn: /^GRANT/ });
    await assert.rejects(resolveDBCredential(mysqlSource(), deps(noGrant)), SourceError);
    const user = /CREATE USER '([^']+)'/.exec(noGrant.sql.find((q) => q.startsWith("CREATE USER"))!)![1]!;
    assert.ok(noGrant.sql.includes(`DROP EVENT IF EXISTS \`app\`.\`zks_expire_${user}\``));
    assert.ok(noGrant.sql.includes(`DROP USER IF EXISTS '${user}'@'%'`));
  });

  test("S10: the grant escapes _ and % so only this database matches", async () => {
    const db = fakeDb();
    const result = await resolveDBCredential(mysqlSource({ database: "app_x" }), deps(db));
    assert.ok(db.sql.includes(`GRANT SELECT ON \`app\\_x\`.* TO '${result.username}'@'%'`));
  });

  test("S10: write grants match PostgreSQL's DML", async () => {
    const db = fakeDb();
    const result = await resolveDBCredential(mysqlSource({ grants: "write" }), deps(db));
    assert.ok(db.sql.includes(`GRANT SELECT, INSERT, UPDATE, DELETE ON \`app\`.* TO '${result.username}'@'%'`));
  });

  test("S10: sweep drops only this database's zks users whose expiry event is gone, and ends their sessions", async () => {
    const live = `${APP}bbbbbbbbbbbb`;
    const expired = OLD;
    const other = `${userPrefix("app_x")}cccccccccccc`;
    const db = fakeDb({ users: [live, expired, other, "root"], events: [mysqlEventName(live)], sessions: [41, 42] });
    const result = await sweepDbCredentials(mysqlSource(), deps(db));
    assert.deepEqual(result, { dropped: [expired], failed: [] });
    assert.ok(db.sql.includes(`SELECT ID AS id FROM information_schema.PROCESSLIST WHERE USER = '${expired}'`));
    assert.deepEqual(db.sql.filter((q) => q.startsWith("KILL")), ["KILL 41", "KILL 42"]);
    assert.ok(!db.sql.some((q) => q.startsWith("DROP") && q.includes(other)));
    assert.ok(db.sql.includes(`DROP USER IF EXISTS '${expired}'@'%'`));
    assert.ok(!db.sql.some((q) => q.includes(`DROP USER IF EXISTS '${live}'`)));
  });
});

describe("S4: orphan MySQL sessions", () => {
  const mysqlSource = () => pgSource({ engine: "mysql", username: "root" });
  const live = `${VAR_APP}bbbbbbbbbbbb`;
  const gone = `${VAR_APP}eeeeeeeeeeee`;
  const otherVariable = `${userPrefix("app", "OTHER")}ffffffffffff`;
  const processes = [
    { id: 51, user: gone },
    { id: 52, user: live },
    { id: 53, user: otherVariable },
    { id: 54, user: "root" },
  ];

  test("a sweep ends the sessions of this variable's zks users whose account no longer exists", async () => {
    const db = fakeDb({ users: [live], events: [mysqlEventName(live)], processes });
    const result = await sweepDbCredentials(mysqlSource(), { ...deps(db), scope: "DATABASE_URL" });
    assert.deepEqual(result, { dropped: [], failed: [] });
    assert.deepEqual(db.sql.filter((q) => q.startsWith("KILL")), ["KILL 51"]);
  });

  test("reads the process list before the account list, so a user created in between is never killed", async () => {
    const db = fakeDb({ users: [live], events: [mysqlEventName(live)], processes });
    await sweepDbCredentials(mysqlSource(), { ...deps(db), scope: "DATABASE_URL" });
    const list = db.sql.findIndex((q) => q.includes("information_schema.PROCESSLIST") && q.includes("LEFT(USER"));
    const accounts = db.sql.findIndex((q) => q.includes("FROM mysql.user"));
    assert.ok(list >= 0 && accounts > list, `process list (${list}) before mysql.user (${accounts})`);
    assert.ok(!db.sql.includes("KILL 52"), "a session whose user exists in the later read is not killed");
  });

  test("housekeeping inside resolve ends them too", async () => {
    const db = fakeDb({ users: [live], events: [mysqlEventName(live)], processes });
    await resolveDBCredential(mysqlSource(), { ...deps(db), scope: "DATABASE_URL" });
    assert.deepEqual(db.sql.filter((q) => q.startsWith("KILL")), ["KILL 51"]);
  });

  test("a refused PROCESSLIST read does not fail the sweep", async () => {
    const db = fakeDb({ users: [], failOn: /LEFT\(USER/ });
    const result = await sweepDbCredentials(mysqlSource(), { ...deps(db), scope: "DATABASE_URL" });
    assert.deepEqual(result, { dropped: [], failed: [] });
  });
});

test("the Supabase pooler login carries the admin's .<ref> suffix; a direct host does not", async () => {
  const pooled = await resolveDBCredential(pgSource({ host: "aws-0-us-east-1.pooler.supabase.com", port: 6543, username: "postgres.abcdefgh" }), deps(fakeDb()));
  assert.ok(new URL(pooled.url).username === `${pooled.username}.abcdefgh`, pooled.url);
  const upper = await resolveDBCredential(pgSource({ host: "AWS-0-US-EAST-1.Pooler.Supabase.com", username: "postgres.abcdefgh" }), deps(fakeDb()));
  assert.equal(new URL(upper.url).username, `${upper.username}.abcdefgh`);
  const direct = await resolveDBCredential(pgSource({ host: "db.abcdefgh.supabase.co", username: "postgres.abcdefgh" }), deps(fakeDb()));
  assert.equal(new URL(direct.url).username, direct.username);
});

test("S10: TLS verifies the host name on both drivers", () => {
  assert.deepEqual(mysqlTlsOptions("require"), { ssl: { rejectUnauthorized: true, verifyIdentity: true } });
  assert.deepEqual(pgTlsOptions("db.example.com", "require"), { ssl: { rejectUnauthorized: true, servername: "db.example.com" } });
  assert.deepEqual(pgTlsOptions("10.0.0.5", "require"), { ssl: { rejectUnauthorized: true } });
  assert.deepEqual(pgTlsOptions("127.0.0.1", "disable"), { ssl: false });
});

test("connection URLs percent-encode and bracket IPv6 hosts", () => {
  assert.equal(connectionUrl("postgres", "::1", 5432, "app", "u", "p/w", "disable"), "postgresql://u:p%2Fw@[::1]:5432/app?sslmode=disable");
});

describe("S9: policy validation", () => {
  const policy = (source: Record<string, unknown>) => ({
    version: 1,
    project: "demo",
    targets: { dev: { provider: "dotenv", path: ".env.local" } },
    variables: { DATABASE_URL: { sensitive: true, source: { kind: "db-credential", database: "app", host: "db.example.com", username: "postgres", admin: { service: "db-admin", account: "app" }, ...source }, targets: ["dev"] } },
  });
  const issues = async (source: Record<string, unknown>): Promise<string[]> => {
    const h = harness({ policy: policy(source) });
    const out = await run(["validate"], h.deps);
    return out.exitCode === 0 ? [] : (parse(out.stdout).error.issues as string[]);
  };
  const at = "variables.DATABASE_URL.source";

  test("a complete source is valid, including a Supabase pooler user and integer port", async () => {
    assert.deepEqual(await issues({ username: "postgres.abcdefgh", port: 6543, engine: "postgres", ttl: "15m", grants: "write", tls: "require" }), []);
  });

  test("password is refused with the replacement", async () => {
    assert.deepEqual(await issues({ password: "x" }), [
      `${at}.password: not allowed; store the admin password in the Keychain and name it with "admin": { "service", "account" }`,
    ]);
  });

  test("port must be an integer from 1 to 65535", async () => {
    for (const port of ["5432", 0, 70000, 1.5]) assert.deepEqual(await issues({ port }), [`${at}.port: must be an integer from 1 to 65535`], String(port));
  });

  test("engine, grants, tls and unknown fields are checked", async () => {
    assert.deepEqual(await issues({ engine: "oracle" }), [`${at}.engine: must be "postgres" or "mysql"`]);
    assert.deepEqual(await issues({ grants: "admin" }), [`${at}.grants: must be "read" or "write"`]);
    assert.deepEqual(await issues({ tls: "maybe" }), [`${at}.tls: must be "require" or "disable"`]);
    assert.deepEqual(await issues({ sslmode: "off" }), [`${at}.sslmode: unknown field`]);
  });

  test("admin must name a Keychain item outside the reserved zks service", async () => {
    assert.deepEqual(await issues({ admin: undefined }), [`${at}.admin: must be the Keychain item with the admin password: { "service", "account" }`]);
    assert.deepEqual(await issues({ admin: { service: "zks", account: "a" } }), [`${at}.admin.service: "zks" is reserved for zks provider tokens`]);
    assert.deepEqual(await issues({ admin: { service: "s", account: "a", password: "x" } }), [`${at}.admin.password: unknown field`]);
  });

  test("S1: ca is a relative path inside the project and needs tls require", async () => {
    assert.deepEqual(await issues({ ca: "certs/prod-ca.pem" }), []);
    assert.deepEqual(await issues({ ca: "certs/ca.pem", tls: "require" }), []);
    assert.deepEqual(await issues({ host: "localhost", tls: "disable", ca: "ca.pem" }), [`${at}.ca: is only valid with tls "require"`]);
    for (const ca of ["../ca.pem", "/etc/ssl/ca.pem", "a/../../ca.pem", "~/ca.pem", "a b.pem", "", "./ca.pem", 5]) {
      assert.deepEqual(await issues({ ca }), [`${at}.ca: must be a relative path to a PEM file inside the project`], String(ca));
    }
  });

  test("S1: urlParams keys and values are validated", async () => {
    assert.deepEqual(await issues({ urlParams: { sslmode: "verify-full", sslrootcert: "system", pgbouncer: "true" } }), []);
    assert.deepEqual(await issues({ urlParams: { sslmode: "verify-full" } }), []);
    assert.deepEqual(await issues({ urlParams: "sslmode=x" }), [`${at}.urlParams: must be an object of string values`]);
    for (const key of ["1ssl", "ssl mode", "ssl=1", "", "a".repeat(65)]) {
      assert.deepEqual(await issues({ urlParams: { [key]: "x" } }), [`${at}.urlParams.${key}: name must match /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/`], key);
    }
    const bad = ["a&b", "a#b", "a b", "a\nb", "caf\u00e9", "x".repeat(257), 5, null];
    for (const value of bad) {
      assert.deepEqual(
        await issues({ urlParams: { sslmode: "verify-full", application_name: value } }),
        [`${at}.urlParams.application_name: must be printable ASCII without "&", "#" or spaces, at most 256 characters`],
        String(value),
      );
    }
  });

  test("A1: MySQL with TLS needs a DNS host name; mysql2 cannot verify an IP address before login", async () => {
    const message = `${at}.host: MySQL TLS cannot verify an IP address before login (mysql2 compares it with "localhost"); use the DNS name in the server certificate`;
    assert.deepEqual(await issues({ engine: "mysql", host: "10.0.0.5" }), [message]);
    assert.deepEqual(await issues({ engine: "mysql", host: "10.0.0.5", tls: "require" }), [message]);
    assert.deepEqual(await issues({ engine: "mysql", host: "db.example.com" }), []);
    assert.deepEqual(await issues({ engine: "mysql", host: "127.0.0.1", tls: "disable" }), []);
    assert.deepEqual(await issues({ engine: "postgres", host: "10.0.0.5" }), []);
  });

  test("A5: with tls require, every TLS key in urlParams must verify, and one must be present", async () => {
    const keep = (engine: "postgres" | "mysql") =>
      engine === "postgres"
        ? `${at}.urlParams: must keep verified TLS: sslmode=verify-full (with sslaccept=strict if sslaccept is given); Prisma's sslmode=require form needs "client": "prisma"`
        : `${at}.urlParams: must keep verified TLS: ssl-mode=VERIFY_IDENTITY, sslaccept=strict, or ssl={"rejectUnauthorized":true,"verifyIdentity":true}`;
    for (const urlParams of [{}, { sslmode: "verify-ca" }, { sslmode: "no-verify" }, { sslmode: "require" }, { sslmode: "disable" }, { application_name: "x" }, { sslrootcert: "system" }]) {
      assert.deepEqual(await issues({ urlParams }), [keep("postgres")], JSON.stringify(urlParams));
    }
    const verified = { "ssl-mode": "VERIFY_IDENTITY", sslaccept: "strict", ssl: '{"rejectUnauthorized":true,"verifyIdentity":true}' };
    for (const urlParams of [{}, { "ssl-mode": "REQUIRED" }, { "ssl-mode": "PREFERRED" }, { sslaccept: "accept_invalid_certs" }, { ssl: "false" }, { ssl: '{"rejectUnauthorized":true}' },
      { ssl: '{"rejectUnauthorized":true,"verifyIdentity":false}' }, { connection_limit: "5" },
      // One verifying key does not excuse a conflicting one.
      { "ssl-mode": "VERIFY_IDENTITY", ssl: "false" }, { sslaccept: "strict", "ssl-mode": "DISABLED" }, { ...verified, sslaccept: "accept_invalid_certs" }, { ...verified, ssl: "{}" }]) {
      assert.deepEqual(await issues({ engine: "mysql", host: "db.example.com", urlParams }), [keep("mysql")], JSON.stringify(urlParams));
    }
    // Other keys are fine next to the TLS one.
    assert.deepEqual(await issues({ urlParams: { sslmode: "verify-full", sslrootcert: "system", pgbouncer: "true", application_name: "app" } }), []);
    for (const urlParams of [{ "ssl-mode": "VERIFY_IDENTITY" }, { sslaccept: "strict", connection_limit: "5" }, { ssl: '{"rejectUnauthorized":true,"verifyIdentity":true}' }, verified]) {
      assert.deepEqual(await issues({ engine: "mysql", host: "db.example.com", urlParams }), [], JSON.stringify(urlParams));
    }
    // tls disable (localhost only) is the operator's explicit choice.
    assert.deepEqual(await issues({ host: "localhost", tls: "disable", urlParams: { sslmode: "disable" } }), []);
  });

  test("S2 (3.2.1): Prisma's PostgreSQL form sslmode=require&sslaccept=strict needs client \"prisma\"", async () => {
    const generic = `${at}.urlParams: must keep verified TLS: sslmode=verify-full (with sslaccept=strict if sslaccept is given); Prisma's sslmode=require form needs "client": "prisma"`;
    const prisma = `${at}.urlParams: must keep verified TLS: for client "prisma", sslmode=require with sslaccept=strict (Prisma's engine treats verify-full as prefer and checks nothing)`;
    // Without the explicit client, require is refused: libpq clients would not verify the certificate.
    assert.deepEqual(await issues({ urlParams: { sslmode: "require", sslaccept: "strict" } }), [generic]);
    assert.deepEqual(await issues({ client: "prisma", urlParams: { sslmode: "require", sslaccept: "strict" } }), []);
    assert.deepEqual(await issues({ client: "prisma", urlParams: { sslmode: "require", sslaccept: "strict", sslcert: "./db-root.crt" } }), []);
    assert.deepEqual(await issues({ client: "prisma", urlParams: { sslmode: "require" } }), [prisma]);
    assert.deepEqual(await issues({ client: "prisma", urlParams: { sslmode: "require", sslaccept: "accept_invalid_certs" } }), [prisma]);
    assert.deepEqual(await issues({ client: "prisma", urlParams: { sslmode: "prefer", sslaccept: "strict" } }), [prisma]);
    // Once the client is known to be Prisma, verify-full (= prefer there) is refused.
    assert.deepEqual(await issues({ client: "prisma", urlParams: { sslmode: "verify-full" } }), [prisma]);
    assert.deepEqual(await issues({ client: "prisma", host: "127.0.0.1", tls: "disable" }), [`${at}.client: "prisma" only applies with tls "require"`]);
    assert.deepEqual(await issues({ client: "psql" }), [`${at}.client: must be "prisma"`]);
    assert.deepEqual(await issues({ engine: "mysql", host: "db.example.com", client: "prisma" }), [
      `${at}.client: "prisma" only changes the PostgreSQL TLS form; MySQL urlParams already cover Prisma (sslaccept=strict)`,
    ]);
  });

  test("S2 (3.2.1): client \"prisma\" without urlParams delivers Prisma's verifying form", async () => {
    const result = await resolveDBCredential(pgSource({ client: "prisma" }), deps(fakeDb()));
    assert.ok(result.url.endsWith("@db.example.com:5432/app?sslmode=require&sslaccept=strict"), result.url);
    const explicit = await resolveDBCredential(pgSource({ client: "prisma", urlParams: { sslmode: "require", sslaccept: "strict", connection_limit: "5" } }), deps(fakeDb()));
    assert.ok(explicit.url.endsWith("?sslmode=require&sslaccept=strict&connection_limit=5"), explicit.url);
    const plain = await resolveDBCredential(pgSource(), deps(fakeDb()));
    assert.ok(plain.url.endsWith("?sslmode=verify-full"), plain.url);
  });

  test("urlParams accepts Prisma's sslcert and MySQL timeouts next to verified TLS", async () => {
    assert.deepEqual(await issues({ urlParams: { sslmode: "verify-full", sslcert: "./ca.pem" } }), []);
    assert.deepEqual(await issues({ engine: "mysql", host: "db.example.com", urlParams: { sslaccept: "strict", sslcert: "./ca.pem", connect_timeout: "10", socket_timeout: "30" } }), []);
  });

  test("urlParams is a closed allowlist of exact keys per engine", async () => {
    const list = {
      postgres: "sslmode, sslrootcert, sslaccept, application_name, connect_timeout, pgbouncer, connection_limit, pool_timeout, schema, statement_cache_size, sslcert",
      mysql: "ssl-mode, sslaccept, ssl, connection_limit, pool_timeout, connectTimeout, charset, timezone, sslcert, connect_timeout, socket_timeout",
    };
    const refuse = (engine: "postgres" | "mysql", key: string, hint = "") =>
      `${at}.urlParams.${key}: not an allowed parameter for ${engine}${hint}; allowed: ${list[engine]}`;
    const base = { postgres: { sslmode: "verify-full" }, mysql: { "ssl-mode": "VERIFY_IDENTITY" } };
    const host = { engine: "mysql", host: "db.example.com" };
    // Keys a client would turn into a different target, socket, credentials or server settings.
    for (const key of ["socketPath", "socket", "host", "hostaddr", "port", "user", "username", "password", "dbname", "database", "passfile", "service", "options", "localAddress", "stream"]) {
      assert.deepEqual(await issues({ urlParams: { ...base.postgres, [key]: "x" } }), [refuse("postgres", key)], `postgres ${key}`);
      assert.deepEqual(await issues({ ...host, urlParams: { ...base.mysql, [key]: "x" } }), [refuse("mysql", key)], `mysql ${key}`);
    }
    // A key of the other engine is not allowed either, and a case variant names the exact key.
    assert.deepEqual(await issues({ urlParams: { ...base.postgres, ssl: "true" } }), [refuse("postgres", "ssl")]);
    assert.deepEqual(await issues({ ...host, urlParams: { ...base.mysql, sslmode: "x" } }), [refuse("mysql", "sslmode")]);
    assert.deepEqual(await issues({ urlParams: { ...base.postgres, SSLMODE: "verify-full" } }), [refuse("postgres", "SSLMODE", ' (did you mean "sslmode"?)')]);
    assert.deepEqual(await issues({ urlParams: { ...base.postgres, Application_Name: "x" } }), [refuse("postgres", "Application_Name", ' (did you mean "application_name"?)')]);
    assert.deepEqual(await issues({ ...host, urlParams: { ...base.mysql, ConnectTimeout: "5" } }), [refuse("mysql", "ConnectTimeout", ' (did you mean "connectTimeout"?)')]);
    // The allowed extras pass next to the TLS key.
    assert.deepEqual(
      await issues({
        urlParams: { sslmode: "verify-full", sslrootcert: "system", sslaccept: "strict", application_name: "app", connect_timeout: "5", pgbouncer: "true", connection_limit: "5", pool_timeout: "10", schema: "public", statement_cache_size: "0" },
      }),
      [],
    );
    assert.deepEqual(
      await issues({ ...host, urlParams: { "ssl-mode": "VERIFY_IDENTITY", sslaccept: "strict", ssl: '{"rejectUnauthorized":true,"verifyIdentity":true}', connection_limit: "5", pool_timeout: "10", connectTimeout: "5000", charset: "utf8mb4", timezone: "Z" } }),
      [],
    );
  });

  test("with tls require PostgreSQL also needs sslaccept, when present, to be strict", async () => {
    const keep = `${at}.urlParams: must keep verified TLS: sslmode=verify-full (with sslaccept=strict if sslaccept is given); Prisma's sslmode=require form needs "client": "prisma"`;
    assert.deepEqual(await issues({ urlParams: { sslmode: "verify-full", sslaccept: "accept_invalid_certs" } }), [keep]);
    assert.deepEqual(await issues({ urlParams: { sslaccept: "strict" } }), [keep]);
    assert.deepEqual(await issues({ urlParams: { sslmode: "verify-full", sslaccept: "strict" } }), []);
  });

  test("plan describes the source without connecting or reading the Keychain", async () => {
    const h = harness({ policy: policy({ port: 6543 }) });
    let connected = false;
    h.deps.dbConnect = async () => {
      connected = true;
      throw new Error("plan must not connect");
    };
    const out = await run(["plan"], h.deps);
    assert.equal(out.exitCode, 0, out.stdout);
    const op = (parse(out.stdout).operations as Array<Record<string, unknown>>)[0]!;
    assert.equal(op.source, "db-credential postgres app@db.example.com:6543 admin=postgres ttl=1h grants=read tls=require");
    assert.equal(connected, false);
  });

  test("tls disable is only allowed for localhost", async () => {
    assert.deepEqual(await issues({ tls: "disable" }), [`${at}.tls: "disable" is only allowed for localhost or 127.0.0.1`]);
    assert.deepEqual(await issues({ tls: "disable", host: "127.0.0.1" }), []);
  });
});

describe("CLI", () => {
  const sweepPolicy = {
    version: 1,
    project: "demo",
    targets: { dev: { provider: "dotenv", path: ".env.local" } },
    variables: {
      DATABASE_URL: { sensitive: true, source: { kind: "db-credential", database: "app", host: "db.example.com", username: "postgres", admin: { service: "db-admin", account: "app" } }, targets: ["dev"] },
      OTHER: { sensitive: true, source: { kind: "prompt" }, targets: ["dev"] },
    },
  };

  test("S10: sweep drops expired roles and prints only their names", async () => {
    const h = harness({ policy: sweepPolicy, keychain: { "db-admin/app": ADMIN_PASSWORD } });
    const db = fakeDb({ roles: [VAR_OLD] });
    h.deps.dbConnect = db.connect;
    const out = await run(["db-credential", "sweep", "DATABASE_URL"], h.deps);
    assert.equal(out.exitCode, 0, out.stdout);
    assert.deepEqual(parse(out.stdout), { ok: true, variable: "DATABASE_URL", engine: "postgres", database: "app", all: false, dropped: [VAR_OLD], failed: [] });
    assert.ok(!out.stdout.includes(ADMIN_PASSWORD));
    assert.equal(h.human.approvals.length, 0);
  });

  test("S10: sweep --all asks first; a denial exits 3 and connects to nothing", async () => {
    const h = harness({ policy: sweepPolicy, keychain: { "db-admin/app": ADMIN_PASSWORD }, approve: false });
    const db = fakeDb();
    h.deps.dbConnect = db.connect;
    const out = await run(["db-credential", "sweep", "DATABASE_URL", "--all"], h.deps);
    assert.equal(out.exitCode, 3, out.stdout);
    assert.equal(parse(out.stdout).error.code, "not_approved");
    assert.equal(db.connects.length, 0);
    assert.equal(h.human.approvals.length, 1);
  });

  test("S10: an approved sweep --all drops unexpired roles too, never another variable's on the same database", async () => {
    const h = harness({ policy: sweepPolicy, keychain: { "db-admin/app": ADMIN_PASSWORD } });
    const otherVariable = `${userPrefix("app", "DATABASE_URL_WRITE")}dddddddddddd`;
    const db = fakeDb({ roles: [`${VAR_APP}cccccccccccc`, otherVariable] });
    h.deps.dbConnect = db.connect;
    const out = await run(["db-credential", "sweep", "DATABASE_URL", "--all"], h.deps);
    assert.equal(out.exitCode, 0, out.stdout);
    assert.deepEqual(parse(out.stdout).dropped, [`${VAR_APP}cccccccccccc`]);
    assert.ok(!db.sql.some((q) => q.includes(otherVariable) && !q.includes("FROM pg_roles")));
    assert.equal(db.sql.find((q) => q.includes("FROM pg_roles")), `SELECT rolname FROM pg_roles WHERE starts_with(rolname, '${VAR_APP}')`);
  });

  test("S10: a user that could not be dropped is reported and the sweep exits 1", async () => {
    const h = harness({ policy: sweepPolicy, keychain: { "db-admin/app": ADMIN_PASSWORD } });
    const db = fakeDb({ roles: [VAR_OLD], failOn: /^GRANT "/ });
    h.deps.dbConnect = db.connect;
    const out = await run(["db-credential", "sweep", "DATABASE_URL", "--all"], h.deps);
    assert.equal(out.exitCode, 1, out.stdout);
    assert.deepEqual(parse(out.stdout), { ok: false, variable: "DATABASE_URL", engine: "postgres", database: "app", all: true, dropped: [], failed: [{ user: VAR_OLD, code: "42501" }] });
  });

  describe("S5: audit records", () => {
    const TARGET = "postgres:app@db.example.com";
    const audited = (h: ReturnType<typeof harness>) => {
      const store = h.deps.openAudit();
      try {
        return store.list({ limit: 50 });
      } finally {
        store.close();
      }
    };
    const anchorOk = async (h: ReturnType<typeof harness>) => {
      const verify = parse((await run(["audit", "verify"], h.deps)).stdout);
      assert.equal(verify.ok, true, JSON.stringify(verify));
      assert.equal(verify.anchored, true, "the anchor was updated");
    };

    test("one applied record per dropped user and one failed record per failed user, metadata only", async () => {
      const h = harness({ policy: sweepPolicy, keychain: { "db-admin/app": ADMIN_PASSWORD } });
      const other = `${VAR_APP}cccccccccccc`;
      const db = fakeDb({ roles: [VAR_OLD, other], failOn: new RegExp(`^GRANT "${other}"`) });
      h.deps.dbConnect = db.connect;
      const out = await run(["db-credential", "sweep", "DATABASE_URL", "--all"], h.deps);
      assert.equal(out.exitCode, 1, out.stdout);
      const records = audited(h).filter((r) => r.action === "revoke");
      assert.equal(records.length, 2);
      for (const r of records) {
        assert.equal(r.project, "demo");
        assert.equal(r.provider, "database");
        assert.equal(r.target, TARGET);
        assert.equal(r.variableName, "DATABASE_URL");
        assert.equal(r.environment, "all");
        assert.equal(r.sourceKind, "db-credential");
        assert.equal(r.actorHuman, "tester");
        assert.equal(r.actorAgent, "pi:test-session");
      }
      assert.deepEqual(records.map((r) => [r.result, r.errorCode, r.providerVersion]).sort(), [["applied", "", `user=${VAR_OLD}`], ["failed", "42501", `user=${other}`]]);
      await anchorOk(h);
      assert.ok(h.keychain.store.has("zks/audit-head"));
      const bytes = await auditBytes(h.auditDb);
      for (const user of [VAR_OLD, other]) assert.ok(bytes.includes(user), "the user name is in the audit bytes");
      assert.ok(!bytes.includes(ADMIN_PASSWORD), "no admin password in the audit bytes");
      assert.ok(!/postgres(ql)?:\/\/|mysql:\/\//.test(bytes), "no connection URL in the audit bytes");
    });

    test("an expired-only sweep records environment expired and needs no dialog", async () => {
      const h = harness({ policy: sweepPolicy, keychain: { "db-admin/app": ADMIN_PASSWORD } });
      h.deps.dbConnect = fakeDb({ roles: [VAR_OLD] }).connect;
      const out = await run(["db-credential", "sweep", "DATABASE_URL"], h.deps);
      assert.equal(out.exitCode, 0, out.stdout);
      const records = audited(h);
      assert.equal(records.length, 1);
      assert.equal(records[0]!.environment, "expired");
      assert.equal(records[0]!.result, "applied");
      assert.equal(records[0]!.providerVersion, `user=${VAR_OLD}`);
      await anchorOk(h);
    });

    test("a denied --all dialog writes one denied record", async () => {
      const h = harness({ policy: sweepPolicy, keychain: { "db-admin/app": ADMIN_PASSWORD }, approve: false });
      const db = fakeDb();
      h.deps.dbConnect = db.connect;
      const out = await run(["db-credential", "sweep", "DATABASE_URL", "--all"], h.deps);
      assert.equal(out.exitCode, 3, out.stdout);
      assert.equal(parse(out.stdout).error.code, "not_approved");
      assert.equal(db.connects.length, 0);
      const records = audited(h);
      assert.equal(records.length, 1);
      assert.deepEqual([records[0]!.action, records[0]!.result, records[0]!.errorCode, records[0]!.environment, records[0]!.target, records[0]!.providerVersion], ["revoke", "denied", "not_approved", "all", TARGET, ""]);
      await anchorOk(h);
    });

    test("an audit write failing after the sweep: ok false, audit_failed, exit 1, the drops are still reported", async () => {
      const h = harness({ policy: sweepPolicy, keychain: { "db-admin/app": ADMIN_PASSWORD } });
      h.deps.dbConnect = fakeDb({ roles: [VAR_OLD] }).connect;
      h.deps.openAudit = () => {
        throw new Error("disk full");
      };
      const out = await run(["db-credential", "sweep", "DATABASE_URL"], h.deps);
      assert.equal(out.exitCode, 1, out.stdout);
      const body = parse(out.stdout);
      assert.equal(body.ok, false);
      assert.equal(body.error.code, "audit_failed");
      assert.deepEqual(body.dropped, [VAR_OLD]);
      assert.ok(!out.stdout.includes("disk full"));
    });

    test("an audit failure on the denied --all path still returns not_approved and exit 3, with an audit_failed note", async () => {
      const h = harness({ policy: sweepPolicy, keychain: { "db-admin/app": ADMIN_PASSWORD }, approve: false });
      const db = fakeDb();
      h.deps.dbConnect = db.connect;
      h.deps.openAudit = () => {
        throw new Error("disk full");
      };
      const out = await run(["db-credential", "sweep", "DATABASE_URL", "--all"], h.deps);
      assert.equal(out.exitCode, 3, out.stdout);
      const body = parse(out.stdout);
      assert.equal(body.ok, false);
      assert.equal(body.error.code, "not_approved");
      assert.equal(body.auditError.code, "audit_failed");
      assert.equal(db.connects.length, 0);
      assert.ok(!out.stdout.includes("disk full"));
    });

    test("apply's housekeeping sweep drops an expired user without a revoke record", async () => {
      const h = harness({ policy: sweepPolicy, keychain: { "db-admin/app": ADMIN_PASSWORD } });
      const db = fakeDb({ roles: [VAR_OLD] });
      h.deps.dbConnect = db.connect;
      const out = await run(["apply", "--policy", "zks.policy.json"], h.deps);
      assert.ok(db.sql.includes(`DROP ROLE IF EXISTS "${VAR_OLD}"`), `housekeeping dropped the user: ${out.stdout}`);
      const records = audited(h);
      assert.ok(records.length > 0, "apply wrote its own records");
      assert.ok(!records.some((r) => r.action === "revoke"));
    });

    test("a sweep that finds nothing, and housekeeping inside resolve, write no record", async () => {
      const h = harness({ policy: sweepPolicy, keychain: { "db-admin/app": ADMIN_PASSWORD } });
      h.deps.dbConnect = fakeDb().connect;
      assert.equal((await run(["db-credential", "sweep", "DATABASE_URL"], h.deps)).exitCode, 0);
      assert.equal(audited(h).length, 0);
    });
  });

  test("sweep refuses a variable that is not a db-credential and bad usage", async () => {
    const h = harness({ policy: sweepPolicy });
    const other = await run(["db-credential", "sweep", "OTHER"], h.deps);
    assert.equal(other.exitCode, 2);
    assert.equal(parse(other.stdout).error.message, "OTHER is not a db-credential variable in the policy");
    const usage = await run(["db-credential", "sweep"], h.deps);
    assert.equal(usage.exitCode, 2);
    assert.equal(parse(usage.stdout).error.message, "usage: zks db-credential sweep NAME [--all] [--policy FILE]");
  });

  test("S1: apply writes the URL to the target and never to stdout", async () => {
    const h = harness({ keychain: { "db-admin/app": ADMIN_PASSWORD } });
    const envPath = join(h.dir, ".env.local");
    const policy = structuredClone(sweepPolicy) as typeof sweepPolicy;
    policy.targets.dev.path = envPath;
    h.files.set(join(h.dir, "zks.policy.json"), JSON.stringify({ ...policy, variables: { DATABASE_URL: policy.variables.DATABASE_URL } }));
    const db = fakeDb();
    h.deps.dbConnect = db.connect;
    const out = await run(["apply"], h.deps);
    assert.equal(out.exitCode, 0, out.stdout);
    const written = await readFile(envPath, "utf8");
    const url = /^DATABASE_URL=(.*)$/m.exec(written)![1]!.replace(/^"|"$/g, "");
    assert.match(url, new RegExp(`^postgresql://${VAR_APP}[0-9a-f]{12}:[A-Za-z0-9_-]{43}@db\\.example\\.com:5432/app\\?sslmode=verify-full$`));
    const password = /:([A-Za-z0-9_-]{43})@/.exec(url)![1]!;
    assert.ok(!out.stdout.includes(password));
    assert.ok(!out.stdout.includes(ADMIN_PASSWORD));
  });

  describe("S2: housekeeping failures are reported as warnings", () => {
    /** Captures only stderr: the test runner reports over stdout. */
    async function stderrOf<T>(fn: () => Promise<T>): Promise<{ result: T; output: string }> {
      const chunks: string[] = [];
      const write = process.stderr.write.bind(process.stderr);
      process.stderr.write = ((chunk: unknown) => (chunks.push(String(chunk)), true)) as typeof process.stderr.write;
      try {
        return { result: await fn(), output: chunks.join("") };
      } finally {
        process.stderr.write = write;
      }
    }

    function single() {
      const h = harness({ keychain: { "db-admin/app": ADMIN_PASSWORD } });
      const envPath = join(h.dir, ".env.local");
      const policy = structuredClone(sweepPolicy) as typeof sweepPolicy;
      policy.targets.dev.path = envPath;
      h.files.set(join(h.dir, "zks.policy.json"), JSON.stringify({ ...policy, variables: { DATABASE_URL: policy.variables.DATABASE_URL } }));
      return { h, envPath };
    }

    test("a failed listing: apply still exits 0, writes the credential and warns with db_sweep_failed", async () => {
      const { h, envPath } = single();
      h.deps.dbConnect = fakeDb({ failOn: /FROM pg_roles/ }).connect;
      const out = await run(["apply"], h.deps);
      assert.equal(out.exitCode, 0, out.stdout);
      assert.match(await readFile(envPath, "utf8"), /^DATABASE_URL=/m);
      const body = parse(out.stdout);
      assert.equal(body.ok, true);
      assert.deepEqual(body.warnings, [{ variable: "DATABASE_URL", code: "db_sweep_failed", message: "db-credential for app: listing expired users failed (42501); expired users may pile up, run zks db-credential sweep" }]);
      assert.ok(!out.stdout.includes(ADMIN_PASSWORD));
      assert.ok(!out.stdout.includes("db.example.com"));
      assert.ok(!out.stdout.includes("driver says"));
    });

    test("a failed drop: db_drop_failed names the user and the code; the credential is still written", async () => {
      const { h } = single();
      h.deps.dbConnect = fakeDb({ roles: [VAR_OLD], failOn: /^DROP OWNED/ }).connect;
      const out = await run(["apply"], h.deps);
      assert.equal(out.exitCode, 0, out.stdout);
      assert.deepEqual(parse(out.stdout).warnings, [{ variable: "DATABASE_URL", code: "db_drop_failed", message: `db-credential for app: dropping ${VAR_OLD} failed (42501)` }]);
      assert.ok(!out.stdout.includes(ADMIN_PASSWORD));
    });

    test("no housekeeping failure: the output has no warnings key", async () => {
      const { h } = single();
      h.deps.dbConnect = fakeDb({ roles: [VAR_OLD] }).connect;
      const out = await run(["apply"], h.deps);
      assert.equal(out.exitCode, 0, out.stdout);
      assert.ok(!("warnings" in parse(out.stdout)));
      assert.ok(!out.stdout.includes("warnings"));
    });

    test("run prints one `zks: ` JSON line on stderr and keeps the child's stdout and exit code", async () => {
      const { h } = single();
      h.deps.dbConnect = fakeDb({ failOn: /FROM pg_roles/ }).connect;
      const captured = await stderrOf(() => run(["run", "--only", "DATABASE_URL", "--", "/usr/bin/true"], h.deps));
      assert.equal(captured.result.exitCode, 0, captured.output);
      const lines = captured.output.split("\n").filter((l) => l.startsWith("zks: {"));
      assert.equal(lines.length, 1, captured.output);
      assert.deepEqual(JSON.parse(lines[0]!.slice(5)).warnings.map((w: { code: string }) => w.code), ["db_sweep_failed"]);
      assert.ok(!captured.output.includes(ADMIN_PASSWORD));
    });

    test("run with no failure prints no warning line", async () => {
      const { h } = single();
      h.deps.dbConnect = fakeDb().connect;
      const captured = await stderrOf(() => run(["run", "--only", "DATABASE_URL", "--", "/usr/bin/true"], h.deps));
      assert.ok(!captured.output.includes("zks: {"), captured.output);
    });
  });
});

/**
 * S11: opt-in integration against throwaway containers, never a shared database:
 *   ZKS_TEST_PG_URL=postgres://ADMIN:PASSWORD@127.0.0.1:PORT/DB
 *   ZKS_TEST_MYSQL_URL=mysql://root:PASSWORD@127.0.0.1:PORT/DB   (server started with --event-scheduler=ON)
 * Each test drops every user it created.
 */
function integrationSource(envName: string, engine: "postgres" | "mysql") {
  const raw = process.env[envName];
  if (!raw) return null;
  const url = new URL(raw);
  return {
    source: {
      kind: "db-credential",
      engine,
      database: url.pathname.slice(1),
      host: url.hostname,
      port: Number(url.port),
      username: decodeURIComponent(url.username),
      admin: { service: "itest", account: engine },
      ttl: "5m",
      tls: "disable",
    } as DbCredentialSource,
    keychain: fakeKeychain({ [`itest/${engine}`]: decodeURIComponent(url.password) }).keychain,
  };
}

test("S11: PostgreSQL integration (ZKS_TEST_PG_URL)", { skip: !process.env.ZKS_TEST_PG_URL && "ZKS_TEST_PG_URL not set" }, async () => {
  const { source, keychain } = integrationSource("ZKS_TEST_PG_URL", "postgres")!;
  const created = await resolveDBCredential(source, { keychain });
  try {
    const { default: pg } = await import("pg");
    const client = new pg.Client({ connectionString: created.url.replace("?sslmode=disable", ""), ssl: false });
    await client.connect();
    const row = (await client.query("SELECT current_user AS u")).rows[0];
    await client.end();
    assert.equal(row.u, created.username);
  } finally {
    const { dropped } = await sweepDbCredentials(source, { keychain }, true);
    assert.ok(dropped.includes(created.username));
  }
});

test("S11: MySQL integration (ZKS_TEST_MYSQL_URL)", { skip: !process.env.ZKS_TEST_MYSQL_URL && "ZKS_TEST_MYSQL_URL not set" }, async () => {
  const { source, keychain } = integrationSource("ZKS_TEST_MYSQL_URL", "mysql")!;
  const created = await resolveDBCredential(source, { keychain });
  try {
    const mysql = await import("mysql2/promise");
    const url = new URL(created.url);
    const conn = await mysql.createConnection({
      host: url.hostname,
      port: Number(url.port),
      user: decodeURIComponent(url.username),
      password: decodeURIComponent(url.password),
      database: url.pathname.slice(1),
      allowPublicKeyRetrieval: true,
    });
    const [rows] = await conn.query("SELECT CURRENT_USER() AS u");
    await conn.end();
    assert.equal((rows as Array<{ u: string }>)[0]!.u, `${created.username}@%`);
    const adminUrl = new URL(process.env.ZKS_TEST_MYSQL_URL!);
    const admin = await mysql.createConnection({
      host: adminUrl.hostname,
      port: Number(adminUrl.port),
      user: decodeURIComponent(adminUrl.username),
      password: decodeURIComponent(adminUrl.password),
      allowPublicKeyRetrieval: true,
    });
    const [events] = await admin.query("SELECT EVENT_NAME AS n FROM information_schema.EVENTS WHERE EVENT_NAME = ?", [mysqlEventName(created.username)]);
    await admin.end();
    assert.equal((events as unknown[]).length, 1, "the expiry event exists");
  } finally {
    const { dropped } = await sweepDbCredentials(source, { keychain }, true);
    assert.ok(dropped.includes(created.username));
  }
});

test("S4: MySQL integration: a session of the delivered credential is closed after the TTL (ZKS_TEST_MYSQL_URL)", { skip: !process.env.ZKS_TEST_MYSQL_URL && "ZKS_TEST_MYSQL_URL not set" }, async () => {
  const { source, keychain } = integrationSource("ZKS_TEST_MYSQL_URL", "mysql")!;
  const created = await resolveDBCredential({ ...source, ttl: "3s" }, { keychain });
  const mysql = await import("mysql2/promise");
  const url = new URL(created.url);
  const conn = await mysql.createConnection({
    host: url.hostname,
    port: Number(url.port),
    user: decodeURIComponent(url.username),
    password: decodeURIComponent(url.password),
    database: url.pathname.slice(1),
    allowPublicKeyRetrieval: true,
  });
  conn.on("error", () => undefined);
  try {
    await conn.query("SELECT 1");
    // Poll with a bounded wait: the event fires on the server clock a few seconds after creation.
    const deadline = Date.now() + 30_000;
    let closed = false;
    while (!closed && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 500));
      closed = await conn.query("SELECT 1").then(() => false, () => true);
    }
    assert.ok(closed, "the open session was closed after the TTL");
  } finally {
    await conn.end().catch(() => undefined);
    await sweepDbCredentials(source, { keychain }, true);
  }
});

test("S1: urlParams replace the default TLS parameters and are percent-encoded", () => {
  assert.equal(
    connectionUrl("postgres", "db.example.com", 5432, "app", "u", "p", "require", { sslmode: "verify-full", sslrootcert: "system" }),
    "postgresql://u:p@db.example.com:5432/app?sslmode=verify-full&sslrootcert=system",
  );
  assert.equal(
    connectionUrl("mysql", "db.example.com", 3306, "app", "u", "p", "require", { sslaccept: "strict" }),
    "mysql://u:p@db.example.com:3306/app?sslaccept=strict",
  );
  assert.equal(connectionUrl("mysql", "h", 3306, "app", "u", "p", "require", { ssl: '{"a":1}' }), "mysql://u:p@h:3306/app?ssl=%7B%22a%22%3A1%7D");
  assert.equal(connectionUrl("postgres", "h", 5432, "app", "u", "p", "require", {}), "postgresql://u:p@h:5432/app");
  // Without urlParams the defaults are unchanged.
  assert.equal(connectionUrl("postgres", "h", 5432, "app", "u", "p", "require"), "postgresql://u:p@h:5432/app?sslmode=verify-full");
  assert.equal(connectionUrl("mysql", "h", 3306, "app", "u", "p", "require"), "mysql://u:p@h:3306/app?ssl-mode=VERIFY_IDENTITY");
});

test("S1: the ca reaches the driver options and only the delivered URL carries urlParams", () => {
  assert.deepEqual(pgTlsOptions("db.example.com", "require", "PEM"), { ssl: { rejectUnauthorized: true, servername: "db.example.com", ca: "PEM" } });
  assert.deepEqual(pgTlsOptions("10.0.0.5", "require", "PEM"), { ssl: { rejectUnauthorized: true, ca: "PEM" } });
  assert.deepEqual(mysqlTlsOptions("require", "PEM"), { ssl: { rejectUnauthorized: true, verifyIdentity: true, ca: "PEM" } });
});

test("S1: resolveDBCredential passes the ca to the admin connection and urlParams to the URL", async () => {
  const db = fakeDb();
  const source = pgSource({ urlParams: { sslmode: "verify-full", sslrootcert: "system" } });
  const result = await resolveDBCredential(source, { ...deps(db), ca: "PEM-TEXT" });
  assert.equal(db.connects[0]!.ca, "PEM-TEXT");
  assert.match(result.url, /\?sslmode=verify-full&sslrootcert=system$/);
  const plain = fakeDb();
  await resolveDBCredential(pgSource(), deps(plain));
  assert.equal("ca" in plain.connects[0]!, false);
});

describe("S1: the resolver reads the ca like a dotenv path", () => {
  const PEM = "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n";
  const base = (over: Record<string, unknown> = {}) => ({
    exec: fakeExec().exec,
    tools: TEST_TOOLS,
    keychain: fakeKeychain({ "db-admin/app": ADMIN_PASSWORD }).keychain,
    human: fakeHuman().human,
    cwd: "/w/project",
    ...over,
  });
  const spec = (ca: string) => ({ sensitive: true, targets: [], source: pgSource({ ca }) });

  test("a ca inside the project is read and handed to the admin connection", async () => {
    const db = fakeDb();
    const reads: string[] = [];
    const deps = base({
      dbConnect: db.connect,
      realpath: async (p: string) => p,
      readFile: async (p: string) => {
        reads.push(p);
        return Buffer.from(PEM);
      },
    });
    (await resolveValue("DATABASE_URL", spec("certs/ca.pem"), deps)).dispose();
    assert.deepEqual(reads, ["/w/project/certs/ca.pem"]);
    assert.equal(db.connects[0]!.ca, PEM);
  });

  test("a ca outside the project, through a link, missing or not a certificate is a SourceError that never quotes the file", async () => {
    const reject = async (path: string, over: Record<string, unknown>, code: string, message: string) => {
      await assert.rejects(resolveValue("DATABASE_URL", spec(path), base({ dbConnect: fakeDb().connect, ...over })), (error: unknown) => {
        assert.ok(error instanceof SourceError);
        assert.equal(error.code, code);
        assert.equal(error.message, message);
        return true;
      });
    };
    await reject("../other/ca.pem", { readFile: async () => Buffer.from(PEM) }, "source_invalid", "db-credential ca path for DATABASE_URL must stay inside the project");
    await reject(
      "ca.pem",
      { realpath: async (p: string) => (p.endsWith("ca.pem") ? "/etc/ssl/ca.pem" : p), readFile: async () => Buffer.from(PEM) },
      "source_invalid",
      "db-credential ca path for DATABASE_URL must stay inside the project",
    );
    await reject("ca.pem", { readFile: async () => { throw new Error("ENOENT SECRET-CONTENT"); } }, "source_missing", "db-credential ca file ca.pem not readable");
    await reject("ca.pem", { readFile: async () => Buffer.from("TOP-SECRET-NOT-A-CERT") }, "source_invalid", "db-credential ca file ca.pem for DATABASE_URL holds no PEM certificate");
  });
});

describe("B1: sweep trusts the source ca", () => {
  const PEM = "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n";
  const policy = (extra: Record<string, unknown>) => ({
    version: 1,
    project: "demo",
    targets: { dev: { provider: "dotenv", path: ".env.local" } },
    variables: { DATABASE_URL: { sensitive: true, source: pgSource(extra), targets: ["dev"] } },
  });

  test("the CA is read like apply does and passed to the admin connection", async () => {
    const h = harness({ policy: policy({ ca: "certs/ca.pem" }), keychain: { "db-admin/app": ADMIN_PASSWORD } });
    // The resolver reads the real path (macOS temp dirs sit behind a /var symlink).
    h.files.set(join(realpathSync(h.dir), "certs", "ca.pem"), PEM);
    const db = fakeDb({ roles: [VAR_OLD] });
    h.deps.dbConnect = db.connect;
    const out = await run(["db-credential", "sweep", "DATABASE_URL"], h.deps);
    assert.equal(out.exitCode, 0, out.stdout);
    assert.equal(db.connects[0]!.ca, PEM);
  });

  test("an unreadable CA fails the sweep with a SourceError message and connects to nothing", async () => {
    const h = harness({ policy: policy({ ca: "certs/missing.pem" }), keychain: { "db-admin/app": ADMIN_PASSWORD } });
    const db = fakeDb();
    h.deps.dbConnect = db.connect;
    const out = await run(["db-credential", "sweep", "DATABASE_URL"], h.deps);
    assert.equal(out.exitCode, 1, out.stdout);
    assert.deepEqual(parse(out.stdout).error, { code: "source_missing", message: "db-credential ca file certs/missing.pem not readable" });
    assert.equal(db.connects.length, 0);
  });

  test("without a ca nothing changes", async () => {
    const h = harness({ policy: policy({}), keychain: { "db-admin/app": ADMIN_PASSWORD } });
    const db = fakeDb();
    h.deps.dbConnect = db.connect;
    assert.equal((await run(["db-credential", "sweep", "DATABASE_URL"], h.deps)).exitCode, 0);
    assert.equal("ca" in db.connects[0]!, false);
  });
});

describe("A2/A3: project files are read as bounded regular files", () => {
  const real = (cwd: string) => ({
    exec: fakeExec().exec,
    tools: TEST_TOOLS,
    keychain: fakeKeychain({ "db-admin/app": ADMIN_PASSWORD }).keychain,
    human: fakeHuman().human,
    cwd,
    dbConnect: fakeDb().connect,
  });
  const caSpec = { sensitive: true, targets: [], source: pgSource({ ca: "ca.pem" }) };
  const dir = () => mkdtempSync(join(tmpdir(), "zks-ca-"));

  test("a FIFO as ca is refused instead of blocking", { timeout: 10_000 }, async (t) => {
    const d = dir();
    try {
      if (spawnSync("mkfifo", [join(d, "ca.pem")]).status !== 0) return t.skip("mkfifo is not available");
      await assert.rejects(resolveValue("DATABASE_URL", caSpec, real(d)), (e: unknown) => e instanceof SourceError && e.message === "db-credential ca file ca.pem is not a regular file");
    } finally {
      rmSync(d, { recursive: true, force: true });
    }
  });

  test("a ca larger than 1 MiB is refused", async () => {
    const d = dir();
    try {
      writeFileSync(join(d, "ca.pem"), Buffer.alloc(1024 * 1024 + 1, 65));
      await assert.rejects(resolveValue("DATABASE_URL", caSpec, real(d)), (e: unknown) => e instanceof SourceError && e.message === "db-credential ca file ca.pem is larger than 1 MiB");
    } finally {
      rmSync(d, { recursive: true, force: true });
    }
  });

  test("a regular ca file is still read", async () => {
    const d = dir();
    try {
      writeFileSync(join(d, "ca.pem"), "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n");
      (await resolveValue("DATABASE_URL", caSpec, real(d))).dispose();
    } finally {
      rmSync(d, { recursive: true, force: true });
    }
  });

  test("an injected reader that returns more than 1 MiB is refused too", async () => {
    await assert.rejects(
      resolveValue("DATABASE_URL", caSpec, { ...real("/w/project"), readFile: async () => Buffer.alloc(1024 * 1024 + 1, 65), realpath: async (p: string) => p }),
      (e: unknown) => e instanceof SourceError && e.message === "db-credential ca file ca.pem is larger than 1 MiB",
    );
  });
});
