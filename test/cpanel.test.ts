import assert from "node:assert/strict";
import { test } from "node:test";
import { HELP_TEXT } from "../src/help.ts";
import { describeDestination, describeEffect } from "../src/policy/describe.ts";
import { describeTrustKey, trustKeyOf } from "../src/policy/trust.ts";
import type { Operation, TargetConfig } from "../src/policy/types.ts";
import { PolicyError, validatePolicy } from "../src/policy/validate.ts";
import { SecretBuffer } from "../src/secret/secret-buffer.ts";
import { run } from "../src/run.ts";
import { cpanelSink, cpanelTokenAccount, cpanelTokenOrigin } from "../src/sinks/cpanel.ts";
import { SinkError, type SinkContext } from "../src/sinks/types.ts";
import { CANARY, TEST_TOOLS, fakeAws, fakeExec, fakeFetch, fakeKeychain, harness, parse, type FetchCall } from "./helpers.ts";

const ORIGIN = "https://host.example.com:2083";
const TARGET = { provider: "cpanel", origin: ORIGIN, user: "cpuser", path: "/home/cpuser/app/.env" } as const;
const ACCOUNT = "cpanel_cpuser_host.example.com_2083";
const READ_URL = `${ORIGIN}/execute/Fileman/get_file_content?dir=%2Fhome%2Fcpuser%2Fapp&file=.env&from_charset=UTF-8&to_charset=UTF-8`;
const WRITE_URL = `${ORIGIN}/execute/Fileman/save_file_content`;

function op(target: TargetConfig = TARGET as unknown as TargetConfig): Operation {
  return { name: "API_KEY", targetKey: "cp", target, variable: { sensitive: true, targets: ["cp"], source: { kind: "prompt" } }, sourceKind: "prompt" };
}

function ctx(respond: (call: FetchCall) => { status?: number; body?: unknown }, tokens: Record<string, string> = { [`zks/${ACCOUNT}`]: "tok" }) {
  const fetch = fakeFetch(respond);
  const context: SinkContext = { fetch: fetch.fetch, exec: fakeExec().exec, aws: fakeAws().aws, keychain: fakeKeychain(tokens).keychain, tools: TEST_TOOLS };
  return { context, fetch };
}

/** A healthy server: the read returns `content`, the write succeeds. */
const serving = (content: string) => (call: FetchCall) =>
  call.init.method === "GET" ? { body: { status: 1, data: { content } } } : { body: { status: 1, data: null } };

async function rejects(promise: Promise<unknown>, code: string, message: string, status?: number): Promise<void> {
  await assert.rejects(promise, (error: unknown) => {
    assert.ok(error instanceof SinkError, String(error));
    assert.equal(error.code, code);
    assert.equal(error.message, message);
    assert.equal(error.status, status);
    assert.ok(!error.message.includes(CANARY));
    return true;
  });
}

const form = (call: FetchCall) => Object.fromEntries(new URLSearchParams(call.body));

test("S1: cpanel reads the file with GET, then POSTs the upserted content in a form body; the value never goes in a URL", async () => {
  const c = ctx(serving('A=1\nAPI_KEY="old"\nB=2\n'));

  assert.deepEqual(await cpanelSink.apply(op(), SecretBuffer.fromString(CANARY), c.context), {});

  assert.deepEqual(
    c.fetch.calls.map((call) => [call.init.method, call.url]),
    [
      ["GET", READ_URL],
      ["POST", WRITE_URL],
    ],
  );
  for (const call of c.fetch.calls) {
    assert.equal((call.init.headers as Record<string, string>).authorization, "cpanel cpuser:tok");
    assert.ok(!call.url.includes(CANARY));
  }
  assert.equal(c.fetch.calls[0]!.body, "");
  assert.equal((c.fetch.calls[1]!.init.headers as Record<string, string>)["content-type"], "application/x-www-form-urlencoded");
  assert.deepEqual(form(c.fetch.calls[1]!), {
    dir: "/home/cpuser/app",
    file: ".env",
    content: `A=1\nAPI_KEY="${CANARY}"\nB=2\n`,
    from_charset: "UTF-8",
    to_charset: "UTF-8",
    fallback: "0",
  });
});

test("S1: cpanel appends a key the file does not define", async () => {
  const c = ctx(serving("A=1\n"));
  await cpanelSink.apply(op(), SecretBuffer.fromString(CANARY), c.context);
  assert.equal(form(c.fetch.calls[1]!).content, `A=1\nAPI_KEY="${CANARY}"\n`);
});

test("S1: a failed read writes nothing", async () => {
  const c = ctx(() => ({ body: { status: 0, errors: [`no such file ${CANARY}`] } }));
  await rejects(
    cpanelSink.apply(op(), SecretBuffer.fromString(CANARY), c.context),
    "cpanel_read_failed",
    `cannot read /home/cpuser/app/.env at ${ORIGIN}; create the file (empty) in cPanel File Manager and check the token, then apply again`,
    200,
  );
  assert.equal(c.fetch.calls.length, 1);
});

test("S1: an unexpected read answer writes nothing", async () => {
  const message = `cannot read /home/cpuser/app/.env at ${ORIGIN}; create the file (empty) in cPanel File Manager and check the token, then apply again`;
  const answers: Array<[number, unknown]> = [
    [200, { status: 1, data: { content: 5 } }],
    [200, { status: 1, data: null }],
    [200, { status: "1", data: { content: "" } }],
    [200, "<html>login</html>"],
    [200, ""],
    [500, { status: 1, data: { content: "" } }],
    [200, { result: { status: 0, data: { content: "" } } }],
  ];
  for (const [status, body] of answers) {
    const c = ctx(() => ({ status, body }));
    await rejects(cpanelSink.apply(op(), SecretBuffer.fromString(CANARY), c.context), "cpanel_read_failed", message, status);
    assert.equal(c.fetch.calls.length, 1);
  }
});

test("S1: the answer is read with or without the documented result wrapper", async () => {
  const c = ctx((call) =>
    call.init.method === "GET" ? { body: { apiversion: 3, result: { status: 1, data: { content: "A=1\n" } } } } : { body: { apiversion: 3, result: { status: 1, data: null } } },
  );
  assert.deepEqual(await cpanelSink.apply(op(), SecretBuffer.fromString(CANARY), c.context), {});
  assert.equal(form(c.fetch.calls[1]!).content, `A=1\nAPI_KEY="${CANARY}"\n`);
});

test("S1: the result wrapper wins over the top level, and an empty or malformed wrapper writes nothing", async () => {
  const message = `cannot read /home/cpuser/app/.env at ${ORIGIN}; create the file (empty) in cPanel File Manager and check the token, then apply again`;
  for (const body of [
    { result: {}, status: 1, data: { content: "TOP\n" } },
    { result: [], status: 1, data: { content: "TOP\n" } },
    { result: [{ status: 1, data: { content: "ARR\n" } }] },
    { result: { status: 1, data: { content: 7 } }, status: 1, data: { content: "TOP\n" } },
    { result: { status: 0, data: { content: "W\n" } }, status: 1, data: { content: "TOP\n" } },
    { result: null, status: 1, data: { content: "TOP\n" } },
    { result: "x", status: 1, data: { content: "TOP\n" } },
  ]) {
    const c = ctx(() => ({ body }));
    await rejects(cpanelSink.apply(op(), SecretBuffer.fromString(CANARY), c.context), "cpanel_read_failed", message, 200);
    assert.equal(c.fetch.calls.length, 1);
  }
  const c = ctx((call) =>
    call.init.method === "GET" ? { body: { result: { status: 1, data: { content: "WRAP\n" } }, status: 0, data: { content: "TOP\n" } } } : { body: { result: { status: 1 } } },
  );
  await cpanelSink.apply(op(), SecretBuffer.fromString(CANARY), c.context);
  assert.equal(c.fetch.calls.length, 2);
  assert.equal(form(c.fetch.calls[1]!).content, `WRAP\nAPI_KEY="${CANARY}"\n`);
});

test("S1: a wrapped write status other than 1 is cpanel_failed", async () => {
  for (const body of [{ result: { status: 0, errors: [CANARY] } }, { result: {} }, { result: { status: 0 }, status: 1 }, { result: null, status: 1 }]) {
    const c = ctx((call) => (call.init.method === "GET" ? { body: { status: 1, data: { content: "" } } } : { body }));
    await rejects(cpanelSink.apply(op(), SecretBuffer.fromString(CANARY), c.context), "cpanel_failed", "cPanel HTTP 200", 200);
    assert.equal(c.fetch.calls.length, 2);
  }
});

test("S1: HTTP 200 with status 0 on the write is cpanel_failed", async () => {
  const c = ctx((call) => (call.init.method === "GET" ? { body: { status: 1, data: { content: "" } } } : { body: { status: 0, errors: [CANARY] } }));
  await rejects(cpanelSink.apply(op(), SecretBuffer.fromString(CANARY), c.context), "cpanel_failed", "cPanel HTTP 200", 200);
});

test("S1: hostile cpanel origins, users and paths are refused", () => {
  const refusedTarget = (target: unknown): boolean => {
    try {
      validatePolicy({ version: 1, project: "p", targets: { cp: target }, variables: {} });
      return false;
    } catch (error) {
      return error instanceof PolicyError;
    }
  };
  const origins = [
    `${ORIGIN}/`,
    "https://u@host.example.com",
    "https://host.example.com.",
    "https://HOST.example.com",
    "https://host.example.com:443",
    "https://[::1]",
    "https://host.example.com#x",
    "https://host.example.com?x",
    "https://0x7f.1",
    "https://127.1",
    `https://${"a".repeat(90)}.com`,
  ];
  for (const origin of origins) assert.ok(refusedTarget({ ...TARGET, origin }), origin);
  for (const user of ["cp_user", "CPUSER", "1cp", "cp\r\nX", "a".repeat(33)]) assert.ok(refusedTarget({ ...TARGET, user }), user);
  for (const path of ["/home/./" + TARGET.path.split("/").pop(), `/${"a".repeat(200)}/x`]) assert.ok(refusedTarget({ ...TARGET, path }), path);
  assert.ok(!refusedTarget(TARGET));
});

test("S1: a failed write is cpanel_failed with the HTTP status only", async () => {
  const c = ctx((call) => (call.init.method === "GET" ? { body: { status: 1, data: { content: "" } } } : { status: 500, body: { status: 0, errors: [CANARY] } }));
  await rejects(cpanelSink.apply(op(), SecretBuffer.fromString(CANARY), c.context), "cpanel_failed", "cPanel HTTP 500", 500);
});

test("S1: a network failure is cpanel_unreachable", async () => {
  const c = ctx(() => {
    throw new TypeError(`fetch failed ${CANARY}`);
  });
  await rejects(cpanelSink.apply(op(), SecretBuffer.fromString(CANARY), c.context), "cpanel_unreachable", "cPanel API request failed");
});

test("S1: both requests refuse redirects", async () => {
  const c = ctx(serving(""));
  await cpanelSink.apply(op(), SecretBuffer.fromString(CANARY), c.context);
  assert.deepEqual(c.fetch.calls.map((call) => call.init.redirect), ["error", "error"]);
});

test("S1 S2: without the token the sink names the Keychain account and how to capture it", async () => {
  assert.equal(cpanelTokenAccount(ORIGIN, "cpuser"), ACCOUNT);
  assert.match(ACCOUNT, /^[A-Za-z0-9_.-]{1,128}$/);
  const none = ctx(() => ({}), {});
  await rejects(
    cpanelSink.apply(op(), SecretBuffer.fromString(CANARY), none.context),
    "missing_token",
    `no cPanel token in the Keychain item zks/${ACCOUNT}; capture it with \`zks capture read ... --store zks/${ACCOUNT} --origin ${ORIGIN}\``,
  );
  assert.equal(none.fetch.calls.length, 0);
});

test("S1: cpanel targets are validated", () => {
  const policy = (target: unknown) => ({ version: 1, project: "p", targets: { cp: target }, variables: {} });
  const issues = (target: unknown) => {
    try {
      validatePolicy(policy(target));
      return [];
    } catch (error) {
      return (error as PolicyError).issues;
    }
  };
  assert.deepEqual(issues(TARGET), []);
  const ORIGIN_ISSUE = "targets.cp.origin: must be an https:// origin with a lower-case host and an optional port, no path, at most 96 characters";
  const PATH_ISSUE = "targets.cp.path: must be an absolute path of 1 to 200 printable characters to a .env* file, without . or .. segments";
  assert.deepEqual(issues({ ...TARGET, origin: "http://host.example.com:2083" }), [ORIGIN_ISSUE]);
  assert.deepEqual(issues({ ...TARGET, path: "app/.env" }), [PATH_ISSUE]);
  assert.deepEqual(issues({ ...TARGET, path: "/home/cpuser/../other/.env" }), [PATH_ISSUE]);
  assert.deepEqual(issues({ ...TARGET, path: "/home/cpuser/app/config.php" }), [PATH_ISSUE]);
});

test("S1 S3: cpanel destination, effect, trust key and help", () => {
  assert.equal(describeDestination(op()), `cpanel file /home/cpuser/app/.env at ${ORIGIN} as cpuser`);
  assert.equal(describeEffect(op()), "restart the app that reads the file");
  assert.equal(trustKeyOf(op()), `cpanel:cpuser@${ORIGIN}:/home/cpuser/app/.env`);
  assert.equal(describeTrustKey(`cpanel:cpuser@${ORIGIN}:/home/cpuser/app/.env`), `cPanel file /home/cpuser/app/.env at ${ORIGIN} as cpuser`);
  assert.ok(HELP_TEXT.includes("cpanel {origin, user, path}"));
});

test("S2: a token account maps back to the origin it was built from", () => {
  for (const [account, origin] of [[ACCOUNT, ORIGIN], ["cpanel_cpuser_host.example.com", "https://host.example.com"]] as const) {
    assert.equal(cpanelTokenOrigin(account), origin);
    assert.equal(cpanelTokenAccount(origin, "cpuser"), account);
    validatePolicy({ version: 1, project: "p", targets: { cp: { ...TARGET, origin } }, variables: {} });
  }
});

test("S2: zks auth set and delete take a cPanel token account", async () => {
  const set = harness({ prompt: "tok" });
  const stored = await run(["auth", "set", ACCOUNT], set.deps);
  assert.equal(stored.exitCode, 0, stored.stdout);
  assert.deepEqual(parse(stored.stdout), { ok: true, stored: ACCOUNT });
  assert.equal(set.keychain.store.has(`zks/${ACCOUNT}`), true);
  assert.deepEqual(set.human.prompts, [`Paste the ${ACCOUNT} token. It is saved in the macOS Keychain and never shown again.`]);

  const del = harness({ keychain: { [`zks/${ACCOUNT}`]: "tok" } });
  const removed = await run(["auth", "delete", ACCOUNT], del.deps);
  assert.equal(removed.exitCode, 0, removed.stdout);
  assert.deepEqual(parse(removed.stdout), { ok: true, removed: true });
  assert.equal(del.keychain.store.has(`zks/${ACCOUNT}`), false);
  assert.deepEqual(del.human.approvals, [[`zks wants to delete the saved ${ACCOUNT} token from the Keychain. Until you save it again (zks auth set ${ACCOUNT}), zks cannot use ${ACCOUNT}.`]]);
});

test("S2: zks auth set and delete still refuse an unknown provider", async () => {
  const message = "provider must be one of vercel, railway, supabase, netlify, sheets-hmac, or a cPanel token account cpanel_<user>_<host>[_<port>]";
  for (const sub of ["set", "delete"]) {
    for (const account of ["bogus", "cpanel_CPUSER_host.example.com"]) {
      const h = harness({ prompt: "tok", keychain: { [`zks/${account}`]: "tok" } });
      const out = await run(["auth", sub, account], h.deps);
      assert.equal(out.exitCode, 2, out.stdout);
      assert.deepEqual(parse(out.stdout), { ok: false, error: { code: "usage", message } });
      assert.equal(h.human.prompts.length + h.human.approvals.length, 0);
      assert.deepEqual([...h.keychain.store.keys()], [`zks/${account}`]);
    }
  }
});
