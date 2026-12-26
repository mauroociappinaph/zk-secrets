import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import type { TrustDecision } from "../src/gate/dialog.ts";
import { REMEMBER_CHOICES } from "../src/policy/trust.ts";
import { run } from "../src/run.ts";
import { CANARY, TEST_TOOLS, assertPlainDialog, fakeHuman, harness, parse } from "./helpers.ts";

// One dialog for the logins an agent repeats (odd/tasks/zks-3.7-remember-login.md, S1-S5).

const ORIGIN = "https://staging.example.com";
const START = Date.parse("2026-11-04T12:00:00.000Z");
const login = (who: string) => ({
  origin: ORIGIN,
  url: `${ORIGIN}/login`,
  user: `${who}@example.com`,
  userSelector: "#email",
  passwordSelector: "#pw",
  submitSelector: "#go",
  from: `app/${who}`,
});
type Logins = Record<string, Record<string, unknown>>;
const policyOf = (logins: unknown) => JSON.stringify({ version: 1, project: "web", targets: {}, variables: {}, logins });
const BROWSER = ["--space", "4", "--page", "p1"];
const named = (name: string, ...more: string[]) => ["capture", "login", "--name", name, ...BROWSER, ...more];
const PATIENT = login("patient");
const byFlags = (over: Record<string, string> = {}) => {
  const l = { ...PATIENT, ...over };
  return ["capture", "login", "--origin", l.origin, "--url", l.url, "--user", l.user, "--user-selector", l.userSelector,
    "--password-selector", l.passwordSelector, "--submit-selector", l.submitSelector, "--from", l.from];
};

function setup(logins: Logins = { patient: PATIENT, doctor: login("doctor") }, lang: "en" | "es" = "en") {
  const h = harness({
    keychain: { "app/patient": CANARY, "app/doctor": CANARY, "app/other": CANARY },
    exec: (call) =>
      call.command === TEST_TOOLS.egoBrowser ? { stdout: Buffer.from(`ZKS_RESULT {"ok":true,"loggedIn":true,"finalOrigin":"${ORIGIN}"}\n`) } : {},
  });
  let policy = policyOf(logins);
  let now = START;
  Object.assign(h.deps, { lang, now: () => new Date(now), readFile: async () => Buffer.from(policy) });
  return {
    h,
    setPolicy: (next: Logins) => void (policy = policyOf(next)),
    at: (minutes: number) => void (now = START + minutes * 60_000),
    logins: () => h.exec.calls.filter((c) => c.command === TEST_TOOLS.egoBrowser).length,
    lastAudit() {
      const store = h.deps.openAudit();
      try {
        return store.list({ limit: 1 })[0]!;
      } finally {
        store.close();
      }
    },
    async go(argv: string[], decision: TrustDecision = "deny") {
      const human = fakeHuman({ decision, approve: decision !== "deny" });
      h.deps.human = human.human;
      const before = h.exec.calls.length;
      const out = await run(argv, h.deps);
      assert.ok(!out.stdout.includes(CANARY));
      return { exitCode: out.exitCode, body: parse(out.stdout), dialogs: human.dialogs, started: h.exec.calls.slice(before).filter((c) => c.command === TEST_TOOLS.egoBrowser).length };
    },
  };
}

test("S1: a login remembered for 15 minutes opens no dialog until it ends, in any window, and is audited trusted", async () => {
  const t = setup();
  const first = await t.go([...byFlags(), ...BROWSER], "15m");
  assert.deepEqual([first.exitCode, first.body.trustedUntil, first.body.approval], [0, "2026-11-04T12:15:00.000Z", undefined]);
  assert.deepEqual([first.dialogs[0]!.kind, first.dialogs[0]!.remember], ["approveWithTrust", "login"]);
  assert.equal(t.lastAudit().approval, "dialog");

  t.at(14);
  const again = await t.go([...byFlags(), "--space", "9", "--page", "p2"]);
  assert.deepEqual([again.exitCode, again.dialogs.length, again.started, again.body.approval], [0, 0, 1, "trusted"]);
  assert.equal(t.lastAudit().approval, "trusted");

  t.at(15);
  const ended = await t.go([...byFlags(), ...BROWSER]);
  assert.deepEqual([ended.exitCode, ended.dialogs.length, ended.started], [3, 1, 0]);
});

test("S1: a login can be remembered for 15 minutes or 1 hour, never always", async () => {
  assert.deepEqual(REMEMBER_CHOICES.login, ["15m", "1h"]);
  const t = setup();
  for (const decision of ["always", "8h"] as const) {
    const res = await t.go([...byFlags(), ...BROWSER], decision);
    assert.deepEqual([res.exitCode, res.started, t.h.trust], [3, 0, null], decision);
  }
});

test("S1: any change of a remembered login asks again, and a denial starts nothing", async () => {
  const t = setup();
  t.h.config = { capture: { profileId: "zks-capture" } };
  await t.go([...byFlags(), ...BROWSER], "1h");
  const changes: Record<string, string[]> = {
    origin: byFlags({ origin: "https://other.example.com", url: "https://other.example.com/login" }),
    url: byFlags({ url: `${ORIGIN}/admin` }),
    user: byFlags({ user: "root@example.com" }),
    userSelector: byFlags({ userSelector: "#name" }),
    passwordSelector: byFlags({ passwordSelector: "#pw2" }),
    submitSelector: byFlags({ submitSelector: "#other" }),
    successSelector: [...byFlags(), "--success-selector", "#home"],
    from: byFlags({ from: "app/other" }),
  };
  for (const [what, argv] of Object.entries(changes)) {
    const res = await t.go([...argv, ...BROWSER]);
    assert.deepEqual([res.exitCode, res.dialogs.length, res.started], [3, 1, 0], what);
  }
  const profile = await t.go([...byFlags(), "--isolated"]);
  assert.deepEqual([profile.exitCode, profile.dialogs.length], [3, 1], "another browser profile");
  assert.equal((await t.go([...byFlags(), ...BROWSER])).dialogs.length, 0, "the exact login is still remembered");
  t.h.keychain.modified.set("app/patient", new Date(START));
  assert.equal((await t.go([...byFlags(), ...BROWSER])).dialogs.length, 1, "another password in the same Keychain item");
});

test("S1: an item without a known modification time is never remembered", async () => {
  const t = setup();
  t.h.deps.keychain.modifiedAt = async () => null;
  const res = await t.go([...byFlags(), ...BROWSER], "once");
  assert.deepEqual([res.exitCode, res.dialogs[0]!.kind, res.dialogs[0]!.lines.at(-1)], [0, "approve", "zks asks every time."]);
});

test("S1: a trust.json that was altered trusts no login", async () => {
  const t = setup();
  await t.go([...byFlags(), ...BROWSER], "1h");
  t.h.trust!.destinations[0]!.expiresAt = "2030-01-01T00:00:00.000Z";
  assert.equal((await t.go([...byFlags(), ...BROWSER])).dialogs.length, 1);
});

test("S2: patient, doctor, patient, doctor is one dialog that names both", async () => {
  const t = setup();
  const first = await t.go(named("patient", "--with", "doctor"), "1h");
  assert.deepEqual([first.exitCode, first.body.name, first.body.from], [0, "patient", "app/patient"]);
  const text = first.dialogs[0]!.lines.join("\n");
  for (const part of ["patient@example.com", "doctor@example.com", "app/patient", "app/doctor"]) assert.ok(text.includes(part), part);
  for (const argv of [named("doctor", "--with", "patient"), named("patient"), named("doctor")]) {
    const res = await t.go(argv);
    assert.deepEqual([res.exitCode, res.dialogs.length, res.started, res.body.approval], [0, 0, 1, "trusted"]);
  }
  assert.equal(t.logins(), 4);
});

test("S2: a remembered name does not cover an edited policy", async () => {
  const t = setup();
  await t.go(named("patient", "--with", "doctor"), "1h");
  t.setPolicy({ patient: { ...PATIENT, from: "app/other" }, doctor: login("doctor") });
  assert.deepEqual((await t.go(named("patient"))).exitCode, 3);
  assert.equal((await t.go(named("doctor"))).exitCode, 0);
});

test("S3: approving this time starts only that login and remembers nothing", async () => {
  const t = setup();
  const res = await t.go(named("patient", "--with", "doctor"), "once");
  assert.deepEqual([res.exitCode, res.started, t.h.trust, res.body.trustedUntil], [0, 1, null, undefined]);
  assert.equal((await t.go(named("doctor"))).dialogs.length, 1);
});

test("S2: a login of --with whose password is missing is not_found before any dialog", async () => {
  const t = setup({ patient: PATIENT, doctor: { ...login("doctor"), from: "app/none" } });
  const res = await t.go(named("patient", "--with", "doctor"), "1h");
  assert.deepEqual([res.exitCode, res.body.error, res.dialogs.length], [1, { code: "not_found", message: 'the Keychain item of login "doctor" was not found' }, 0]);
});

test("S2: a named login takes a recipe, and its own fields win", async () => {
  const t = setup({ panel: { recipe: "cpanel", origin: ORIGIN, user: "me", from: "app/patient" } });
  const res = await t.go(named("panel"), "once");
  assert.equal(res.exitCode, 0, JSON.stringify(res.body));
  assert.equal(res.body.origin, ORIGIN);
});

test("S2: wrong --name, --with and mixed options are usage errors that ask nothing", async () => {
  const t = setup();
  const cases: Array<[string[], string]> = [
    [named("nobody"), 'unknown login; declare it in "logins" of the policy'],
    [named("constructor"), 'unknown login; declare it in "logins" of the policy'],
    ...["nobody", "patient", "doctor,doctor", "doctor,"].map((w): [string[], string] => [
      named("patient", "--with", w),
      "--with must list other logins of the policy, separated by commas, each one once",
    ]),
    [named("patient", "--user", "x"), "--user cannot be combined with --name: the login comes from the policy"],
    [[...byFlags(), ...BROWSER, "--with", "doctor"], "--with needs --name"],
    [[...byFlags(), ...BROWSER, "--policy", "x.json"], "--policy needs --name"],
  ];
  for (const [argv, message] of cases) {
    const res = await t.go(argv, "1h");
    assert.deepEqual([res.exitCode, res.body, res.dialogs.length, res.started], [2, { ok: false, error: { code: "usage", message } }, 0, 0]);
  }
});

test("S2: validate lists every wrong login of the policy", async () => {
  const issuesOf = async (logins: unknown) => {
    const t = setup(logins as Logins);
    return (await t.go(["validate"])).body.error?.issues;
  };
  assert.equal(await issuesOf({ patient: PATIENT }), undefined);
  assert.deepEqual(await issuesOf([]), ["logins: must be an object"]);
  assert.deepEqual(await issuesOf({ "Bad Name": PATIENT, a: 1, b: { ...PATIENT, password: "x" }, c: { ...PATIENT, user: 5 } }), [
    "logins.Bad Name: name must match /^[a-z0-9][a-z0-9-]{0,62}$/",
    "logins.a: must be an object",
    "logins.b.password: unknown field",
    "logins.c.user: must be a string",
  ]);
  assert.deepEqual(
    await issuesOf({
      a: { user: "me", from: "app/x" },
      b: { ...PATIENT, url: "https://evil.example/login" },
      c: { ...PATIENT, recipe: "nope" },
      d: { ...PATIENT, from: "zks/vercel" },
    }),
    [
      "logins.a: needs origin, url, user, userSelector, passwordSelector, submitSelector and from (a recipe can fill some)",
      "logins.b: url must be on origin",
      "logins.c: unknown recipe; `zks capture recipes` lists them",
      "logins.d: capture login cannot use the Keychain service zks",
    ],
  );
});

test("S2: more logins than one dialog can show is dialog_too_long and nothing is asked", async () => {
  const names = Array.from({ length: 25 }, (_, i) => `u${i}`);
  const t = setup(Object.fromEntries(names.map((n) => [n, { ...PATIENT, user: n }])));
  const res = await t.go(named("u0", "--with", names.slice(1).join(",")), "1h");
  assert.deepEqual([res.exitCode, res.body.error.code, res.dialogs.length], [2, "dialog_too_long", 0]);
});

test("S4: the dialog says in both languages what remembering means, in plain words", async () => {
  for (const lang of ["en", "es"] as const) {
    const t = setup(undefined, lang);
    const dialog = (await t.go(named("patient", "--with", "doctor"))).dialogs[0]!;
    assertPlainDialog(dialog, lang, [CANARY]);
    assert.match(dialog.lines.at(-1)!, lang === "en" ? /without asking.*test accounts/ : /sin preguntar.*cuentas de prueba/);
  }
});

test("S1: trust list names a remembered login without its user, and trust remove ends it", async () => {
  const t = setup();
  await t.go(named("patient"), "1h");
  const listed = await t.go(["trust", "list"]);
  const [entry] = listed.body.destinations;
  assert.equal(entry.description, `login at ${ORIGIN} with app/patient, exact page, user, form and password`);
  assert.deepEqual([entry.values, entry.expired, JSON.stringify(listed.body).includes("patient@example.com")], [undefined, false, false]);
  assert.equal((await t.go(["trust", "remove", entry.key])).exitCode, 0);
  assert.equal((await t.go(named("patient"))).dialogs.length, 1);
});

test("the README quotes the policy example of named logins", async () => {
  const readme = readFileSync(new URL("../README.md", import.meta.url), "utf8");
  const block = /```json\n(\{\n {2}"logins"[\s\S]*?)\n```/.exec(readme)?.[1];
  const t = setup(JSON.parse(block!).logins);
  assert.equal((await t.go(["validate"])).exitCode, 0);
});

test("S1: when one login of --with cannot be remembered the dialog only approves the one that starts", async () => {
  const t = setup();
  const modifiedAt = t.h.deps.keychain.modifiedAt;
  t.h.deps.keychain.modifiedAt = async (service, account) => (account === "doctor" ? null : modifiedAt(service, account));
  const res = await t.go(named("patient", "--with", "doctor"), "once");
  assert.deepEqual([res.exitCode, res.dialogs[0]!.kind, res.dialogs[0]!.lines.at(-1), t.h.trust], [0, "approve", "zks asks every time.", null]);
});

test("S1: an approved login that cannot be saved still runs, says trustError and is not remembered", async () => {
  const t = setup();
  t.h.deps.lockTrust = () => {
    throw new Error("busy");
  };
  const res = await t.go([...byFlags(), ...BROWSER], "1h");
  assert.deepEqual([res.exitCode, res.started, res.body.trustError, res.body.trustedUntil, t.h.trust], [0, 1, "could not remember the login; this one was still approved", undefined, null]);
});

test("S1: where no human can be asked a remembered login does not run", async () => {
  const t = setup();
  await t.go([...byFlags(), ...BROWSER], "1h");
  const human = fakeHuman({ approve: false });
  t.h.deps.human = { ...human.human, unattended: true };
  assert.equal((await run([...byFlags(), ...BROWSER], t.h.deps)).exitCode, 3);
  assert.equal(t.logins(), 1);
});
