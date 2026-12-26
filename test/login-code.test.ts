import assert from "node:assert/strict";
import { chmodSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { CAPTURE_WAIT_MS, buildCaptureScript, parseCaptureOutput, parseLoginOutput, type CaptureScriptSpec } from "../src/capture/script.ts";
import type { TrustDecision } from "../src/gate/dialog.ts";
import { HELP_TEXT } from "../src/help.ts";
import { run } from "../src/run.ts";
import { CANARY, TEST_TOOLS, assertPlainDialog, auditBytes, fakeHuman, harness, parse, tempDir } from "./helpers.ts";

// The verification code of a login, typed by zks (odd/tasks/zks-3.8-login-code.md, S1-S9).

const ORIGIN = "https://staging.example.com";
const URL_ = `${ORIGIN}/login`;
/** RFC 6238 appendix B, SHA-1: the ASCII secret 12345678901234567890 in base32. */
const SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

// zks side: options, dialog, output, audit

const BASE = {
  origin: ORIGIN,
  url: URL_,
  user: "patient@example.com",
  userSelector: "#email",
  passwordSelector: "#pw",
  submitSelector: "#go",
  from: "app/patient",
};
const CODE = { totpFrom: "app/patient-code", codeSelector: "#code", codeSubmitSelector: "#verify" };
const BROWSER = ["--space", "4", "--page", "p1"];
const FLAGS = [
  "capture", "login", "--origin", ORIGIN, "--url", URL_, "--user", BASE.user, "--user-selector", "#email",
  "--password-selector", "#pw", "--submit-selector", "#go", "--from", BASE.from, ...BROWSER,
];
const CODE_FLAGS = ["--totp-from", CODE.totpFrom, "--code-selector", "#code", "--code-submit-selector", "#verify"];
const named = (name: string, ...more: string[]) => ["capture", "login", "--name", name, ...BROWSER, ...more];

function setup(logins: Record<string, unknown> = { patient: { ...BASE, ...CODE } }, lang: "en" | "es" = "en", marker = `{"ok":true,"loggedIn":true,"finalOrigin":"${ORIGIN}"}`) {
  const h = harness({
    keychain: { "app/patient": CANARY, "app/patient-code": SECRET, "app/doctor": CANARY, "app/doctor-code": SECRET, "app/other-code": SECRET },
    exec: (call) => (call.command === TEST_TOOLS.egoBrowser ? { stdout: Buffer.from(`ZKS_RESULT ${marker}\n`) } : {}),
  });
  Object.assign(h.deps, { lang, readFile: async () => Buffer.from(JSON.stringify({ version: 1, project: "web", targets: {}, variables: {}, logins })) });
  return {
    h,
    record() {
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
      for (const value of [CANARY, SECRET]) assert.ok(!out.stdout.includes(value));
      const calls = h.exec.calls.slice(before).filter((c) => c.command === TEST_TOOLS.egoBrowser);
      return { exitCode: out.exitCode, body: parse(out.stdout), dialogs: human.dialogs, calls };
    },
  };
}

test("S2/S4/S8: the code options reach the script as names only, and the output and the audit name the item", async () => {
  const t = setup();
  const res = await t.go([...FLAGS, ...CODE_FLAGS], "once");
  assert.deepEqual(res.body, {
    ok: true, command: "capture", mode: "login", origin: ORIGIN, from: BASE.from, codeFrom: CODE.totpFrom,
    loggedIn: true, finalOrigin: ORIGIN, auditId: res.body.auditId, mirror: res.body.mirror,
  });
  const expected: CaptureScriptSpec = {
    mode: "login", space: 4, page: "p1", selector: "#pw", click: null, origin: ORIGIN, service: "app", account: "patient", waitMs: CAPTURE_WAIT_MS,
    login: {
      url: URL_, user: BASE.user, userSelector: "#email", submitSelector: "#go", successSelector: null,
      code: { service: "app", account: "patient-code", selector: "#code", submitSelector: "#verify" },
    },
  };
  const [call] = res.calls;
  assert.equal(call!.input, buildCaptureScript(expected));
  assert.ok(call!.input!.includes('"code":{"service":"app","account":"patient-code","selector":"#code","submitSelector":"#verify"}'));
  assert.deepEqual(call!.args, ["nodejs"]);
  for (const value of [CANARY, SECRET]) assert.ok(!call!.input!.includes(value));
  assert.deepEqual([t.record().environment, t.record().variableName, t.record().result], [`code:${CODE.totpFrom}`, BASE.from, "applied"]);
  const bytes = await auditBytes(t.h.auditDb);
  for (const value of [CANARY, SECRET]) assert.ok(!bytes.includes(value));
});

test("S2: a login of the policy takes the same fields, without a code submit selector too", async () => {
  const { codeSubmitSelector: _, ...auto } = CODE;
  const t = setup({ patient: { ...BASE, ...auto } });
  const res = await t.go(named("patient"), "once");
  assert.deepEqual([res.exitCode, res.body.codeFrom], [0, CODE.totpFrom]);
  assert.ok(res.calls[0]!.input!.includes('"selector":"#code","submitSelector":null}'));
});

test("S2: wrong code options are usage errors that ask nothing", async () => {
  const t = setup();
  const both = "--totp-from and --code-selector go together";
  const submit = "--code-submit-selector needs --totp-from and --code-selector";
  const cases: Array<[string[], string]> = [
    [[...FLAGS, "--totp-from", "a/b"], both],
    [[...FLAGS, "--code-selector", "#code"], both],
    [[...FLAGS, "--code-submit-selector", "#verify"], submit],
    [[...FLAGS, "--totp-from", "bad", "--code-selector", "#code"], "--totp-from must be SERVICE/ACCOUNT, each matching ^[A-Za-z0-9_.-]{1,128}$"],
    [[...FLAGS, "--totp-from", "ZKS/vercel", "--code-selector", "#code"], "capture login cannot use the Keychain service zks"],
    [[...FLAGS, "--totp-from", "a/b", "--code-selector", `${CANARY}\n`], "--code-selector must be 1-300 printable ASCII characters"],
    [[...FLAGS, "--totp-from", "a/b", "--code-selector", "#c", "--code-submit-selector", `${CANARY}\n`], "--code-submit-selector must be 1-300 printable ASCII characters"],
    [["capture", "fill", "--totp-from", "a/b"], "option --totp-from is not valid for capture fill"],
    ...(["--totp-from", "--code-selector", "--code-submit-selector"] as const).map((flag): [string[], string] => [
      named("patient", flag, "a/b"),
      `${flag} cannot be combined with --name: the login comes from the policy`,
    ]),
  ];
  for (const [argv, message] of cases) {
    const res = await t.go(argv, "1h");
    assert.deepEqual([res.exitCode, res.body, res.dialogs.length, res.calls.length], [2, { ok: false, error: { code: "usage", message } }, 0, 0]);
  }
  const issuesOf = async (logins: Record<string, unknown>) => (await setup(logins).go(["validate"])).body.error.issues;
  assert.deepEqual(await issuesOf({ a: { ...BASE, ...CODE, codeSelector: 5 } }), ["logins.a.codeSelector: must be a string"]);
  const wrong = {
    a: { ...BASE, totpFrom: "app/x" },
    b: { ...BASE, codeSubmitSelector: "#v" },
    c: { ...BASE, ...CODE, totpFrom: "zks/vercel" },
    d: { ...BASE, ...CODE },
  };
  assert.deepEqual(await issuesOf(wrong), [
    "logins.a: totpFrom and codeSelector go together",
    "logins.b: codeSubmitSelector needs totpFrom and codeSelector",
    "logins.c: capture login cannot use the Keychain service zks",
  ]);
});

test("S5: a missing code item is not_found before any dialog, also for a login of --with", async () => {
  const none = { ...BASE, ...CODE, totpFrom: "app/none" };
  const t = setup({ patient: none, doctor: BASE });
  const own = await t.go(named("patient"), "once");
  assert.deepEqual([own.exitCode, own.body.error.code, own.dialogs.length, own.calls.length], [1, "not_found", 0, 0]);
  const other = await t.go(named("doctor", "--with", "patient"), "once");
  assert.deepEqual([other.exitCode, other.body.error, other.dialogs.length], [1, { code: "not_found", message: 'the Keychain item of login "patient" was not found' }, 0]);
});

test("S5: totp_invalid exits 1 with its own message, and only a login can report it", async () => {
  const t = setup(undefined, "en", '{"ok":false,"code":"totp_invalid"}');
  const res = await t.go(named("patient"), "once");
  assert.deepEqual([res.exitCode, res.body.error], [1, { code: "totp_invalid", message: "the secret of --totp-from is not base32 text; no code was typed" }]);
  assert.deepEqual([t.record().result, t.record().errorCode], ["failed", "totp_invalid"]);
  assert.deepEqual(parseLoginOutput('ZKS_RESULT {"ok":false,"code":"totp_invalid"}'), { ok: false, code: "totp_invalid" });
  assert.deepEqual(parseCaptureOutput('ZKS_RESULT {"ok":false,"code":"totp_invalid"}'), { ok: false, code: "browser_failed" });
});

test("S6: the dialog names the item of the code in both languages, and the one of each login of --with", async () => {
  const doctor = { ...BASE, ...CODE, user: "doctor@example.com", from: "app/doctor", totpFrom: "app/doctor-code" };
  const line = {
    en: `Verification code: zks makes it from the secret saved in the Keychain as ${CODE.totpFrom} and types it.`,
    es: `Código de verificación: zks lo genera con el secreto guardado en el Llavero como ${CODE.totpFrom} y lo escribe.`,
  };
  for (const lang of ["en", "es"] as const) {
    const t = setup({ patient: { ...BASE, ...CODE }, doctor }, lang);
    const [dialog] = (await t.go(named("patient", "--with", "doctor"))).dialogs;
    assertPlainDialog(dialog!, lang, [CANARY, SECRET]);
    assert.ok(dialog!.lines.includes(line[lang]), dialog!.lines.join("\n"));
    assert.match(dialog!.lines.find((l) => l.startsWith("- doctor:"))!, /app\/doctor-code/);
    assert.doesNotMatch(dialog!.lines.join("\n"), /totp/i);
  }
});

test("S7: a remembered login covers the code item, its change and both code selectors", async () => {
  const t = setup();
  const code = (over: Partial<typeof CODE> = {}) => {
    const c = { ...CODE, ...over };
    return [...FLAGS, "--totp-from", c.totpFrom, "--code-selector", c.codeSelector, "--code-submit-selector", c.codeSubmitSelector];
  };
  await t.go(code(), "1h");
  assert.deepEqual([(await t.go(code())).body.approval, (await t.go(FLAGS)).dialogs.length], ["trusted", 1]);
  for (const over of [{ totpFrom: "app/other-code" }, { codeSelector: "#other" }, { codeSubmitSelector: "#other" }]) {
    const res = await t.go(code(over));
    assert.deepEqual([res.exitCode, res.dialogs.length, res.calls.length], [3, 1, 0], JSON.stringify(over));
  }
  t.h.keychain.modified.set(CODE.totpFrom, new Date("2026-11-04T12:00:00.000Z"));
  assert.equal((await t.go(code())).dialogs.length, 1, "another secret in the same item");

  const modifiedAt = t.h.deps.keychain.modifiedAt;
  t.h.deps.keychain.modifiedAt = async (service, account) => (account === "patient-code" ? null : modifiedAt(service, account));
  assert.equal((await t.go(code(), "once")).dialogs[0]!.kind, "approve", "an unknown modification time is never remembered");
});

test("S9: without the code options the output, dialog, audit, script and remembered key stay as they were", async () => {
  const t = setup();
  const res = await t.go(FLAGS, "1h");
  assert.deepEqual(Object.keys(res.body), ["ok", "command", "mode", "origin", "from", "loggedIn", "finalOrigin", "trustedUntil", "auditId", "mirror"]);
  assert.equal(t.record().environment, "");
  assert.doesNotMatch(res.dialogs[0]!.lines.join("\n"), /code/i);
  assert.ok(res.calls[0]!.input!.includes('"submitSelector":"#go","successSelector":null}};\n'));
  // The key 3.7.0 made for this login: remembered logins survive the update.
  assert.equal(t.h.trust!.destinations[0]!.key, KEY_3_7);
});
const KEY_3_7 = "login:dbb1b50ef59f616150a3ab8b97f767ae1c3a31abce940bf48fa92dd6afdc7ca4:app/patient@https://staging.example.com";

test("the help documents the code options", () => {
  assert.ok(HELP_TEXT.includes("--totp-from SERVICE/ACCOUNT --code-selector CSS [--code-submit-selector SELECTOR]"));
});

// Script, run against a fake ego page, a fake security and a fake clock; never the real ones.

class FakeInput {
  readonly sel: string;
  readonly type: string;
  #value = "";
  // An accessor, as in a browser: the script sets it through the prototype.
  get value() {
    return this.#value;
  }
  set value(v: string) {
    this.#value = v;
  }
  constructor(sel: string, type = "text") {
    this.sel = sel;
    this.type = type;
  }
  focus() {
    (globalThis as Record<string, unknown>).__zksCodeFocused = this;
  }
  dispatchEvent() {
    return true;
  }
}
class FakeTextArea {}
class FakeFrame {
  readonly sel = "iframe";
  getAttribute = () => "https://newassets.hcaptcha.com/captcha/v1";
}
type FakeNode = FakeInput | FakeFrame | { sel: string };

interface Site {
  url: string;
  nodes: FakeNode[];
  /** Everything typed, in order. */
  typed: string[];
}
interface Behavior {
  /** Nodes on the login page besides the form. */
  extra?: FakeNode[];
  /** A click on a selector; "throw" when it is not on the page. */
  onClick?: (site: Site, selector: string) => void;
  onType?: (site: Site, text: string) => void;
  onKeychain?: (site: Site) => void;
}

/** Answers per item: the password item with CANARY, the code item with `secret` (null: no such item). */
function fakeSecurity(secret: string | null) {
  const dir = tempDir();
  const log = join(dir, "calls.log");
  const path = join(dir, "security");
  const answer = secret === null ? "exit 44" : `printf 'password: "%s"\\n' '${secret}' >&2; exit 0`;
  writeFileSync(path, `#!/bin/sh\necho "$3/$5" >>'${log}'\ncase "$5" in\npassword) printf 'password: "%s"\\n' '${CANARY}' >&2; exit 0;;\ncode) ${answer};;\nesac\nexit 1\n`);
  chmodSync(path, 0o700);
  return { path, calls: () => (existsSync(log) ? readFileSync(log, "utf8").trim().split("\n") : []) };
}

const AsyncFunction = Object.getPrototypeOf(async () => undefined).constructor as new (...args: string[]) => (...a: unknown[]) => Promise<void>;
const drop = (site: Site, ...sels: string[]) => void (site.nodes = site.nodes.filter((n) => !sels.includes(n.sel)));
const codePage = (site: Site) => {
  drop(site, "#email", "#pw");
  site.url = `${ORIGIN}/verify`;
  site.nodes.push(new FakeInput("#code"));
};
const home = (site: Site) => {
  drop(site, "#code");
  site.url = `${ORIGIN}/home`;
};
/** The usual site: the password submit shows the code page, #verify leads home. */
const usual = (site: Site, selector: string) => (selector === "#go" ? codePage(site) : home(site));

/** 2000000000 s: 10 s left in the period; RFC 6238 says 69279037, so 6 digits are 279037. */
const NOW = 2_000_000_000_000;

async function login(behavior: Behavior, options: { secret?: string | null; now?: number; submit?: string | null; success?: string; code?: boolean } = {}) {
  const site: Site = { url: "about:blank", nodes: [new FakeInput("#email"), new FakeInput("#pw", "password"), ...(behavior.extra ?? [])], typed: [] };
  const inputs = () => site.nodes.filter((n) => n instanceof FakeInput);
  const events: string[] = [];
  const evaluateArgs: unknown[] = [];
  const g = globalThis as Record<string, unknown>;
  g.__zksCodeFocused = undefined;
  const page = {
    goto: async (to: string) => {
      events.push(`goto:${to}`);
      site.url = to;
    },
    url: async () => site.url,
    waitForSelector: async () => undefined,
    click: async (selector: string) => {
      events.push(`click:${selector}`);
      (behavior.onClick ?? usual)(site, selector);
    },
    keyboard: {
      insertText: async (text: string) => {
        events.push("type");
        site.typed.push(text);
        if (g.__zksCodeFocused instanceof FakeInput) g.__zksCodeFocused.value += text;
        if (site.typed.length > 1) behavior.onType?.(site, text);
      },
    },
    evaluate: async (fn: (arg: unknown) => unknown, arg: unknown) => {
      evaluateArgs.push(arg);
      // The Keychain read is synchronous: a page that moved during it is seen by the next evaluate.
      if (behavior.onKeychain && security.calls().includes("site/code")) behavior.onKeychain(site);
      const saved = { document: g.document, HTMLInputElement: g.HTMLInputElement, HTMLTextAreaElement: g.HTMLTextAreaElement };
      g.document = {
        location: { origin: new URL(site.url).origin, href: site.url },
        querySelectorAll: (sel: string) => site.nodes.filter((n) => sel.split(", ").includes(n.sel)),
        get activeElement() {
          return g.__zksCodeFocused;
        },
      };
      g.HTMLInputElement = FakeInput;
      g.HTMLTextAreaElement = FakeTextArea;
      try {
        return await fn(arg);
      } finally {
        Object.assign(g, saved);
      }
    },
  };
  const security = fakeSecurity(options.secret === undefined ? SECRET : options.secret);
  const spec: CaptureScriptSpec = {
    mode: "login", space: 4, page: "p1", selector: "#pw", click: null, origin: ORIGIN, service: "site", account: "password", waitMs: CAPTURE_WAIT_MS,
    login: {
      url: URL_, user: "me", userSelector: "#email", submitSelector: "#go", successSelector: options.success ?? null,
      ...(options.code === false ? {} : { code: { service: "site", account: "code", selector: "#code", submitSelector: options.submit === undefined ? "#verify" : options.submit } }),
    },
  };
  const script = buildCaptureScript(spec, security.path);
  const start = options.now ?? NOW;
  let now = start;
  const clock = { now: () => now };
  const timer = (done: () => void, ms: number) => {
    now += ms;
    setImmediate(done);
  };
  const printed: string[] = [];
  await new AsyncFunction("taskSpace", "console", "Date", "setTimeout", script)(
    async () => ({ page: () => page }), { log: (...a: unknown[]) => printed.push(a.join(" ")) }, clock, timer,
  );
  assert.equal(printed.length, 1);
  // S4: neither the secret nor the code is ever in an evaluate argument, the output or the script text.
  const code = site.typed[1];
  for (const text of [JSON.stringify(evaluateArgs), printed[0]!, script]) {
    for (const value of [CANARY, options.secret, SECRET, code]) if (value) assert.ok(!text.includes(value));
  }
  return { result: JSON.parse(printed[0]!.slice("ZKS_RESULT ".length)), site, events, inputs, code, items: security.calls(), elapsed: now - start };
}
const IN = { ok: true, loggedIn: true, finalOrigin: ORIGIN };
const PENDING = (pending: string) => ({ ok: true, loggedIn: false, finalOrigin: ORIGIN, pending });

test("S3: after the password submit the script types the code of RFC 6238, submits it and reports loggedIn", async () => {
  // Seconds and 6-digit codes of RFC 6238 appendix B with 5 s or more left in the period.
  for (const [seconds, code] of [[1_111_111_111, "050471"], [1_234_567_890, "005924"], [2_000_000_000, "279037"], [20_000_000_000, "353130"]] as const) {
    const res = await login({}, { now: seconds * 1000 - 250 });
    assert.deepEqual([res.result, res.code], [IN, code]);
    assert.deepEqual(res.items, ["site/password", "site/code"]);
    assert.deepEqual(res.events, [`goto:${URL_}`, "type", "click:#go", "type", "click:#verify"]);
  }
});

test("S3: with less than 5 s left the code of the next period is typed", async () => {
  // 1111111109 has 1 s left (081804); the next period is the one of 1111111111 (050471).
  assert.equal((await login({}, { now: 1_111_111_109_000 - 250 })).code, "050471");
  // Exactly 5 s left is enough.
  const enough = await login({}, { now: 1_111_111_105_000 - 250 });
  assert.deepEqual([enough.code, enough.elapsed], ["081804", 500]);
});

test("S3: spaces, dashes, padding and lower case are accepted in the secret", async () => {
  assert.equal((await login({}, { secret: "gezd gnbv-gy3t qojq gezd gnbv gy3t qojq====" })).code, "279037");
});

test("S3: without a code submit selector the page submits by itself, also while the script confirms", async () => {
  const res = await login({ onType: home }, { submit: null });
  assert.deepEqual([res.result, res.events.at(-1)], [IN, "type"]);
  const away = await login({ onType: (site) => void (site.url = "https://sso.example/next") }, { submit: null });
  assert.deepEqual(away.result, { ok: false, code: "login_redirected", finalOrigin: "https://sso.example" });
});

test("S5: a page that submits by itself, refuses the code and empties its input is pending 2fa, and the page stays", async () => {
  const res = await login({ onType: (site) => { for (const n of site.nodes) if (n instanceof FakeInput) n.value = ""; } }, { submit: null });
  assert.deepEqual(res.result, PENDING("2fa"));
  assert.ok(!res.events.includes("goto:about:blank"));
});

test("S9: only a login with a code gets the longer process timeout", async () => {
  const { captureTimeout } = await import("../src/capture/run.ts");
  const base = { url: "u", user: "u", userSelector: "#u", submitSelector: "#s", successSelector: null };
  const code = { service: "s", account: "a", selector: "#c", submitSelector: null };
  assert.deepEqual([captureTimeout({}), captureTimeout({ login: base }), captureTimeout({ login: { ...base, code } })], [120_000, 120_000, 180_000]);
});

test("S3: a code input already on the login page counts only once the page changed", async () => {
  const same = await login({ extra: [new FakeInput("#code")], onClick: () => undefined });
  assert.deepEqual([same.result, same.items, same.site.typed.length], [PENDING("unknown"), ["site/password"], 1]);
  const changed = await login({ extra: [new FakeInput("#code")], onClick: (site, sel) => (sel === "#go" ? drop(site, "#pw") : home(site)) });
  assert.deepEqual(changed.result, IN);
});

test("S3/S5: nothing is typed when the page left the origin before the code", async () => {
  const res = await login({ onKeychain: (site) => void (site.url = "https://evil.example/verify") });
  assert.deepEqual(res.result, { ok: false, code: "login_redirected", finalOrigin: "https://evil.example" });
  assert.equal(res.site.typed.length, 1, "only the password, on the right site");
});

test("S3: a selector that matches two inputs types nothing", async () => {
  const res = await login({ onClick: (site) => { codePage(site); site.nodes.push(new FakeInput("#code")); } });
  assert.deepEqual([res.result, res.site.typed.length], [{ ok: false, code: "not_found" }, 1]);
});

test("S5: phone or number inputs of the landing page do not mean 2fa after the code step", async () => {
  const res = await login({ onClick: (site, sel) => { usual(site, sel); if (sel === "#verify") site.nodes.push(new FakeInput('input[type="tel"]', "tel")); } });
  assert.deepEqual(res.result, IN);
});

test("S5: with no code input within the wait the existing verdict stands, and a success selector avoids the wait", async () => {
  const remembered = (site: Site) => { drop(site, "#email", "#pw"); site.nodes.push({ sel: "#home" }); };
  const slow = await login({ onClick: remembered });
  assert.deepEqual([slow.result, slow.items, slow.elapsed >= CAPTURE_WAIT_MS], [IN, ["site/password"], true]);
  const quick = await login({ onClick: remembered }, { success: "#home" });
  assert.deepEqual([quick.result, quick.elapsed], [IN, 250]);
  const other = await login({ onClick: (site) => { drop(site, "#pw"); site.nodes.push(new FakeInput('input[type="tel"]', "tel")); } });
  assert.deepEqual(other.result, PENDING("2fa"));
});

test("S5: a refused code is cleared and pending 2fa; the page stays for the human", async () => {
  const res = await login({ onClick: (site, sel) => { if (sel === "#go") codePage(site); } });
  assert.deepEqual(res.result, PENDING("2fa"));
  assert.deepEqual(res.inputs().map((i) => i.value), [""]);
  assert.ok(!res.events.includes("goto:about:blank"));
});

test("S5: a captcha is pending captcha, before or after the code", async () => {
  const before = await login({ onClick: (site) => { drop(site, "#pw"); site.nodes.push(new FakeFrame()); } });
  assert.deepEqual(before.result, PENDING("captcha"));
  const after = await login({ onClick: (site, sel) => { if (sel === "#go") codePage(site); else site.nodes.push(new FakeFrame()); } });
  assert.deepEqual([after.result, after.inputs()[0]!.value], [PENDING("captcha"), ""]);
});

test("S5: leaving the origin after the code is login_redirected", async () => {
  const res = await login({ onClick: (site, sel) => { usual(site, sel); if (sel === "#verify") site.url = "https://sso.example/"; } });
  assert.deepEqual(res.result, { ok: false, code: "login_redirected", finalOrigin: "https://sso.example" });
});

test("S5: a secret that is not base32 is totp_invalid and a missing item not_found; no code is typed", async () => {
  // "=A=" is base32 text of less than one byte.
  for (const secret of ["not base32!", "GEZDGNBV0189", "otpauth://totp/x?secret=GEZDGNBV", "=A="]) {
    const res = await login({}, { secret });
    assert.deepEqual([res.result, res.site.typed.length, res.inputs()[0]!.value], [{ ok: false, code: "totp_invalid" }, 1, ""], secret);
  }
  const missing = await login({}, { secret: null });
  assert.deepEqual([missing.result, missing.site.typed.length], [{ ok: false, code: "not_found" }, 1]);
});

test("S5: a code submit that is not found, or a failed typing, clears the input and leaves the page", async () => {
  const noButton = await login({ onClick: (site, sel) => { if (sel !== "#go") throw new Error("timeout"); codePage(site); } });
  const threw = await login({ onType: () => { throw new Error("lost"); } });
  const partial = await login({ onType: (site) => { for (const n of site.nodes) if (n instanceof FakeInput) n.value = "123"; } });
  for (const [res, code] of [[noButton, "not_found"], [threw, "browser_failed"], [partial, "browser_failed"]] as const) {
    assert.deepEqual([res.result, res.inputs()[0]!.value, res.events.at(-1)], [{ ok: false, code }, "", "goto:about:blank"]);
  }
});

test("S5: a password still on the page with the code is cleared whatever the result", async () => {
  const both = (site: Site, sel: string) => { if (sel === "#go") site.nodes.push(new FakeInput("#code")); };
  for (const secret of [SECRET, "not base32!"]) {
    const res = await login({ onClick: both }, { secret });
    assert.deepEqual(res.inputs().map((i) => i.value), ["me", "", ""]);
  }
});

test("S9: a login without a code still stops at the code input as pending 2fa and reads one item", async () => {
  const res = await login({ onClick: (site) => { drop(site, "#pw"); site.nodes.push(new FakeInput('input[autocomplete="one-time-code"]')); } }, { code: false });
  assert.deepEqual([res.result, res.items, res.site.typed.length, res.elapsed], [PENDING("2fa"), ["site/password"], 1, 250]);
});
