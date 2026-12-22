import assert from "node:assert/strict";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { createMacDialogs } from "../src/gate/dialog.ts";
import { messagesFor, type Lang } from "../src/gate/messages.ts";
import { run } from "../src/run.ts";
import { CANARY, TEST_TOOLS, assertPlainDialog, fakeExec, harness, type ExecCall, type TestHarness } from "./helpers.ts";

// Every approval dialog, rendered through the real command paths in English and in Spanish: within the
// line caps, plain words (no jargon), no value of a variable, and the language the Mac asked for.

const LANGS: Lang[] = ["en", "es"];
const ORIGIN = "http://127.0.0.1:8123";
const URL_ = `${ORIGIN}/login`;
const ISO_PROFILE = "zks-capture";

const ego = (call: ExecCall) => (call.command === TEST_TOOLS.egoBrowser ? { stdout: Buffer.from('ZKS_RESULT {"ok":true,"length":4}\n') } : {});

function check(h: TestHarness, lang: Lang, expectedDialogs: number): void {
  assert.equal(h.human.dialogs.length, expectedDialogs, `${lang}: ${h.human.dialogs.map((d) => d.title).join(" | ")}`);
  for (const dialog of h.human.dialogs) assertPlainDialog(dialog, lang, [CANARY]);
}

const everyTarget = {
  v: { provider: "vercel", projectId: "prj_1", teamId: "team_1", environments: ["production", "preview"], gitBranch: "main" },
  ssm: { provider: "aws-ssm", region: "sa-east-1", prefix: "/app/", kmsKeyId: "alias/app", roleArn: "arn:aws:iam::123456789012:role/w", profile: "prod" },
  sm: { provider: "aws-sm", region: "sa-east-1", prefix: "app/" },
  gh: { provider: "github", repo: "acme/web", environment: "production" },
  ghv: { provider: "github", repo: "acme/web" },
  rw: { provider: "railway", projectId: "p1", environmentId: "e1", serviceId: "s1" },
  supa: { provider: "supabase", projectRef: "abcdefghijklmnopqrst" },
  nl: { provider: "netlify", accountId: "acme-team", siteId: "5f1c2d3e", context: "production" },
  swarm: { provider: "docker-swarm", host: "unix:///var/run/docker.sock", replace: true },
  compose: { provider: "compose", dir: "secrets" },
  env: { provider: "dotenv", path: ".env.local" },
  cp: { provider: "cpanel", origin: "https://cp.example.com:2083", user: "bob", path: "/home/bob/app/.env" },
};

const keychain = { service: "app", account: "key" };
const gen = (format?: string, extra: Record<string, unknown> = {}) => ({ sensitive: true, source: { kind: "generate", ...(format ? { format } : {}), ...extra }, targets: ["supa"] });
const variables = {
  KEYCHAIN: { sensitive: true, source: { kind: "keychain", ...keychain }, targets: Object.keys(everyTarget).filter((t) => t !== "ghv") },
  ONEPASSWORD: { sensitive: true, source: { kind: "op", ref: "op://vault/item/field" }, targets: ["gh"] },
  TYPED: { sensitive: true, source: { kind: "prompt" }, targets: ["v"] },
  CLIP: { sensitive: true, source: { kind: "clipboard" }, targets: ["supa"] },
  RANDOM: gen(),
  PASSWORD: gen("password", { length: 24 }),
  RSA: gen("rsa-private-key"),
  UUID: gen("uuid"),
  JWT: gen("jwt-secret"),
  ED: gen("ed25519-private-key"),
  FROM_FILE: { sensitive: true, source: { kind: "dotenv", path: ".env.source", key: "K" }, targets: ["gh"] },
  DB: {
    sensitive: true,
    source: { kind: "db-credential", database: "app", host: "db.example.com", username: "postgres", admin: { service: "db-admin", account: "app" } },
    targets: ["gh"],
  },
  PUBLIC: { sensitive: false, source: { kind: "public-key", of: "RSA" }, targets: ["ghv"] },
  URL: { sensitive: true, source: { kind: "template", template: "https://${USER_NAME}@host/${PW:url}" }, targets: ["gh"] },
  USER_NAME: { sensitive: false, value: "admin", targets: ["ghv"] },
  PW: gen("password"),
  LEVEL: { sensitive: false, value: "info", targets: ["ghv"] },
};
/** Two applies: the first fills a dialog with every destination, the second with the other kinds of source. */
const APPLIES = ["KEYCHAIN,ONEPASSWORD,TYPED,CLIP,RANDOM,PASSWORD", "RSA,UUID,JWT,ED,FROM_FILE,DB,PUBLIC,URL,USER_NAME,PW,LEVEL"];
const policy = (variables: Record<string, unknown>) => ({ version: 1, project: "mi-app", targets: everyTarget, variables });

for (const lang of LANGS) {
  test(`${lang}: apply lists every kind of destination and source in plain words`, async () => {
    for (const only of APPLIES) {
      const h = harness({ policy: policy(variables), approve: false, lang, keychain: { "app/key": CANARY } });
      const out = await run(["apply", "--only", only], h.deps);
      assert.equal(out.exitCode, 3, out.stdout);
      check(h, lang, 1);
      const dialog = h.human.dialogs[0]!;
      assert.equal(dialog.kind, "approveWithTrust");
      assert.match(dialog.lines.join("\n"), lang === "es" ? /Recordar\.\.\./ : /Remember\.\.\./);
      assert.match(dialog.lines.join("\n"), /zks trust remove/);
    }
  });

  test(`${lang}: rotate says a NEW value replaces the current one`, async () => {
    const h = harness({ policy: policy(variables), approve: false, lang });
    assert.equal((await run(["rotate", "PW"], h.deps)).exitCode, 3);
    check(h, lang, 1);
    assert.match(h.human.dialogs[0]!.lines[0]!, /PW/);
    assert.match(h.human.dialogs[0]!.lines[0]!, /URL/);
  });

  test(`${lang}: run shows the command, the folder and each variable`, async () => {
    const h = harness({ policy: policy(variables), approve: false, lang, keychain: { "app/key": CANARY } });
    assert.equal((await run(["run", "--only", "KEYCHAIN,LEVEL", "--", "/bin/echo", "hello world"], h.deps)).exitCode, 3);
    check(h, lang, 1);
    assert.match(h.human.dialogs[0]!.lines.join("\n"), /\/bin\/echo/);
  });

  test(`${lang}: a typed secret, the stored tokens and database logins`, async () => {
    const typed = harness({ policy: policy(variables), lang, prompt: null, decision: "once" });
    await run(["apply", "--only", "TYPED"], typed.deps);
    check(typed, lang, 2);
    assert.equal(typed.human.dialogs[1]!.kind, "promptSecret");

    const set = harness({ lang, prompt: null });
    await run(["auth", "set", "vercel"], set.deps);
    check(set, lang, 1);
    const del = harness({ lang, approve: false });
    await run(["auth", "delete", "vercel"], del.deps);
    check(del, lang, 1);

    const db = harness({
      lang,
      approve: false,
      keychain: { "db-admin/app": CANARY },
      policy: policy({ DATABASE_URL: variables.DB }),
    });
    db.deps.dbConnect = async () => {
      throw new Error("never connects before approval");
    };
    assert.equal((await run(["db-credential", "sweep", "DATABASE_URL", "--all"], db.deps)).exitCode, 3);
    check(db, lang, 1);
  });

  test(`${lang}: every setting change`, async () => {
    const url = "https://script.google.com/macros/s/abc/exec";
    for (const argv of [
      ["config", "set", "sheets-webhook", url],
      ["config", "set", "capture-profile", ISO_PROFILE],
      ["config", "unset", "sheets-webhook"],
      ["config", "unset", "capture-profile"],
    ]) {
      const h = harness({ lang, approve: false });
      assert.equal((await run(argv, h.deps)).exitCode, 3, argv.join(" "));
      check(h, lang, 1);
    }
  });

  test(`${lang}: capture dialogs: clipboard, file, replace, fill and login`, async () => {
    const clipboard = (call: ExecCall) => (call.command === "/usr/bin/pbpaste" ? { stdout: Buffer.from(CANARY) } : {});
    for (const items of [{} as Record<string, string>, { "app/key": "old" }]) {
      const h = harness({ lang, approve: false, exec: clipboard, keychain: items });
      assert.equal((await run(["capture", "clipboard", "--store", "app/key"], h.deps)).exitCode, 3);
      check(h, lang, 1);
    }

    for (const items of [{} as Record<string, string>, { "app/key": "old" }]) {
      const h = harness({ lang, approve: false, keychain: items });
      h.deps.home = dirname(h.dir);
      mkdirSync(join(h.dir, "keys"));
      writeFileSync(join(h.dir, "keys", "key.json"), `{"private_key":"${CANARY}"}\n`);
      assert.equal((await run(["capture", "file", "--store", "app/key", "keys/key.json"], h.deps)).exitCode, 3);
      check(h, lang, 1);
    }

    const read = ["capture", "read", "--space", "4", "--page", "p1", "--selector", "#tok", "--store", "app/key"];
    const generate = ["capture", "fill", "--space", "4", "--page", "p1", "--selector", "#pw", "--store", "app/key", "--generate", "24", "--origin", ORIGIN];
    const from = ["capture", "fill", "--space", "4", "--page", "p1", "--selector", "#pw", "--from", "app/key", "--origin", ORIGIN];
    const isolated = ["capture", "read", "--isolated", "--url", URL_, "--selector", "#tok", "--store", "app/key", "--origin", ORIGIN];
    for (const argv of [read, [...read, "--origin", ORIGIN], generate, isolated, from]) {
      const h = harness({ lang, approve: false, exec: ego, keychain: { "app/key": CANARY } });
      h.config = { capture: { profileId: ISO_PROFILE } };
      const out = await run(argv, h.deps);
      assert.equal(out.exitCode, 3, `${argv.join(" ")}: ${out.stdout}`);
      check(h, lang, 1);
    }

    const login = [
      "capture", "login", "--origin", ORIGIN, "--url", URL_, "--user", "admin@example.com", "--user-selector", "#email",
      "--password-selector", "#pw", "--submit-selector", "button[type=submit]", "--from", "site/password",
    ];
    for (const where of [["--space", "4", "--page", "p1"], ["--isolated"]]) {
      const h = harness({ lang, approve: false, exec: ego, keychain: { "site/password": CANARY } });
      h.config = { capture: { profileId: ISO_PROFILE } };
      assert.equal((await run([...login, ...where], h.deps)).exitCode, 3);
      check(h, lang, 1);
    }
  });
}

test("Spanish dialogs ask with Spanish buttons, English ones with English buttons", async () => {
  for (const [lang, labels] of [
    ["es", ["Rechazar", "Aprobar solo esta vez", "Recordar..."]],
    ["en", ["Deny", "Approve this time", "Remember..."]],
  ] as const) {
    const f = fakeExec(() => ({ stdout: Buffer.from("deny\n") }));
    await createMacDialogs(f.exec, "darwin", lang).approveWithTrust("t", ["a"]);
    const script = f.calls[0]!.input;
    assert.ok(script.includes(`buttons {${labels.map((l) => `"${l}"`).join(", ")}} default button "${labels[0]}" cancel button "${labels[0]}"`), script);
  }
  const text = messagesFor("es");
  assert.deepEqual([text.buttons.deny, text.buttons.approve], ["Rechazar", "Aprobar"]);
});

// "Remember..." says precisely what it trusts, per kind of place (the scope of the trust key).
const SCOPES: Array<[name: string, target: Record<string, unknown>, en: string, es: string]> = [
  ["vercel team", { provider: "vercel", projectId: "prj_1", teamId: "team_1", environments: ["production"] }, "Vercel team team_1 (all its projects)", "el equipo team_1 de Vercel (todos sus proyectos)"],
  ["vercel personal", { provider: "vercel", projectId: "prj_1", environments: ["production"] }, "your personal Vercel account (all its projects)", "su cuenta personal de Vercel (todos sus proyectos)"],
  ["github", { provider: "github", repo: "Acme/web" }, "GitHub owner acme (all its repositories)", "el dueño acme de GitHub (todos sus repositorios)"],
  [
    "aws",
    { provider: "aws-ssm", region: "us-east-1", prefix: "/a/", profile: "prod", roleArn: "arn:aws:iam::123456789012:role/zks-deploy" },
    "AWS profile prod, role zks-deploy@123456789012, region us-east-1 (any name)",
    "AWS perfil prod, rol zks-deploy@123456789012, región us-east-1 (cualquier nombre)",
  ],
  ["aws default", { provider: "aws-sm", region: "us-east-1", prefix: "a/" }, "AWS profile default, no role, region us-east-1 (any name)", "AWS perfil default, sin rol, región us-east-1 (cualquier nombre)"],
  ["railway", { provider: "railway", projectId: "p1", environmentId: "e1" }, "Railway project p1", "el proyecto p1 de Railway"],
  ["supabase", { provider: "supabase", projectRef: "abcdefghijklmnopqrst" }, "Supabase project abcdefghijklmnopqrst", "el proyecto abcdefghijklmnopqrst de Supabase"],
  ["netlify", { provider: "netlify", accountId: "acme-team", context: "all" }, "Netlify account acme-team (all its sites)", "la cuenta acme-team de Netlify (todos sus sitios)"],
  ["swarm", { provider: "docker-swarm", host: "unix:///var/run/docker.sock" }, "Docker Swarm at unix:///var/run/docker.sock", "Docker Swarm en unix:///var/run/docker.sock"],
  ["compose", { provider: "compose", dir: "vault" }, "the folder ", "la carpeta "],
  ["dotenv", { provider: "dotenv", path: `.${"env.local"}` }, "the file ", "el archivo "],
  ["cpanel", { provider: "cpanel", origin: "https://cp.example.com:2083", user: "bob", path: "/home/bob/app/.env" }, "the cPanel file /home/bob/app/.env on https://cp.example.com:2083 (account bob)", "el archivo cPanel /home/bob/app/.env en https://cp.example.com:2083 (cuenta bob)"],
];

for (const lang of LANGS) {
  test(`${lang}: the "Remember..." note names what is trusted for each kind of place`, async () => {
    for (const [name, target, en, es] of SCOPES) {
      const policy = {
        version: 1,
        project: "p",
        targets: { t: target },
        variables: { K: { sensitive: true, source: { kind: "keychain", ...keychain }, targets: ["t"] } },
      };
      const h = harness({ policy, approve: false, lang, keychain: { "app/key": CANARY } });
      assert.equal((await run(["apply"], h.deps)).exitCode, 3, name);
      check(h, lang, 1);
      const note = h.human.dialogs[0]!.lines.slice(-2).join(" ");
      assert.ok(note.includes(lang === "es" ? es : en), `${name}: ${note}`);
      assert.match(note, lang === "es" ? /rotaciones y las lecturas del portapapeles siguen preguntando/ : /Rotations and clipboard reads still ask/);
      assert.match(note, /zks trust list/);
      assert.match(note, /zks trust remove <(key|clave)>/);
    }
  });
}

test("the Spanish restore and import dialogs call the log the history and a record an entry", () => {
  const dialogs = [
    messagesFor("es").importAudit({ count: 3, projects: "web", actors: "a/b", from: "x", to: "y", actions: "set", approvals: "none" }),
    messagesFor("es").restoreAudit({
      divergenceAt: { record: 2, lost: 1, total: 3 },
      compareFailed: true,
      backupOlder: true,
      backupRecords: 3,
      currentRecords: 4,
      places: ["github:acme"],
      morePlaces: 0,
      placesCount: 1,
    }),
    messagesFor("es").configChange({ kind: "unset-sheets-webhook" }),
  ];
  for (const dialog of dialogs) {
    const text = dialog.lines.join("\n");
    assert.doesNotMatch(text, /registro/i);
    assert.match(text, /historial de auditoría/);
  }
  assert.match(dialogs[1]!.lines.join("\n"), /desde la entrada 2/);
});

test("the Remember... note keeps naming each place of an ordinary two-place apply, in both languages", async () => {
  for (const lang of LANGS) {
    const policy = {
      version: 1,
      project: "p",
      targets: {
        v: { provider: "vercel", projectId: "prj_1", teamId: "team_abc123", environments: ["production"] },
        a: { provider: "aws-ssm", region: "us-east-1", prefix: "/a/", profile: "prod", roleArn: "arn:aws:iam::123456789012:role/zks-deploy" },
      },
      variables: { K: { sensitive: true, source: { kind: "keychain", ...keychain }, targets: ["v", "a"] } },
    };
    const h = harness({ policy, approve: false, lang, keychain: { "app/key": CANARY } });
    await run(["apply"], h.deps);
    const note = h.human.dialogs[0]!.lines.slice(-2).join(" ");
    assert.ok(note.includes("team_abc123") && note.includes("zks-deploy@123456789012"), note);
  }
});

test("the Remember... note names three ordinary places in full, in both languages, each line within the limit", async () => {
  const aws = { provider: "aws-ssm", region: "us-east-1", prefix: "/a/", profile: "production", roleArn: "arn:aws:iam::123456789012:role/zks-deploy" };
  const github = { provider: "github", repo: "acme-corporation/web" };
  const vercel = { provider: "vercel", projectId: "prj_1", teamId: "team_abc123", environments: ["production"] };
  for (const [lang, words] of [
    ["en", ["all its repositories", "all its projects", "any name"]],
    ["es", ["todos sus repositorios", "todos sus proyectos", "cualquier nombre"]],
  ] as const) {
    const policy = { version: 1, project: "p", targets: { aws, github, vercel }, variables: { K: { sensitive: true, source: { kind: "keychain", ...keychain }, targets: ["aws", "github", "vercel"] } } };
    const h = harness({ policy, approve: false, lang, keychain: { "app/key": CANARY } });
    await run(["apply"], h.deps);
    check(h, lang, 1);
    const note = h.human.dialogs[0]!.lines.at(-2)!;
    for (const word of words) assert.ok(note.includes(word), note);
  }
});
