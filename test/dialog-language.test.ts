import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { createMacDialogs, sanitizeLine } from "../src/gate/dialog.ts";
import { UNKNOWN_PLACE, detectLanguage, memoizedLanguage, messagesFor, parseAppleLanguages, type Lang } from "../src/gate/messages.ts";
import { run } from "../src/run.ts";
import { fakeExec, harness } from "./helpers.ts";

// Language of the dialogs (the Mac's), the safe text they may carry and the AppleScript they run.

const defaultsOutput = (...languages: string[]) => `(\n${languages.map((l) => `    "${l}"`).join(",\n")}\n)\n`;

test("language: the first preferred language decides; Spanish in any region, otherwise English", () => {
  for (const l of ["es", "es-AR", "es-419", "es_MX", "ES-es"]) assert.equal(parseAppleLanguages(defaultsOutput(l, "en-US")), "es", l);
  for (const first of ["en-US", "en-AR", "pt-BR", "fr-FR", "est-EE", "zh-Hans-CN"]) assert.equal(parseAppleLanguages(defaultsOutput(first, "es-AR")), "en", first);
  for (const text of ["", "()", "garbage", "(\n)\n"]) assert.equal(parseAppleLanguages(text), "en", JSON.stringify(text));
});

test("language: detection reads AppleLanguages through /usr/bin/defaults; every failure means English", async () => {
  const spanish = fakeExec(() => ({ stdout: Buffer.from(defaultsOutput("es-AR", "en-AR")) }));
  assert.equal(await detectLanguage(spanish.exec), "es");
  assert.equal(spanish.calls[0]!.command, "/usr/bin/defaults");
  assert.deepEqual(spanish.calls[0]!.args, ["read", "-g", "AppleLanguages"]);

  assert.equal(await detectLanguage(fakeExec(() => ({ stdout: Buffer.from(defaultsOutput("en-US")) })).exec), "en");
  assert.equal(await detectLanguage(fakeExec(() => ({ code: 1, stdout: Buffer.from(defaultsOutput("es")) })).exec), "en");
  assert.equal(
    await detectLanguage(async () => {
      throw new Error("spawn failed");
    }),
    "en",
  );
});

test("sanitize: letters with accents, ñ, ¿ and ¡ stay; control, bidi, zero-width and look-alike characters become ?", () => {
  assert.equal(sanitizeLine("¿Aprobar siempre aquí? ¡Sí! Año Ñandú über çà"), "¿Aprobar siempre aquí? ¡Sí! Año Ñandú über çà");
  assert.equal(sanitizeLine("é"), "é", "a decomposed accent is composed first");
  assert.equal(sanitizeLine("a\nb\tc\rd\u0000e\u001bf\u007fg"), "a?b?c?d?e?f?g");
  assert.equal(sanitizeLine("x‮y⁦z⁩‎‏"), "x?y?z???");
  assert.equal(sanitizeLine("a​b‌c‍d﻿e⁠f"), "a?b?c?d?e?f");
  assert.equal(sanitizeLine("a b c d　e­f"), "a?b?c?d?e?f");
  assert.equal(sanitizeLine("pаypal"), "p?ypal", "a Cyrillic а is not shown as a Latin a");
  assert.equal(sanitizeLine("α中\u{1f600}"), "????");
  assert.equal(sanitizeLine("×÷©"), "???", "symbols outside the letters are not shown");
  assert.equal(sanitizeLine("ã ç œ ß"), "ã ç œ ß", "Latin-1 letters and Œ œ stay");
  assert.equal(sanitizeLine("ł ő ș ı ń ž"), "? ? ? ? ? ?", "letters outside Latin-1 (Polish, Hungarian, Romanian, Czech) are shown as ? on purpose");
});

/** Compiles `script` with the real AppleScript compiler (no dialog is shown); null where it does not exist. */
function compiles(script: string): { ok: boolean; stderr: string } | null {
  if (process.platform !== "darwin" || !existsSync("/usr/bin/osacompile")) return null;
  const dir = mkdtempSync(join(tmpdir(), "zks-osa-"));
  try {
    writeFileSync(join(dir, "dialog.applescript"), script);
    const res = spawnSync("/usr/bin/osacompile", ["-o", join(dir, "dialog.scpt"), join(dir, "dialog.applescript")], { encoding: "utf8" });
    return { ok: res.status === 0, stderr: res.stderr };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

for (const lang of ["en", "es"] as Lang[]) {
  test(`${lang}: the osascript scripts compile and answer with ASCII tokens, whatever the labels`, async () => {
    const scripts: string[] = [];
    const exec = fakeExec((call) => {
      scripts.push(call.input);
      return { stdout: Buffer.from("deny\n") };
    });
    const human = createMacDialogs(exec.exec, "darwin", lang);
    const awkward = ['say "hi" \\ ¿Año? ñ', "línea dos: ¡aquí!"];
    await human.approve('título "con comillas" \\ y acentos: áéíóúñ', awkward);
    await human.approveWithTrust("título", awkward);
    await human.promptSecret("título ñ", 'Escriba el valor de "A". ¿Listo?');
    assert.equal(scripts.length, 3);
    const buttons = messagesFor(lang).buttons;
    assert.ok(scripts[0]!.includes(`buttons {"${buttons.deny}", "${buttons.approve}"} default button "${buttons.deny}" cancel button "${buttons.deny}"`));
    assert.ok(scripts[1]!.includes(`buttons {"${buttons.deny}", "${buttons.approveOnce}", "${buttons.remember}"}`));
    assert.ok(scripts[2]!.includes(`buttons {"${buttons.cancel}", "${buttons.save}"} default button "${buttons.save}" cancel button "${buttons.cancel}"`));
    for (const script of scripts.slice(0, 2)) {
      assert.ok(script.includes('say \\"hi\\" \\\\ ¿Año? ñ\nlínea dos: ¡aquí!'), script);
      assert.ok(script.includes('return "deny"'), "anything else is deny");
      assert.ok(!/return "[^"]*[^\x00-\x7f][^"]*"/.test(script), "the answer is never a non-ASCII label");
      assert.ok(script.includes("giving up after 180"));
    }
    assert.ok(scripts[1]!.includes(`if b is "${buttons.approveOnce}" then return "once"`));
    assert.ok(scripts[1]!.includes(`if b is "${buttons.remember}" then return "remember"`));
    assert.ok(scripts[2]!.includes("giving up after 300"));
    for (const script of scripts) {
      const result = compiles(script);
      if (result) assert.ok(result.ok, `${lang}: ${result.stderr}\n${script}`);
    }
  });
}

for (const [lang, labels] of [
  ["en", ["15 minutes", "1 hour", "8 hours", "Always"]],
  ["es", ["15 minutos", "1 hora", "8 horas", "Siempre"]],
] as const) {
  test(`${lang}: the list Remember... opens compiles and maps each label to its token`, async () => {
    const scripts: string[] = [];
    const exec = fakeExec((call) => ({ stdout: Buffer.from(scripts.push(call.input) === 1 ? "remember\n" : "deny\n") }));
    await createMacDialogs(exec.exec, "darwin", lang).approveWithTrust('título "x"', ["a"]);
    const list = scripts[1]!;
    for (const [i, token] of ["15m", "1h", "8h", "always"].entries()) assert.ok(list.includes(`if c is "${labels[i]}" then return "${token}"`), list);
    const result = compiles(list);
    if (result) assert.ok(result.ok, `${result.stderr}\n${list}`);
  });

  test(`${lang}: the list for a command offers only 15 minutes and 1 hour, compiles and denies any other answer`, async () => {
    const asked = async (token: string) => {
      const scripts: string[] = [];
      const exec = fakeExec((call) => ({ stdout: Buffer.from(scripts.push(call.input) === 1 ? "remember\n" : `${token}\n`) }));
      return { decision: await createMacDialogs(exec.exec, "darwin", lang).approveWithTrust('título "x"', ["a"], "command"), list: scripts[1]! };
    };
    for (const token of ["15m", "1h"]) assert.equal((await asked(token)).decision, token);
    for (const token of ["8h", "always", "deny", "once", ""]) assert.equal((await asked(token)).decision, "deny", token);
    const { list } = await asked("deny");
    assert.ok(list.includes(`choose from list {"${labels[0]}", "${labels[1]}"} with title`), list);
    assert.ok(list.includes(`default items {"${labels[0]}"}`), list);
    assert.match(list, lang === "es" ? /with prompt "¿Durante cuánto tiempo dejar de preguntar por este comando exacto\?/ : /with prompt "Stop asking for this exact command for how long\?/);
    const result = compiles(list);
    if (result) assert.ok(result.ok, `${result.stderr}\n${list}`);
  });
}

test("a dialog answers by its token; a label, a timeout or any failure is a denial", async () => {
  const answer = (stdout: string, code = 0) => fakeExec(() => ({ code, stdout: Buffer.from(stdout) })).exec;
  for (const lang of ["en", "es"] as Lang[]) {
    const { buttons } = messagesFor(lang);
    assert.equal(await createMacDialogs(answer("approve\n"), "darwin", lang).approve("t", ["a"]), true);
    for (const stdout of [`${buttons.approve}\n`, "timeout\n", "deny\n", "once\n", ""]) {
      assert.equal(await createMacDialogs(answer(stdout), "darwin", lang).approve("t", ["a"]), false, stdout);
    }
    assert.equal(await createMacDialogs(answer("once\n"), "darwin", lang).approveWithTrust("t", ["a"]), "once");
    for (const stdout of [`${buttons.remember}\n`, "always\n", "approve\n", "timeout\n", ""]) {
      assert.equal(await createMacDialogs(answer(stdout), "darwin", lang).approveWithTrust("t", ["a"]), "deny", stdout);
    }
  }
});

test("a typed secret keeps its non-ASCII characters; Cancel and a timeout store nothing", async () => {
  const typed = createMacDialogs(fakeExec(() => ({ stdout: Buffer.from("clave-ñandú\n", "utf8") })).exec, "darwin", "es");
  const value = await typed.promptSecret("t", "m");
  assert.equal(value?.reveal(), "clave-ñandú");
  value?.dispose();
  assert.equal(await createMacDialogs(fakeExec(() => ({ code: 1 })).exec, "darwin", "es").promptSecret("t", "m"), null);
});

test("language: `defaults` runs only when a dialog is about to be shown, once per process", async () => {
  const defaults = fakeExec(() => ({ stdout: Buffer.from(defaultsOutput("es-AR")) }));
  const lang = memoizedLanguage(defaults.exec);
  const variables = { TYPED: { sensitive: true, source: { kind: "prompt" }, targets: ["gh"] } };
  const policy = { version: 1, project: "p", targets: { gh: { provider: "github", repo: "acme/web" } }, variables };
  const h = harness({ policy, lang: undefined, prompt: null, decision: "once" });
  h.deps.lang = lang;
  for (const argv of [["plan"], ["validate"], ["doctor"], ["audit", "list"], ["trust", "list"], ["config", "show"], ["version"]]) {
    await run(argv, h.deps);
    assert.equal(defaults.calls.length, 0, `${argv.join(" ")} must not look up the language`);
  }
  const human = createMacDialogs(defaults.exec, "darwin", lang);
  assert.equal(defaults.calls.length, 0, "building the dialogs does not either");
  await run(["apply"], h.deps);
  assert.equal(h.human.dialogs.length, 2, "the apply dialog and the hidden prompt");
  assert.equal(defaults.calls.length, 1, "found once for every dialog of the process");
  assert.equal(defaults.calls[0]!.command, "/usr/bin/defaults");
  assert.match(h.human.dialogs[0]!.title, /aprobar/, "in Spanish");
  assert.equal(await human.approve("t", ["a"]), false);
  assert.equal(defaults.calls.filter((c) => c.command === "/usr/bin/defaults").length, 1, "never looked up twice");
});

test("language: neither a sweep without --all nor an apply to trusted places looks it up; --all does", async () => {
  const defaults = fakeExec(() => ({ stdout: Buffer.from(defaultsOutput("es")) }));
  const sweepable = {
    DATABASE_URL: {
      sensitive: true,
      source: { kind: "db-credential", database: "app", host: "db.example.com", username: "postgres", admin: { service: "db-admin", account: "app" } },
      targets: ["gh"],
    },
  };
  const policy = { version: 1, project: "p", targets: { gh: { provider: "github", repo: "acme/web" } }, variables: sweepable };
  const h = harness({ policy, keychain: { "db-admin/app": "pw" }, approve: false });
  h.deps.lang = memoizedLanguage(defaults.exec);
  h.deps.dbConnect = async () => ({ query: async () => [], end: async () => undefined });
  assert.equal((await run(["db-credential", "sweep", "DATABASE_URL"], h.deps)).exitCode, 0);
  assert.equal(defaults.calls.length, 0, "a sweep that asks nothing needs no language");
  assert.equal((await run(["db-credential", "sweep", "DATABASE_URL", "--all"], h.deps)).exitCode, 3);
  assert.equal(defaults.calls.length, 1, "--all asks, so it looks the language up");
  assert.match(h.human.dialogs[0]!.title, /aprobar/);

  const trusted = harness({
    policy: { version: 1, project: "p", targets: { gh: { provider: "github", repo: "acme/web" } }, variables: { LEVEL: { sensitive: false, value: "info", targets: ["gh"] } } },
    decision: "always",
  });
  assert.equal((await run(["apply"], trusted.deps)).exitCode, 0, "first apply asks and trusts the owner");
  const later = fakeExec(() => ({ stdout: Buffer.from(defaultsOutput("es")) }));
  trusted.deps.lang = memoizedLanguage(later.exec);
  const asked = trusted.human.dialogs.length;
  assert.equal((await run(["apply"], trusted.deps)).exitCode, 0);
  assert.equal(trusted.human.dialogs.length, asked, "no dialog for trusted places");
  assert.equal(later.calls.length, 0, "no dialog, so no language lookup");
});

/** osacompile + osadecompile of `script` (no dialog is shown); null where the tools do not exist. */
function decompiled(script: string): string | null {
  if (process.platform !== "darwin" || !existsSync("/usr/bin/osacompile") || !existsSync("/usr/bin/osadecompile")) return null;
  const dir = mkdtempSync(join(tmpdir(), "zks-osa-"));
  try {
    writeFileSync(join(dir, "dialog.applescript"), script);
    const compiled = spawnSync("/usr/bin/osacompile", ["-o", join(dir, "dialog.scpt"), join(dir, "dialog.applescript")], { encoding: "utf8" });
    assert.equal(compiled.status, 0, `${compiled.stderr}\n${script}`);
    const out = spawnSync("/usr/bin/osadecompile", [join(dir, "dialog.scpt")], { encoding: "utf8" });
    assert.equal(out.status, 0, out.stderr);
    return out.stdout;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const PAYLOADS = [
  'plain', '"', '\\', '\\"', '"\\', 'say "hi"', '" & (do shell script "id") & "', '"\nend tell\ndo shell script "id"\n"',
  '\\" & quit & "', "it's", "line one\nline two", "cr\rcr", "tab\tstop", "\u2028\u2029", "\u202e rtl \u2066x\u2069", "\u200b\ufeff",
  "-- comment", "(* comment *)", "\u00ab\u00bb \u00ac continued", "\u00bfA\u00f1o? \u00a1S\u00ed!", "\u0000nul", "\u001b[31mred", "\u0430\u0440\u0440",
  "a".repeat(2000), 'end tell', "tell application \"Finder\" to quit", "return \"deny\"", "on error", "} default button {", '", "Aprobar"', "set r to 1", "\\\\\\", "`id`",
];

/** Every string literal emptied: what is left is the statements of the script, which no payload may change. */
const skeleton = (text: string): string => text.replace(/"(?:[^"\\]|\\[\s\S])*"/g, '""');

for (const lang of ["en", "es"] as Lang[]) {
  test(`${lang}: ${PAYLOADS.length} hostile payloads in the title, the lines and the prompt only ever change string literals`, async () => {
    if (decompiled("return 1") === null) return;
    const scriptsFor = async (title: string, line: string) => {
      const scripts: string[] = [];
      const human = createMacDialogs(fakeExec((call) => (scripts.push(call.input), { stdout: Buffer.from("deny\n") })).exec, "darwin", lang);
      await human.approve(title, [line, `second ${line}`]);
      await human.approveWithTrust(title, [line]);
      await human.promptSecret(title, line);
      return scripts;
    };
    const benign = (await scriptsFor("t", "x")).map((script) => skeleton(decompiled(script)!));
    for (const payload of PAYLOADS) {
      const scripts = await scriptsFor(payload, payload);
      assert.equal(scripts.length, 3);
      scripts.forEach((script, i) => assert.equal(skeleton(decompiled(script)!), benign[i], `${JSON.stringify(payload)} changed the script`));
    }
  });
}

test("an item with no recorded capture is shown as an unknown place, in both languages", () => {
  assert.equal(UNKNOWN_PLACE, "unknown");
  for (const [lang, text] of [["en", "an unknown place"], ["es", "un lugar desconocido"]] as const) {
    const fill = messagesFor(lang).fillStored({ store: "a/b", origin: "https://x.example", from: UNKNOWN_PLACE, changed: false });
    const login = messagesFor(lang).login({ origin: "https://x.example", url: "https://x.example/l", user: "u", item: "a/b", from: UNKNOWN_PLACE, changed: true, browser: { isolated: false, space: "4", page: "p1" }, rememberable: false, others: [] });
    assert.ok(fill.lines.join("\n").includes(text) && login.lines.join("\n").includes(text), lang);
  }
});

test("the README quotes the real run dialog", () => {
  const line = messagesFor("en").run({ project: "p", command: "/bin/x", args: "", dir: "/", variables: [], rememberable: true }).lines.at(-1)!;
  assert.ok(readFileSync(new URL("../README.md", import.meta.url), "utf8").includes(line), line);
});
