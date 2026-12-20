import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { createMacDialogs, sanitizeLine } from "../src/gate/dialog.ts";
import { detectLanguage, messagesFor, parseAppleLanguages, type Lang } from "../src/gate/messages.ts";
import { fakeExec } from "./helpers.ts";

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
    assert.ok(scripts[1]!.includes(`buttons {"${buttons.deny}", "${buttons.approveOnce}", "${buttons.approveAlways}"}`));
    assert.ok(scripts[2]!.includes(`buttons {"${buttons.cancel}", "${buttons.save}"} default button "${buttons.save}" cancel button "${buttons.cancel}"`));
    for (const script of scripts.slice(0, 2)) {
      assert.ok(script.includes('say \\"hi\\" \\\\ ¿Año? ñ\nlínea dos: ¡aquí!'), script);
      assert.ok(script.includes('return "deny"'), "anything else is deny");
      assert.ok(!/return "[^"]*[^\x00-\x7f][^"]*"/.test(script), "the answer is never a non-ASCII label");
      assert.ok(script.includes("giving up after 180"));
    }
    assert.ok(scripts[1]!.includes(`if b is "${buttons.approveOnce}" then return "once"`));
    assert.ok(scripts[1]!.includes(`if b is "${buttons.approveAlways}" then return "always"`));
    assert.ok(scripts[2]!.includes("giving up after 300"));
    for (const script of scripts) {
      const result = compiles(script);
      if (result) assert.ok(result.ok, `${lang}: ${result.stderr}\n${script}`);
    }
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
    assert.equal(await createMacDialogs(answer("always\n"), "darwin", lang).approveWithTrust("t", ["a"]), "always");
    for (const stdout of [`${buttons.approveAlways}\n`, "approve\n", "timeout\n", ""]) {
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
