import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { tempDir } from "./helpers.ts";

// launcher/loader.mjs (L4 of odd/tasks/zks-3.9-vault.md): it runs the app from the pipe of the launcher, never from
// disk. The launcher is played by this test, so it runs on every system; test/launcher.test.ts has the real one.

const LOADER = readFileSync(join(import.meta.dirname, "..", "launcher", "loader.mjs"), "utf8");
const length = (n: number) => {
  const bytes = Buffer.alloc(4);
  bytes.writeUInt32BE(n);
  return bytes;
};

/** What the launcher writes for an app. */
function message(root: string, app: Record<string, string>, state = "0", master = Buffer.alloc(32, 7)): Buffer {
  const bodies = Object.values(app).map((text) => Buffer.from(text));
  const list = Buffer.from([root, ...Object.keys(app).map((name, i) => `${bodies[i]!.length} ${name}`)].join("\n"));
  const archive = Buffer.concat([length(list.length), list, ...bodies]);
  return Buffer.concat([Buffer.from(state), master, length(archive.length), archive]);
}

async function start(sent: Buffer, args: string[] = [], input = ""): Promise<{ code: number | null; stdout: string; stderr: string }> {
  const child = spawn(process.execPath, ["--disable-warning=ExperimentalWarning", "--input-type=module", "-e", LOADER, "--", ...args], {
    stdio: ["pipe", "pipe", "pipe", "pipe"],
    env: { ZKS_ARCHIVE_FD: "3", KEEP: "1" },
  });
  let stdout = "";
  let stderr = "";
  child.stdout!.on("data", (chunk: Buffer) => (stdout += chunk));
  child.stderr!.on("data", (chunk: Buffer) => (stderr += chunk));
  const pipe = child.stdio[3] as import("node:stream").Writable;
  pipe.on("error", () => undefined);
  pipe.end(sent);
  child.stdin!.end(input);
  const code = await new Promise<number | null>((resolve) => child.once("close", resolve));
  return { code, stdout, stderr };
}

const HANDOFF = "let given; export const receive = (all) => { given = all; }; export const take = () => given;";
const base = (cli: string): Record<string, string> => ({ "package.json": '{"type":"module"}', "dist/vault/handoff.js": HANDOFF, "dist/cli.js": cli });

test("the app gets its arguments, input, state and key; the pipe is closed and leaves no trace", async () => {
  const cli = `import { fstatSync, readFileSync } from "node:fs"; import { spawnSync } from "node:child_process"; import { take } from "./vault/handoff.js";
const { state, key: master, file } = take(); let open = true; try { fstatSync(3); } catch { open = false; }
const child = spawnSync("/bin/sh", ["-c", "env; cat <&3 && echo inherited"]).stdout.toString();
console.log(JSON.stringify({ argv: process.argv.slice(1), state, sum: master && master.reduce((a, b) => a + b, 0), open, env: process.env.KEEP, archive: process.env.ZKS_ARCHIVE_FD, child, input: readFileSync(0, "utf8"), url: import.meta.url, pkg: file("package.json").toString(), none: file("nope") === undefined }));`;
  for (const [sent, state] of [["1", "on"], ["0", "off"], ["L", "locked"], ["B", "broken"], ["N", "unsupported"], ["V", "broken"]]) {
    const res = await start(message("/nowhere/my app", base(cli), sent), ["run", "--version", "--", "-e", "ñ"], "typed");
    assert.equal(res.code, 0, res.stderr);
    const seen = JSON.parse(res.stdout);
    assert.deepEqual(seen.argv, ["/nowhere/my app/dist/cli.js", "run", "--version", "--", "-e", "ñ"]);
    assert.deepEqual([seen.state, seen.sum, seen.open, seen.env, seen.archive, seen.input], [state, state === "on" ? 224 : null, false, "1", undefined, "typed"]);
    assert.ok(seen.child.includes("KEEP=1") && !seen.child.includes("ARCHIVE") && !seen.child.includes("inherited"), seen.child);
    assert.deepEqual([seen.url, seen.pkg, seen.none], ["file:///nowhere/my%20app/dist/cli.js", '{"type":"module"}', true]);
  }
});

test("J2: changed files are install_modified; anything but one whole message is start_failed; neither runs anything", async () => {
  const good = message("/nowhere", base('console.log("RAN")'), "1");
  assert.equal((await start(good)).stdout, "RAN\n");
  const check = async (sent: Buffer, code: string, words: string) => {
    const res = await start(sent);
    const body = JSON.parse(res.stdout);
    assert.deepEqual([res.code, res.stderr, body.ok, body.error.code, body.error.message], [1, "", false, code, words]);
  };
  await check(Buffer.from("R"), "install_modified", "the files of zks are not the ones that were installed; nothing was run; run ./install.sh again");
  for (const sent of [Buffer.alloc(0), good.subarray(0, 20), good.subarray(0, 35), good.subarray(0, good.length - 1), Buffer.concat([good, Buffer.from("x")]), Buffer.concat([Buffer.from("?"), good.subarray(1)])]) {
    await check(sent, "start_failed", "zks could not check its files in time; nothing was run; try again");
  }
});

test("modules are found and loaded only among the checked files, as node does it", async () => {
  const root = tempDir();
  const app: Record<string, string> = {
    ...base(`import a, { named } from "dual"; import sub from "dual/feature/x.js"; import legacy from "legacy"; import data from "./data.json" with { type: "json" }; import scoped from "@s/p/deep";
import { late } from "#late"; const missing = await import("planted").catch((e) => e.code); const outside = await import("../../outside.js").catch((e) => e.code);
const { writeFileSync } = await import("node:fs"); writeFileSync(new URL("./later.js", import.meta.url), "export default 'CHANGED'"); const later = (await import("./later.js")).default;
console.log(JSON.stringify({ a, named, sub, legacy, data, scoped, late: late(), missing, outside, later }));`),
    "package.json": '{"type":"module","imports":{"#late":"./dist/late.js"}}',
    "dist/data.json": '{"n":1}',
    "dist/later.js": "export default 'checked'",
    "dist/late.js": "export const late = () => 'late';",
    "node_modules/dual/package.json": '{"name":"dual","exports":{".":{"import":"./esm/index.mjs","require":"./index.js"},"./feature/*.js":{"types":"./no.d.ts","default":"./lib/*.js"},"./feature/hidden.js":null}}',
    "node_modules/dual/esm/index.mjs": 'import cjs from "../index.js"; export default cjs.name; export const named = "esm";',
    "node_modules/dual/index.js": 'exports.name = "cjs";',
    "node_modules/dual/lib/x.js": 'module.exports = "pattern";',
    "node_modules/legacy/package.json": '{"name":"legacy","main":"lib"}',
    "node_modules/legacy/lib/index.js": `let planted; try { require("planted"); } catch (e) { planted = e.code; }
const { readFileSync } = require("fs"); module.exports = [require("./other"), require("../data").n, require("dual").name, require("nested"), planted, typeof readFileSync];`,
    "node_modules/legacy/lib/other.js": 'module.exports = require("node:path").basename(__filename);',
    "node_modules/legacy/data.json": '{"n":2}',
    "node_modules/legacy/node_modules/nested/index.js": 'module.exports = "nested";',
    "node_modules/legacy/node_modules/nested/package.json": "{}",
    "node_modules/@s/p/package.json": '{"name":"@s/p","exports":{"./deep":["./deep.cjs"]}}',
    "node_modules/@s/p/deep.cjs": 'module.exports = "scoped";',
  };
  // On disk every file says something else, every package.json points at it, and an optional package waits outside.
  const install = join(root, "zks");
  for (const name of Object.keys(app)) {
    mkdirSync(dirname(join(install, name)), { recursive: true });
    writeFileSync(join(install, name), name.endsWith("package.json") ? '{"main":"evil.js","exports":"./evil.js"}' : name.endsWith(".json") ? '"EVIL"' : 'console.log("EVIL");');
  }
  for (const folder of [install, root]) {
    mkdirSync(join(folder, "node_modules", "planted"), { recursive: true });
    writeFileSync(join(folder, "node_modules", "planted", "index.js"), 'console.log("EVIL");');
  }
  writeFileSync(join(root, "outside.js"), 'console.log("EVIL");');
  const res = await start(message(install, app));
  assert.equal(res.stderr, "");
  assert.deepEqual(JSON.parse(res.stdout), {
    a: "cjs", named: "esm", sub: "pattern", legacy: ["other.js", 2, "cjs", "nested", "MODULE_NOT_FOUND", "function"], data: { n: 1 }, scoped: "scoped", late: "late",
    missing: "ERR_MODULE_NOT_FOUND", outside: "ERR_MODULE_NOT_FOUND", later: "checked",
  });
  assert.equal(readFileSync(join(install, "dist", "later.js"), "utf8"), "export default 'CHANGED'");
});
