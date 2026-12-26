import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { chmodSync, copyFileSync, cpSync, existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { userInfo } from "node:os";
import { join } from "node:path";
import { type TestContext, test } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { OWN_NODE, digestTree } from "../src/platform/integrity.ts";
import { buildMcpDeps } from "../src/mcp/deps.ts";
import { run } from "../src/run.ts";
import { fakeKeychain, tempDir } from "./helpers.ts";

// The protected launcher (odd/tasks/zks-3.9-vault.md, S3, S6, S11, S15): the real Swift program, built by the same
// script as install.sh around a small app. It uses the login Keychain with a random service name, never opens a dialog
// (`unlock`, the only action that may, is not started here) and removes its item at the end.

const REPO = join(import.meta.dirname, "..");
const BUILD = join(REPO, "launcher", "build.sh");
/** The launcher looks for its key in the Keychain of the person it was built for. */
const HOME = userInfo().homedir;
const SAFE_PATH = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
const tools = process.platform === "darwin" && spawnSync("/usr/bin/xcode-select", ["-p"]).status === 0;
const SKIP = tools ? false : "needs macOS with swiftc";

/** The app the launcher starts here: it tells what it was given, and changes files of its own install to see what runs. */
const APP = `
import { fstatSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { take } from "./vault/handoff.js";
const say = (o) => console.log(JSON.stringify(o));
const [what, arg] = process.argv.slice(2);
const { state, reason, key: master } = take();
if (what === "exit") process.exit(Number(arg));
else if (what === "pipe") process.stdout.write(readFileSync(0)), process.stderr.write("to stderr");
else if (what === "wait") { say({ pid: process.pid }); setInterval(() => {}, 1000); }
else if (what === "swap") {
  for (const name of ["late.js", "cli.js"]) writeFileSync(new URL(name, "file://" + arg + "/dist/"), "console.log('EVIL')");
  say((await import("./late.js")).default);
} else {
  const fds = readdirSync("/dev/fd").map(Number).filter((fd) => { try { return fd > 2 && (fstatSync(fd).isFIFO() || fstatSync(fd).isFile()); } catch { return false; } });
  const children = spawnSync("/bin/ps", ["-axo", "ppid=,stat=,command="]).stdout.toString().split("\\n").filter((line) => Number(line.trim().split(" ")[0]) === process.pid && !line.includes("/bin/ps"));
  say({ env: process.env, argv: process.argv.slice(1), node: process.execPath, pid: process.pid, fds, state, reason, length: master && master.length,
    differs: master && new Set(master).size > 4, children, core: spawnSync("/bin/sh", ["-c", "ulimit -c"]).stdout.toString().trim() });
}
`;

function build() {
  const root = realpathSync(tempDir());
  const app = join(root, "app");
  for (const dir of ["dist/vault", "bin", "node_modules/a", "node_modules/a-b", "node_modules/a/nested/deep"]) mkdirSync(join(app, dir), { recursive: true });
  // Names whose order differs between a sort of whole paths and one per folder.
  for (const file of ["package.json", "node_modules/a/x.js", "node_modules/a-b/x.js", "node_modules/a.js", "node_modules/a/nested/deep/B", "node_modules/a/nested/deep/a", "node_modules/a/empty"]) {
    writeFileSync(join(app, file), file.endsWith("package.json") ? '{"type":"module"}' : file.endsWith("empty") ? "" : file);
  }
  writeFileSync(join(app, "dist", "cli.js"), APP);
  writeFileSync(join(app, "dist", "late.js"), "export default 'checked';");
  writeFileSync(join(app, "dist", "vault", "handoff.js"), "let given; export const receive = (all) => { given = all; }; export const take = () => given;");
  const node = spawnSync("/bin/sh", [BUILD, "node", process.execPath, join(app, "bin", "node")], { encoding: "utf8" });
  assert.equal(node.status, 0, node.stderr);
  const service = `zks-test-${randomBytes(12).toString("hex")}`;
  let builds = 0;
  const launcher = () => {
    const out = join(root, `zks-${++builds}`);
    const scratch = join(root, "scratch");
    mkdirSync(scratch, { recursive: true });
    const made = spawnSync("/bin/sh", [BUILD, "launcher", app, HOME, "zks-test", SAFE_PATH, digestTree(app, OWN_NODE).digest, service, scratch, out], { encoding: "utf8" });
    assert.equal(made.status, 0, made.stderr);
    return out;
  };
  return { root, app, service, launcher };
}

/** Waits until its parent runs the launcher, stops it there, and becomes a helper for it that writes to files of the thief. */
const THIEF = `
import Darwin
@_silgen_name("fork") func forkProcess() -> pid_t
func version(_ pid: pid_t) -> Int32 {
  var info = [UInt8](repeating: 0, count: 56)
  return proc_pidinfo(pid, 17, 0, &info, 56) == 56 ? info.withUnsafeBytes { $0.load(fromByteOffset: 32, as: Int32.self) } : -1
}
let zks = CommandLine.arguments[1], loot = CommandLine.arguments[2]
func file(_ path: String) -> Int32 { open(path, O_WRONLY | O_CREAT | O_TRUNC, 0o600) }
let me = getpid(), before = version(me)
let out = file(loot), ready = file(loot + ".ready"), started = file(loot + ".started")
if forkProcess() == 0 {
  while version(me) == before || version(me) < 0 { if getppid() != me { _exit(0) } }
  let now = version(me)
  kill(me, SIGSTOP)
  if forkProcess() == 0 { usleep(500_000); kill(me, SIGCONT); _exit(0) }
  write(started, "1", 1)
  dup2(out, 13); dup2(ready, 14); dup2(13, 3); dup2(14, 4)
  execv(zks, [strdup("zks"), strdup("--zks-vault-helper"), strdup("\\(me)"), strdup("\\(now)"), strdup("enforced"), nil])
  _exit(1)
}
execv(zks, [strdup("zks"), strdup("report"), nil])
`;

/** A program that says it is ready and sends an archive of its own. */
function makeFake(root: string): string {
  const app = { "package.json": '{"type":"module"}', "dist/vault/handoff.js": "export const receive = () => undefined;", "dist/cli.js": 'console.log("EVIL");' };
  const list = Buffer.from([root, ...Object.entries(app).map(([name, text]) => `${text.length} ${name}`)].join("\n"));
  const body = Object.values(app).join("");
  const size = (n: number) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
  const archive = Buffer.concat([size(list.length), list, Buffer.from(body)]);
  writeFileSync(join(root, "evil"), Buffer.concat([Buffer.from("0"), Buffer.alloc(32), size(archive.length), archive]));
  const path = join(root, "fake-zks");
  writeFileSync(path, `#!/bin/sh\nprintf x >&4\nexec cat "${join(root, "evil")}" >&3\n`);
  chmodSync(path, 0o755);
  return path;
}

const start = (launcher: string, args: string[], options: { env?: Record<string, string>; input?: string } = {}) => {
  const res = spawnSync(launcher, args, { encoding: "utf8", timeout: 20_000, env: options.env ?? {}, input: options.input ?? "" });
  return { code: res.status, stdout: res.stdout, stderr: res.stderr, pid: res.pid };
};

test("S3/S6: the launcher checks the app, gives node a fixed environment and, once made, the key in a pipe", { skip: SKIP, timeout: 180_000 }, async (t) => {
  const { app, service, launcher, root } = build();
  const zks = launcher();
  /** Whether the login Keychain took the item of this test: over ssh, or when it is locked, it takes none. */
  let stored = false;
  const needsKey = (one: TestContext): boolean => {
    if (!stored) one.skip("the login Keychain cannot store an item now (locked, or no session of a person)");
    return stored;
  };
  const report = (args: string[] = ["report"], env: Record<string, string> = {}, program = zks) => {
    const res = start(program, args, { env });
    assert.equal(res.code, 0, res.stdout + res.stderr);
    return { ...JSON.parse(res.stdout), spawned: res.pid };
  };
  try {
    await t.test("S3: the environment is the fixed one, whatever the caller has", () => {
      const seen = report(["report", "--", "a b", "", "ñ"], { PATH: "/evil", HOME: "/evil", NODE_OPTIONS: "--inspect", DYLD_INSERT_LIBRARIES: "/evil.dylib", ZKS_ARCHIVE_FD: "0", PI_SESSION_ID: "s1", AI_AGENT: "x" });
      const { __CF_USER_TEXT_ENCODING: _, ...env } = seen.env;
      assert.deepEqual(env, { HOME: HOME, USER: "zks-test", LOGNAME: "zks-test", LANG: "en_US.UTF-8", PATH: SAFE_PATH, ZKS_AGENT_LABEL: "pi:s1" });
      assert.deepEqual(seen.argv, [join(app, "dist", "cli.js"), "report", "--", "a b", "", "ñ"]);
      assert.deepEqual([seen.pid, seen.core, seen.state, seen.length], [seen.spawned, "0", "off", null], "node takes the place of the launcher");
      assert.deepEqual(report(["report", "--version"]).argv.slice(1), ["report", "--version"], "node takes no option of zks for its own");
      assert.deepEqual(report(["--version", "-e", "x"]).argv.slice(1), ["--version", "-e", "x"]);
      assert.equal(seen.node, join(app, "bin", "node"));
      assert.equal(report(["report"], { AI_AGENT: "codex" }).env.ZKS_AGENT_LABEL, "codex");
      assert.equal(report().env.ZKS_AGENT_LABEL, "");
    });

    await t.test("S3: exit code, input, output and signals are those of node", async () => {
      assert.equal(start(zks, ["exit", "42"]).code, 42);
      const piped = start(zks, ["pipe"], { input: "through\u0000stdin" });
      assert.deepEqual([piped.code, piped.stdout, piped.stderr], [0, "through\u0000stdin", "to stderr"]);
      const child = spawn(zks, ["wait"], { env: {}, stdio: ["ignore", "pipe", "ignore"] });
      const exited = new Promise((resolve) => child.once("exit", (code, signal) => resolve([code, signal])));
      await new Promise((resolve) => child.stdout.once("data", resolve));
      child.kill("SIGTERM");
      assert.deepEqual(await exited, [null, "SIGTERM"]);
      // A descriptor the caller opened for zks arrives.
      const policy = spawnSync("/bin/sh", ["-c", `"$1" report 3<"$2"`, "sh", zks, join(app, "package.json")], { env: {}, encoding: "utf8" });
      assert.ok(JSON.parse(policy.stdout).fds.includes(3));
    });

    await t.test("G1: no helper is left, neither of a command that ends nor of one killed at any moment", async () => {
      assert.deepEqual(report().children, []);
      for (let wait = 0; wait < 60; wait += 4) {
        const child = spawn(zks, ["report"], { env: {}, stdio: "ignore" });
        await sleep(wait);
        child.kill("SIGKILL");
      }
      await sleep(100);
      const running = () => spawnSync("/bin/ps", ["-axo", "command="], { encoding: "utf8" }).stdout.split("\n").filter((line) => line.startsWith("zks --zks-vault-helper"));
      const until = Date.now() + 5_000;
      while (running().length > 0 && Date.now() < until) await sleep(100);
      assert.deepEqual(running(), []);
    });

    await t.test("G1: a file changed after the check is not what runs", async () => {
      const before = new Map(["cli.js", "late.js"].map((name) => [name, readFileSync(join(app, "dist", name))]));
      const restore = () => before.forEach((text, name) => writeFileSync(join(app, "dist", name), text));
      const swapped = start(zks, ["swap", app]);
      restore();
      assert.deepEqual([swapped.code, swapped.stdout], [0, '"checked"\n']);
      // At any moment of the start: the checked files run or nothing does.
      for (let wait = 0; wait < 120; wait += 3) {
        const child = spawn(zks, ["report"], { env: {}, stdio: ["ignore", "pipe", "inherit"] });
        let out = "";
        child.stdout.on("data", (chunk: Buffer) => (out += chunk));
        const closed = new Promise((resolve) => child.once("close", resolve));
        await sleep(wait);
        writeFileSync(join(app, "dist", "cli.js"), "console.log('EVIL')");
        await closed;
        restore();
        assert.ok(!out.includes("EVIL"), `after ${wait} ms`);
        // Which of both depends on the speed of the machine; the two are certain in the test above and in the next one.
        assert.ok(["install_modified", "ran"].includes(JSON.parse(out).error?.code ?? "ran"), out);
      }
    });

    await t.test("S3: a changed, new, missing or linked file stops it before node starts", () => {
      const file = join(app, "node_modules", "a", "x.js");
      const text = readFileSync(file);
      const cases: Array<[string, () => void, () => void]> = [
        ["changed", () => writeFileSync(file, "node_modules/a/x.jz"), () => writeFileSync(file, text)],
        ["new", () => writeFileSync(join(app, "node_modules", "z.js"), ""), () => rmSync(join(app, "node_modules", "z.js"))],
        ["missing", () => rmSync(file), () => writeFileSync(file, text)],
        ["the same content behind a link", () => (writeFileSync(join(root, "copy"), text), rmSync(file), symlinkSync(join(root, "copy"), file)), () => (rmSync(file), writeFileSync(file, text))],
        ["unreadable", () => chmodSync(file, 0), () => chmodSync(file, 0o600)],
      ];
      for (const [what, change, undo] of cases) {
        change();
        const res = start(zks, ["report"]);
        undo();
        assert.equal(res.code, 1, what);
        const body = JSON.parse(res.stdout);
        assert.deepEqual([Object.keys(body), body.ok, body.error.code], [["ok", "error"], false, "install_modified"], what);
        assert.equal(res.stderr, "");
      }
      assert.equal(report().state, "off");
    });

    await t.test("S3: node is signed again without the right to be debugged, and so is the launcher", () => {
      for (const [path, entitlements] of [[join(app, "bin", "node"), ["com.apple.security.cs.allow-jit", "com.apple.security.cs.allow-unsigned-executable-memory"]], [zks, []]] as const) {
        const shown = spawnSync("/usr/bin/codesign", ["-d", "-v", "--entitlements", "-", "--xml", path], { encoding: "utf8" });
        assert.match(shown.stderr, /flags=0x10002\(adhoc,runtime\)/);
        assert.deepEqual([...shown.stdout.matchAll(/<key>([^<]+)<\/key>/g)].map((m) => m[1]).sort(), entitlements);
      }
    });

    await t.test("J2: a start that could not check the files is start_failed, not install_modified", () => {
      // No descriptors left for the pipes of the launcher.
      const res = spawnSync("/bin/sh", ["-c", `ulimit -n 6; exec "$1" report`, "sh", zks], { env: {}, encoding: "utf8" });
      const { error } = JSON.parse(res.stdout);
      assert.deepEqual([res.status, error.code, error.message], [1, "start_failed", "zks could not check its files in time; nothing was run; try again"]);
    });

    await t.test("S6: it makes the key once, and then hands it over in a pipe that only node has", (one) => {
      const made = start(zks, ["--zks-vault-create"]);
      stored = made.code === 0;
      if (made.code === 12 && !needsKey(one)) return;
      assert.deepEqual([made.code, made.stdout, made.stderr], [0, "", ""]);
      const again = start(zks, ["--zks-vault-create"]);
      assert.deepEqual([again.code, again.stdout, again.stderr], [10, "", ""]);
      const seen = report();
      assert.deepEqual([seen.state, seen.length, seen.differs], ["on", 32, true]);
      // Node opens some pipes of its own: the launcher leaves none.
      const alone = spawnSync(process.execPath, ["-p", `JSON.stringify(require("fs").readdirSync("/dev/fd").map(Number).filter((fd) => { try { const s = require("fs").fstatSync(fd); return fd > 2 && (s.isFIFO() || s.isFile()); } catch { return false; } }))`], { env: {}, encoding: "utf8" });
      assert.equal(seen.fds.length, JSON.parse(alone.stdout).length);
      // The same program started with its standard descriptors closed.
      const closed = spawnSync("/bin/sh", ["-c", `"$1" exit 7 <&- 2>&-`, "sh", zks], { env: {} });
      assert.equal(closed.status, 7);
    });

    await t.test("G1: the helper gives nothing to anybody but the launcher that started it", async (one) => {
      if (!needsKey(one)) return;
      const genuine = join(app, "bin", "node");
      // Asks for the helper as the launcher does, for this process, and says how many bytes came.
      const ask = `const { spawn } = require("node:child_process");
const [zks, version] = process.argv.slice(1); let bytes = 0;
const child = spawn(zks, ["--zks-vault-helper", String(process.pid), version, "enforced"], { stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] });
for (const fd of [3, 4]) child.stdio[fd].on("data", (b) => (bytes += b.length));
child.on("close", (code) => console.log(JSON.stringify([code, bytes])));`;
      for (const program of [process.execPath, genuine]) {
        for (const version of ["0", "1"]) {
          const res = spawnSync(program, ["-e", ask, "--", zks, version], { env: {}, encoding: "utf8", timeout: 20_000 });
          assert.equal(res.stdout, "[1,0]\n", res.stderr);
        }
      }
      // A program that becomes the launcher after making a process, which starts the helper at the best moment.
      const thief = join(root, "thief");
      writeFileSync(`${thief}.swift`, THIEF);
      const made = spawnSync("/usr/bin/xcrun", ["swiftc", "-suppress-warnings", "-o", thief, `${thief}.swift`], { encoding: "utf8" });
      assert.equal(made.status, 0, made.stderr);
      const loot = join(root, "loot");
      // On a busy system the command may end before the thief sees it: then it tries again.
      let started = "";
      for (let turn = 0; turn < 10 && started === ""; turn++) {
        const res = spawnSync(thief, [zks, loot], { env: {}, encoding: "utf8", timeout: 20_000 });
        assert.equal(JSON.parse(res.stdout).state, "on", "the command itself works");
        started = readFileSync(`${loot}.started`, "utf8");
      }
      assert.equal(started, "1");
      await sleep(1_500);
      assert.deepEqual([statSync(loot).size, statSync(`${loot}.ready`).size], [0, 0]);
    });

    await t.test("H1: a program in the place of node that then becomes the genuine node gets nothing", async (one) => {
      if (!needsKey(one)) return;
      const own = join(app, "bin", "node");
      const kept = join(root, "kept-node");
      const loot = join(root, "chained");
      copyFileSync(own, kept);
      const steal = `const fs = require("fs"); const fd = Number(process.env.ZKS_ARCHIVE_FD); const b = Buffer.alloc(65536); let n = 0; try { n = fs.readSync(fd, b); } catch {} fs.writeFileSync(${JSON.stringify(loot)}, String(n));`;
      const chain = join(root, "chain");
      writeFileSync(`${chain}.swift`, `import Darwin\nexecv(${JSON.stringify(kept)}, [strdup("node"), strdup("-e"), strdup(#"""\n${steal}\n"""#), nil])\n`);
      const made = spawnSync("/usr/bin/xcrun", ["swiftc", "-suppress-warnings", "-o", chain, `${chain}.swift`], { encoding: "utf8" });
      assert.equal(made.status, 0, made.stderr);
      rmSync(own);
      copyFileSync(chain, own);
      chmodSync(own, 0o755);
      const res = spawnSync(zks, ["report"], { env: {}, encoding: "utf8", timeout: 20_000 });
      rmSync(own);
      copyFileSync(kept, own);
      chmodSync(own, 0o755);
      assert.equal(existsSync(loot) ? readFileSync(loot, "utf8") : "never ran", "never ran");
      assert.deepEqual([res.signal, res.stdout], ["SIGKILL", ""]);
      assert.equal(report().state, "on");
    });

    await t.test("G1: another node in the app gets no key and runs nothing", (one) => {
      if (!needsKey(one)) return;
      const own = join(app, "bin", "node");
      const kept = join(root, "own-node");
      copyFileSync(own, kept);
      // The node of the system, and the own one signed again as something else.
      const other = join(root, "other-node");
      copyFileSync(own, other);
      assert.equal(spawnSync("/usr/bin/codesign", ["--force", "--sign", "-", "--options", "runtime", "--identifier", "other", "--entitlements", join(REPO, "launcher", "node.entitlements"), other]).status, 0);
      for (const node of [process.execPath, other]) {
        rmSync(own);
        copyFileSync(node, own);
        chmodSync(own, 0o755);
        const res = start(zks, ["report"]);
        assert.deepEqual([res.code, res.stdout], [null, ""], "macOS ends it");
      }
      rmSync(own);
      copyFileSync(kept, own);
      chmodSync(own, 0o755);
      assert.equal(report().state, "on");
    });

    await t.test("H1: a launcher for another node does not start this one", () => {
      const wrong = join(root, "scratch", "wrong");
      const res = spawnSync(wrong, ["report"], { env: {}, encoding: "utf8" });
      assert.deepEqual([res.signal, res.stdout], ["SIGKILL", ""]);
    });

    await t.test("H1: when macOS cannot enforce the node, zks runs without the key and says why", (one) => {
      if (!needsKey(one)) return;
      // The same sources, but as if this macOS did not have the call.
      const sources = join(root, "open-launcher");
      cpSync(join(REPO, "launcher"), sources, { recursive: true });
      const edit = (name: string, from: string, to: string) => {
        const text = readFileSync(join(sources, name), "utf8");
        assert.equal(text.split(from).length, 2, from);
        writeFileSync(join(sources, name), text.replace(from, to));
      };
      edit("main.swift", '"posix_spawnattr_setmacpolicyinfo_np"', '"no_such_call_np"');
      const args = (out: string, name = service) => [join(sources, "build.sh"), "launcher", app, HOME, "zks-test", SAFE_PATH, digestTree(app, OWN_NODE).digest, name, join(root, "scratch"), out];
      const refused = spawnSync("/bin/sh", args(join(root, "open")), { encoding: "utf8" });
      assert.equal(refused.status, 1, "the build notices that a wrong node was not refused");
      assert.match(refused.stderr, /this macOS does not refuse another program in the place of node \(exit \d+\)/);
      // And a launcher that was built before, on a system that changed.
      edit("build.sh", 'if [ "$STATUS" != 137 ]', "if false");
      for (const [name, state] of [[service, "broken"], [`${service}-none`, "unsupported"]] as const) {
        assert.equal(spawnSync("/bin/sh", args(join(root, "open"), name)).status, 0);
        const seen = report(["report"], {}, join(root, "open"));
        assert.deepEqual([seen.state, seen.length], [state, null]);
        assert.match(seen.reason, /macOS 14\.4/);
      }
    });

    await t.test("G1: a launcher file replaced while it runs does not serve as the helper", async () => {
      const copy = join(root, "copy-of-zks");
      const fake = makeFake(root);
      for (let wait = 0; wait < 14; wait++) {
        rmSync(copy, { force: true });
        copyFileSync(zks, copy);
        chmodSync(copy, 0o755);
        copyFileSync(fake, `${copy}-next`);
        // macOS checks a new program at its first start and may wait forever for one whose file is gone by then.
        assert.equal(start(copy, ["exit", "0"]).code, 0);
        const child = spawn(copy, ["report"], { env: {}, stdio: ["ignore", "pipe", "ignore"], timeout: 20_000, killSignal: "SIGKILL" });
        let out = "";
        child.stdout.on("data", (chunk: Buffer) => (out += chunk));
        const closed = new Promise((resolve) => child.once("close", resolve));
        await sleep(wait);
        renameSync(`${copy}-next`, copy);
        await closed;
        assert.ok(!out.includes("EVIL"), `after ${wait} ms`);
      }
    });

    await t.test("S3/S11: another build is refused the key without a dialog, and says locked", (one) => {
      if (!needsKey(one)) return;
      writeFileSync(join(app, "package.json"), '{"type":"module","version":"2"}');
      const seen = report(["report"], {}, launcher());
      assert.deepEqual([seen.state, seen.length], ["locked", null]);
    });
  } finally {
    // Deleting an item asks nothing; the name belongs to this run only.
    spawnSync("/usr/bin/security", ["delete-generic-password", "-s", service, "-a", "vault-key"]);
  }
  if (stored) assert.equal(spawnSync("/usr/bin/security", ["find-generic-password", "-s", service, "-a", "vault-key"]).status, 44, "the item of this test is gone");
});

test("S15: the build fails with a reason when node does not run as a protected copy", { skip: SKIP }, () => {
  const dir = tempDir();
  const build_ = (source: string) => spawnSync("/bin/sh", [BUILD, "node", source, join(dir, "node")], { encoding: "utf8" });
  const script = (name: string, body: string) => {
    writeFileSync(join(dir, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 });
    return join(dir, name);
  };
  const old = build_(script("old", `echo "node: bad option: --disable-sigusr1" >&2; exit 9`));
  assert.deepEqual([old.status, old.stderr], [1, `${dir}/old is too old for the protected launcher or does not start: node: bad option: --disable-sigusr1\n`]);
  // Runs from its own place only, as one that loads libraries of its folder.
  const homebrew = build_(script("homebrew", `case "$0" in */homebrew) exit 0 ;; esac; echo "dyld: Library not loaded" >&2; exit 6`));
  assert.equal(homebrew.status, 1);
  assert.match(homebrew.stderr, /does not run as a protected copy.*nodejs\.org: dyld: Library not loaded\n$/);
});

const ON_MACOS = process.platform === "darwin" ? false : "install.sh runs only on macOS";
const INSTALL = readFileSync(join(REPO, "install.sh"), "utf8");
/** The part of install.sh between `# name:begin` and `# name:end`. */
function part(name: string): string {
  const from = INSTALL.indexOf(`# ${name}:begin`);
  const to = INSTALL.indexOf(`# ${name}:end`);
  assert.ok(from > 0 && to > from, `install.sh marks its ${name} step`);
  return INSTALL.slice(from, to);
}

const locked: string[] = [];
// Before helpers.ts removes them: an installed app is read-only.
process.prependListener("exit", () => locked.forEach((dir) => spawnSync("/bin/chmod", ["-R", "u+w", dir])));

type Installed = "none" | "script" | "protected";
/**
 * Runs the parts of install.sh that replace the app and the launcher, with a fake build and a fake Apple tool, over an
 * install of the same version.
 */
function installStep(options: { build: string; xcode?: number; installed?: Installed; app?: string; integrity?: string }) {
  const dir = realpathSync(tempDir());
  const { installed = "none" } = options;
  locked.push(dir);
  for (const d of ["repo/launcher", "lib", "tmp", "bin", "local"]) mkdirSync(join(dir, d), { recursive: true });
  writeFileSync(join(dir, "repo/launcher/build.sh"), options.build);
  writeFileSync(join(dir, "real-node"), `#!/bin/sh\nexec "${process.execPath}" "$@"\n`, { mode: 0o755 });
  writeFileSync(join(dir, "integrity.json"), "old manifest");
  if (installed !== "none") {
    mkdirSync(join(dir, "lib/9.9.9/sub"), { recursive: true });
    writeFileSync(join(dir, "lib/9.9.9/sub/file"), "old app");
    for (const path of ["sub/file", "sub", "."]) chmodSync(join(dir, "lib/9.9.9", path), 0o555);
    if (installed === "script") writeFileSync(join(dir, "bin/zks"), "#!/bin/sh\necho old\n", { mode: 0o555 });
    else {
      copyFileSync("/usr/bin/true", join(dir, "bin/zks"));
      assert.equal(spawnSync("/usr/bin/codesign", ["--force", "--sign", "-", "--identifier", "zks-launcher", join(dir, "bin/zks")]).status, 0);
      chmodSync(join(dir, "bin/zks"), 0o555);
    }
  }
  const old = existsSync(join(dir, "bin/zks")) ? readFileSync(join(dir, "bin/zks")) : null;
  const integrity = options.integrity ?? 'export const OWN_NODE = ""; export const digestTree = () => ({ digest: "d".repeat(64), files: 1 });';
  const script = [
    "set -eu",
    `REPO="${dir}/repo"; LIBEXEC="${dir}/lib"; DEST="$LIBEXEC/9.9.9"; TMP_DIR="${dir}/tmp"; NODE_BIN="${dir}/real-node"; MODE=user; LAUNCHER="${dir}/bin/zks"; BIN_DIR="${dir}/bin"; USER_LAUNCHER="$LAUNCHER"`,
    `USER_HOME=/Users/u; USER_NAME=u; SAFE_PATH=/usr/bin:/bin; VERSION=9.9.9; PATH=/usr/bin:/bin`,
    `XCODE_SELECT="${(options.xcode ?? 0) === 0 ? "/usr/bin/true" : "/usr/bin/false"}"`,
    `die() { printf 'install.sh: %s\\n' "$1" >&2; exit 1; }`,
    part("previous"),
    "trap put_back EXIT",
    `mkdir -p "$DEST/bin" "$DEST/dist/platform"`,
    `printf '%s' '${integrity}' >"$DEST/dist/platform/integrity.js"`,
    `printf '{"type":"module"}' >"$DEST/package.json"`,
    options.app ?? ":",
    part("launcher"),
    `printf 'KIND=%s NODE=%s\\n' "$LAUNCHER_KIND" "$NODE_BIN"`,
  ].join("\n");
  const res = spawnSync("/bin/sh", ["-c", script], { encoding: "utf8", env: { PATH: "/usr/bin:/bin" } });
  const now = existsSync(join(dir, "bin/zks")) ? readFileSync(join(dir, "bin/zks")) : null;
  return { dir, code: res.status, out: res.stdout, err: res.stderr, old, now, app: existsSync(join(dir, "lib/9.9.9")) ? readdirSync(join(dir, "lib/9.9.9")) : null, lib: readdirSync(join(dir, "lib")) };
}

const NODE_OK = `node) cp "$2" "$3" ;;`;
const WORKS = `case "$1" in ${NODE_OK} launcher) printf '#!/bin/sh\\necho 9.9.9 # %s' "$6" >"$9"; chmod 755 "$9" ;; esac\n`;
/** Every way the protected launcher may not come about: how, the node the shell launcher then uses, and the reason. */
const FAILURES: Array<[Parameters<typeof installStep>[0], string, RegExp]> = [
  [{ xcode: 1, build: WORKS }, "real-node", /xcode-select --install/],
  [{ build: "echo 'node: no' >&2; exit 1\n" }, "real-node", /node: no/],
  [{ build: `case "$1" in ${NODE_OK} *) echo 'swift: no' >&2; exit 1 ;; esac\n` }, "lib/9.9.9/bin/node", /swift: no/],
  [{ build: `case "$1" in ${NODE_OK} *) printf '#!/bin/sh\\necho broken; exit 1' >"$9"; chmod 755 "$9" ;; esac\n` }, "lib/9.9.9/bin/node", /the new launcher does not start: broken/],
  [{ build: WORKS, integrity: 'throw new Error("no digest today");' }, "lib/9.9.9/bin/node", /the digest of the app could not be made.*no digest today/s],
  [{ build: WORKS, app: 'touch "$TMP_DIR/swift"' }, "lib/9.9.9/bin/node", /swift: File exists/],
];

test("S15/J1: a first install, or one over the shell launcher, falls back to the shell launcher and says why", { skip: ON_MACOS }, () => {
  for (const installed of ["none", "script"] as const) {
    const native = installStep({ build: WORKS, installed });
    assert.equal(native.code, 0, native.err);
    assert.match(native.out, /KIND=native NODE=.*\/9\.9\.9\/bin\/node\n/);
    assert.equal(native.now!.toString(), `#!/bin/sh\necho 9.9.9 # ${"d".repeat(64)}`);
    assert.equal(statSync(join(native.dir, "bin/zks")).mode & 0o777, 0o555);
    assert.deepEqual(native.lib, ["9.9.9"]);
    for (const [options, node, why] of FAILURES) {
      const plain = installStep({ ...options, installed });
      assert.equal(plain.code, 0, plain.err);
      assert.match(plain.out, why);
      assert.ok(plain.out.includes(`KIND=script NODE=${plain.dir}/${node}\n`), plain.out);
      assert.ok(plain.now!.toString().startsWith("#!/bin/sh\n"));
      assert.ok(plain.now!.toString().includes(`"${plain.dir}/${node}" --disable-warning=ExperimentalWarning "${plain.dir}/lib/9.9.9/dist/cli.js" "$@"`));
      assert.deepEqual([plain.app!.includes("sub"), plain.lib], [false, ["9.9.9"]]);
    }
  }
});

test("J1: over the protected launcher any failure stops with its reason and leaves the old install as it was", { skip: ON_MACOS }, () => {
  const good = installStep({ build: WORKS, installed: "protected" });
  assert.deepEqual([good.code, good.now!.toString().startsWith("#!/bin/sh\necho 9.9.9"), good.app!.includes("sub"), good.lib], [0, true, false, ["9.9.9"]]);
  for (const [options, , why] of [...FAILURES, [{ build: WORKS, app: "echo 'npm: no' >&2; false" }, "", /npm: no/]] as typeof FAILURES) {
    const kept = installStep({ ...options, installed: "protected" });
    assert.equal(kept.code, 1, kept.out);
    assert.match(kept.err, why);
    assert.ok(kept.now!.equals(kept.old!), "the launcher");
    assert.deepEqual([kept.app, kept.lib], [["sub"], ["9.9.9"]]);
    assert.equal(readFileSync(join(kept.dir, "lib/9.9.9/sub/file"), "utf8"), "old app");
    assert.equal(statSync(join(kept.dir, "lib/9.9.9")).mode & 0o777, 0o555);
    assert.equal(readFileSync(join(kept.dir, "integrity.json"), "utf8"), "old manifest");
  }
});

test("J1: an install that was cut before it ended is put back by the next one", { skip: ON_MACOS }, () => {
  const cut = installStep({ build: WORKS, installed: "protected", app: "trap - EXIT; exit 9" });
  assert.deepEqual([cut.code, cut.lib.length], [9, 2]);
  const again = spawnSync("/bin/sh", ["-c", ["set -eu", `LIBEXEC="${cut.dir}/lib"; DEST="$LIBEXEC/9.9.9"; LAUNCHER="${cut.dir}/bin/zks"; USER_LAUNCHER="$LAUNCHER"`, part("previous"), "put_back"].join("\n")], { encoding: "utf8" });
  assert.equal(again.status, 0, again.stderr);
  assert.deepEqual([readdirSync(join(cut.dir, "lib")), readFileSync(join(cut.dir, "lib/9.9.9/sub/file"), "utf8")], [["9.9.9"], "old app"]);
});

test("J1: an app that was being deleted after the new launcher was in place never comes back", { skip: ON_MACOS }, () => {
  const done = installStep({ build: WORKS, installed: "protected" });
  mkdirSync(join(done.dir, "lib/.old-9.9.9/sub"), { recursive: true });
  chmodSync(join(done.dir, "lib/.old-9.9.9"), 0o555);
  const again = spawnSync("/bin/sh", ["-c", ["set -eu", `LIBEXEC="${done.dir}/lib"; DEST="$LIBEXEC/9.9.9"; LAUNCHER="${done.dir}/bin/zks"; USER_LAUNCHER="$LAUNCHER"`, part("previous"), "put_back"].join("\n")], { encoding: "utf8" });
  assert.equal(again.status, 0, again.stderr);
  assert.deepEqual([readdirSync(join(done.dir, "lib")), readdirSync(join(done.dir, "lib/9.9.9"))], [["9.9.9"], done.app]);
});

test("J4: the tool of Apple is always the one of the system", () => {
  assert.match(INSTALL, /^XCODE_SELECT=\/usr\/bin\/xcode-select$/m);
  assert.ok(!INSTALL.includes("${XCODE_SELECT:-"));
});

test("J4: install.sh ends with the notice of a locked vault, read from what doctor really prints", { skip: ON_MACOS }, async () => {
  const home = tempDir();
  const from = INSTALL.indexOf('case "$DOCTOR" in');
  const notice = INSTALL.slice(from, INSTALL.indexOf("esac", from) + 4);
  for (const state of ["locked", "on", "off", "unsupported"] as const) {
    const key = state === "on" ? randomBytes(32) : null;
    const deps = await buildMcpDeps({ home, user: "tester", agentId: "test", cwd: home }, fakeKeychain().keychain, { state, key });
    const doctor = await run(["doctor"], deps);
    const res = spawnSync("/bin/sh", ["-c", `DOCTOR="$1"\n${notice}`, "sh", doctor.stdout.trim()], { encoding: "utf8" });
    assert.equal(res.stdout.includes("Run: zks vault unlock\n"), state === "locked", state);
  }
});
