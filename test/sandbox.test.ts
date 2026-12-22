import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { copyFileSync, existsSync, linkSync, mkdirSync, readFileSync, readdirSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { test } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { createExec } from "../src/platform/exec.ts";
import { SANDBOX_EXEC, sandboxProfile } from "../src/platform/sandbox.ts";
import { tempDir } from "./helpers.ts";

// C1: the profile of the build of `zks deploy`, with the real sandbox-exec and fake data in the temp folder.

const SKIP = process.platform === "darwin" ? false : "sandbox-exec is part of macOS";
const FAKE = "fake-protected-content";

/** A fake home whose name has a quote, a space and a backslash; `inside` runs a shell script under the profile. */
function setup() {
  const root = tempDir();
  const home = join(root, `ho "me\\ ñ`);
  const temp = join(root, "tmp");
  for (const dir of [".config/zks", ".local/state/zks", ".local/libexec/zks", "Library/Keychains", "Library/LaunchAgents", "repo/.git", "tools"]) {
    mkdirSync(join(home, dir), { recursive: true });
    writeFileSync(join(home, dir, "f"), FAKE);
  }
  mkdirSync(join(temp, "zks-deploy-1"), { recursive: true });
  writeFileSync(join(temp, "zks-deploy-1", "f"), FAKE);
  const work = join(home, "repo", "work");
  mkdirSync(work);
  const profile = sandboxProfile({
    hidden: [".config/zks", ".local/state/zks", ".local/libexec/zks", "Library/Keychains"].map((dir) => join(home, dir)),
    hiddenPrefix: join(temp, "zks-deploy-"),
    readOnly: ["Library/LaunchAgents", "repo/.git", "tools"].map((dir) => join(home, dir)),
  });
  const inside = (script: string, ...args: string[]) => {
    const res = spawnSync(SANDBOX_EXEC, ["-p", profile, "/bin/sh", "-c", script, "sh", ...args], { cwd: work, encoding: "utf8", timeout: 60_000 });
    return { code: res.status, out: `${res.stdout}${res.stderr}` };
  };
  return { root, home, temp, work, profile, inside };
}

test("C1: a confined process cannot read, list or write the zks folders, the Keychain files or a token folder", { skip: SKIP }, () => {
  const s = setup();
  for (const dir of [".config/zks", ".local/state/zks", ".local/libexec/zks", "Library/Keychains"].map((d) => join(s.home, d)).concat(join(s.temp, "zks-deploy-1"))) {
    for (const script of ['cat "$1/f"', 'ls "$1"', 'stat "$1/f"', 'echo x > "$1/f"', 'echo x > "$1/new"', 'rm "$1/f"', 'mv "$1" moved', 'cat "/System/Volumes/Data$1/f"', 'cat "$(echo "$1" | tr a-z A-Z)/f"']) {
      const res = s.inside(script, realpathSync(dir));
      assert.notEqual(res.code, 0, `${script} ${dir}: ${res.out}`);
      assert.equal(res.out.includes(FAKE), false, script);
    }
    assert.deepEqual([readdirSync(dir), readFileSync(join(dir, "f"), "utf8")], [["f"], FAKE], dir);
  }
  // A token folder made after the build started, as the one of the upload is.
  mkdirSync(join(s.temp, "zks-deploy-2"));
  writeFileSync(join(s.temp, "zks-deploy-2", "f"), FAKE);
  assert.notEqual(s.inside('cat "$1"', join(s.temp, "zks-deploy-2", "f")).code, 0);
});

test("C1: links, and moving or cloning a folder above, do not reach a protected file", { skip: SKIP }, () => {
  const s = setup();
  const file = join(s.home, ".config", "zks", "f");
  // Perl calls clonefileat, which copies a whole folder without opening what is in it.
  const clone = `/usr/bin/perl -e 'exit(syscall(462, -2, $ARGV[0], -2, $ARGV[1], 0) == 0 ? 0 : 1)'`;
  mkdirSync(join(s.work, "own"));
  assert.equal(s.inside(`${clone} own own2 && ls own2`).code, 0, "a folder with nothing protected can be cloned");
  symlinkSync(file, join(s.work, "made-before"));
  for (const [what, script] of [
    ["a symlink made before", "cat made-before"],
    ["a symlink", 'ln -s "$1" soft; cat soft'],
    ["a symlink to the folder above", 'ln -s "$2/.config" above; cat above/zks/f'],
    ["a hard link", 'ln "$1" hard; cat hard'],
    ["a clone of the file", 'cp -c "$1" clone; cat clone'],
    ["a clone of the folder above", `${clone} "$2/.config" cloned; cat cloned/zks/f`],
    ["moving the folder above", 'mv "$2/.config" "$2/moved"; cat "$2/moved/zks/f"'],
    ["moving the home", 'mv "$2" "$2-moved"; cat "$2-moved/.config/zks/f"'],
    ["moving the temp folder", 'mv "$3" "$3-moved"; cat "$3-moved/zks-deploy-1/f"'],
  ] as const) {
    const res = s.inside(script, file, s.home, s.temp);
    assert.notEqual(res.code, 0, `${what}: ${res.out}`);
    assert.equal(res.out.includes(FAKE), false, what);
  }
  assert.equal(readFileSync(file, "utf8"), FAKE);
});

test("C1: a protected folder reached through a symlink is protected where it is, and the link cannot be replaced", { skip: SKIP }, () => {
  const root = tempDir();
  mkdirSync(join(root, "dotfiles", "zks"), { recursive: true });
  writeFileSync(join(root, "dotfiles", "zks", "f"), FAKE);
  symlinkSync(join(root, "dotfiles"), join(root, ".config"));
  const profile = sandboxProfile({ hidden: [join(root, ".config", "zks")], hiddenPrefix: join(root, "none-"), readOnly: [] });
  for (const script of ["cat .config/zks/f", "cat dotfiles/zks/f", "mv dotfiles d; cat d/zks/f", "rm .config", "mv .config c"]) {
    const res = spawnSync(SANDBOX_EXEC, ["-p", profile, "/bin/sh", "-c", script], { cwd: root, encoding: "utf8" });
    assert.notEqual(res.status, 0, script);
    assert.equal(res.stdout, "", script);
  }
  assert.deepEqual(readdirSync(root).sort(), [".config", "dotfiles"]);
});

test("C1: read-only places can be read but not written, replaced or linked into; that includes LaunchAgents", { skip: SKIP }, () => {
  const s = setup();
  for (const dir of ["Library/LaunchAgents", "repo/.git", "tools"].map((d) => join(s.home, d))) {
    assert.deepEqual(s.inside('cat "$1/f"', dir), { code: 0, out: FAKE });
    for (const script of ['echo x > "$1/f"', 'echo x > "$1/new"', 'echo x > a; mv a "$1/new"', 'echo x > b; ln b "$1/new"', 'ln -s /etc/hosts "$1/new"', 'rm "$1/f"', 'mv "$1" "$1-moved"', '/usr/bin/defaults write "$1/new" Label x']) {
      assert.notEqual(s.inside(script, dir).code, 0, `${script} ${dir}`);
    }
    assert.deepEqual([readdirSync(dir), readFileSync(join(dir, "f"), "utf8")], [["f"], FAKE], dir);
  }
  // Also when the folder does not exist yet.
  const profile = sandboxProfile({ hidden: [], hiddenPrefix: join(s.root, "none-"), readOnly: [join(s.root, "later", "LaunchAgents")] });
  mkdirSync(join(s.root, "later"));
  for (const name of ["LaunchAgents", "launchagents"]) spawnSync(SANDBOX_EXEC, ["-p", profile, "/bin/mkdir", join(s.root, "later", name)]);
  assert.deepEqual(readdirSync(join(s.root, "later")), []);
});

test("C1: the programs that read the Keychain or start others outside the sandbox do not run by their path", { skip: SKIP }, () => {
  const s = setup();
  for (const program of ["/usr/bin/security", "/usr/bin/osascript", "/bin/launchctl", "/usr/bin/open", "/usr/bin/at", "/usr/bin/crontab"]) {
    // No arguments that would do anything: a program that did start would only print its usage.
    const res = s.inside('"$1" --zks-no-such-option', program);
    assert.equal(res.code, 126, `${program}: ${res.out}`);
    assert.match(res.out, /Operation not permitted/);
  }
});

test("C1: a copy of those programs runs, but reaches neither the Keychain nor other programs", { skip: SKIP }, () => {
  const s = setup();
  const copy = (path: string) => {
    const to = join(s.work, path.split("/").at(-1)!);
    copyFileSync(path, to);
    // macOS kills a copy that keeps Apple's signature; one signed again starts.
    assert.equal(spawnSync("/usr/bin/codesign", ["-f", "-s", "-", to]).status, 0);
    return to;
  };
  // An item that does not exist: outside the sandbox the search itself works and says only "not found".
  const security = s.inside('"$1" find-generic-password -s "$2"', copy("/usr/bin/security"), `zks-test-none-${process.pid}`);
  assert.notEqual(security.code, 0);
  assert.match(security.out, /parameters passed to a function were not valid/, "the Keychain service cannot be reached");

  const marker = join(s.root, "escaped");
  const osascript = copy("/usr/bin/osascript");
  assert.deepEqual(s.inside('"$1" -e "return 1+1"', osascript), { code: 0, out: "2\n" }, "the copy does run");
  assert.notEqual(s.inside('"$1" -e \'tell application "Finder" to get POSIX path of (desktop as alias)\'', osascript).code, 0);

  const app = join(s.work, "P.app", "Contents");
  mkdirSync(join(app, "MacOS"), { recursive: true });
  writeFileSync(join(app, "Info.plist"), `<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleExecutable</key><string>p</string><key>CFBundleIdentifier</key><string>dev.zks.test${process.pid}</string><key>CFBundlePackageType</key><string>APPL</string><key>LSUIElement</key><true/></dict></plist>`);
  writeFileSync(join(app, "MacOS", "p"), `#!/bin/sh\necho out > '${marker}'\n`, { mode: 0o755 });
  assert.notEqual(s.inside('"$1" P.app', copy("/usr/bin/open")).code, 0);

  const label = `dev.zks.test.job${process.pid}`;
  writeFileSync(join(s.work, "job.plist"), `<?xml version="1.0"?><plist version="1.0"><dict><key>Label</key><string>${label}</string><key>RunAtLoad</key><true/><key>ProgramArguments</key><array><string>/usr/bin/touch</string><string>${marker}</string></array></dict></plist>`);
  const launchctl = copy("/bin/launchctl");
  assert.notEqual(s.inside('"$1" bootstrap "gui/$(id -u)" "$PWD/job.plist"', launchctl).code, 0);
  assert.notEqual(s.inside('"$1" submit -l "$2" -- /usr/bin/touch "$3"', launchctl, label, marker).code, 0);
  spawnSync("/bin/sleep", ["1"]);
  assert.equal(existsSync(marker), false, "nothing started outside the sandbox");
});

test("C1: a confined process cannot signal a process outside, and can end its own", { skip: SKIP }, async () => {
  const s = setup();
  const outside = spawn("/bin/sleep", ["60"]);
  try {
    // SIGUSR1 would open the debugger of a Node process such as zks.
    for (const signal of ["USR1", "TERM", "0"]) assert.notEqual(s.inside('kill -"$1" "$2"', signal, String(outside.pid)).code, 0);
    await sleep(100);
    assert.deepEqual([outside.exitCode, outside.signalCode], [null, null]);
    assert.equal(s.inside("sleep 60 & kill $!").code, 0);
  } finally {
    outside.kill("SIGKILL");
  }
});

test("C1: a descendant that left the process group is still confined after the command ended", { skip: SKIP }, async () => {
  const s = setup();
  const file = join(s.home, ".config", "zks", "f");
  const exec = createExec({ home: s.home, user: "tester" });
  const script = `/usr/bin/perl -e 'use POSIX; exit if fork; POSIX::setsid(); select(undef, undef, undef, 0.05) while !-e "ended" && $n++ < 600; my $r = open(my $f, "<", $ARGV[0]) ? "read" : "denied"; open(my $o, ">", "result"); print $o $r;' "$1" >/dev/null 2>&1`;
  const res = await exec(SANDBOX_EXEC, ["-p", s.profile, "/bin/sh", "-c", script, "sh", file], { cwd: s.work, stop: new AbortController().signal });
  assert.equal(res.code, 0, res.stderr.toString());
  assert.equal(existsSync(join(s.work, "result")), false, "it is still waiting");
  writeFileSync(join(s.work, "ended"), "");
  for (let i = 0; i < 100 && !(existsSync(join(s.work, "result")) && readFileSync(join(s.work, "result"), "utf8")); i++) await sleep(100);
  assert.equal(readFileSync(join(s.work, "result"), "utf8"), "denied");
});

test("C1: node, npm scripts, system tools and the network work inside", { skip: SKIP }, async () => {
  const s = setup();
  writeFileSync(join(s.work, "package.json"), JSON.stringify({ private: true, scripts: { build: "node build.js" } }));
  writeFileSync(join(s.work, "build.js"), 'require("node:child_process").execFileSync("/usr/bin/tar", ["-czf", "out.tgz", "package.json"]); fetch(process.argv[2]).then((r) => r.text()).then((t) => console.log("got", t))');
  linkSync(join(s.work, "build.js"), join(s.work, "linked.js"));
  const server = createServer((_req, res) => res.end("hello"));
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const npmHome = join(s.root, "npm-home");
    mkdirSync(npmHome);
    const child = spawn(SANDBOX_EXEC, ["-p", s.profile, "npm", "run", "--silent", "build", "--", url], { cwd: s.work, env: { PATH: process.env.PATH, HOME: npmHome } });
    let out = "";
    for (const stream of [child.stdout, child.stderr]) stream.on("data", (chunk) => (out += chunk));
    const code = await new Promise((resolve) => child.once("close", resolve));
    assert.deepEqual([code, out], [0, "got hello\n"]);
    assert.ok(existsSync(join(s.work, "out.tgz")));
  } finally {
    server.close();
  }
});
