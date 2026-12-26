import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { existsSync, readFileSync, statSync } from "node:fs";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { runCapture } from "../src/capture/run.ts";
import { buildCaptureScript, type CaptureScriptSpec } from "../src/capture/script.ts";
import type { Exec } from "../src/platform/exec.ts";
import { HIDDEN_TEMP_PREFIX, SANDBOX_EXEC, sandboxProfile } from "../src/platform/sandbox.ts";
import { run } from "../src/run.ts";
import { SecretBuffer } from "../src/secret/secret-buffer.ts";
import { VaultError, openBytes, sealBytes } from "../src/vault/vault.ts";
import { openValueSocket, type SocketAddress } from "../src/vault/socket.ts";
import { CANARY, TEST_TOOLS, auditBytes, harness, parse } from "./helpers.ts";

// S12 of odd/tasks/zks-3.9-vault.md: the values of protected items reach the browser script through one-use sockets.

const ORIGIN = "https://staging.example.com";
const URL_ = `${ORIGIN}/login`;
const TOTP = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const PAGE = ["--space", "4", "--page", "p1", "--selector", "#pw"];
const LOGIN = [
  "capture", "login", "--origin", ORIGIN, "--url", URL_, "--user", "u", "--user-selector", "#u", "--password-selector", "#pw",
  "--submit-selector", "#go", "--from", "app/pw", "--space", "4", "--page", "p1", "--totp-from", "app/code", "--code-selector", "#code",
];

/** The sockets a script was given, by use. */
const socketsOf = (script: string) => JSON.parse(/^const SOCKETS = (.*);$/m.exec(script)?.[1] ?? "{}") as Record<string, SocketAddress>;

const AsyncFunction = Object.getPrototypeOf(async () => undefined).constructor as new (...args: string[]) => (...a: unknown[]) => Promise<void>;

/** Stands in for the browser: runs the script zks sent against a page that answers what a healthy one would. */
function browser(options: { value?: string } = {}) {
  const typed: string[] = [];
  const scripts: string[] = [];
  const args: string[][] = [];
  const envs: unknown[] = [];
  let phase = "form";
  const answers: Record<string, () => unknown> = {
    hasValue: () => true,
    preparePassword: () => ({ ok: true }),
    focusStillOnPassword: () => ({ ok: true }),
    confirmPassword: () => ({ ok: true }),
    setUser: () => ({ ok: true }),
    prepareCode: () => "ready",
    holdsCode: () => ((phase = "in"), null),
    inspectLogin: () => ({ success: false, password: phase === "form", otp: phase === "code", captcha: false, code: phase === "code" }),
  };
  const page = {
    url: async () => URL_,
    goto: async () => undefined,
    waitForSelector: async () => undefined,
    click: async () => void (phase = "code"),
    keyboard: { insertText: async (text: string) => void typed.push(text) },
    evaluate: async (fn: { name: string }) => (answers[fn.name] ?? (() => (fn.name === "" ? (options.value ?? "") : null)))(),
  };
  const exec: Exec = async (command, argv, execOptions = {}) => {
    assert.equal(command, TEST_TOOLS.egoBrowser);
    args.push(argv);
    envs.push(execOptions.env);
    const script = String(execOptions.input);
    scripts.push(script);
    const printed: string[] = [];
    // The real `security` must never start: a script that called it would find nothing here.
    const safe = script.replaceAll("/usr/bin/security", "/nonexistent/security");
    await new AsyncFunction("taskSpace", "console", safe)(async () => ({ page: () => page }), { log: (line: string) => printed.push(line) });
    return { code: 0, stdout: Buffer.from(`${printed.join("\n")}\n`), stderr: Buffer.alloc(0) };
  };
  return { exec, typed, scripts, args, env: envs };
}

async function setup(items: Record<string, string>, ego = browser()) {
  const h = harness({ vault: { state: "on", key: randomBytes(32) } });
  h.deps.exec = ego.exec;
  for (const [item, value] of Object.entries(items)) {
    const [service, account] = item.split("/") as [string, string];
    await h.deps.keychain.set(service, account, SecretBuffer.fromString(value));
  }
  const go = async (...argv: string[]) => {
    const out = await run(argv, h.deps);
    const texts = [out.stdout, ...ego.scripts, ...ego.args.flat(), JSON.stringify(ego.env), await auditBytes(h.auditDb)];
    for (const value of [...Object.values(items), CANARY]) {
      for (const text of texts) for (const form of [value, Buffer.from(value).toString("hex"), Buffer.from(value).toString("base64")]) assert.ok(!text.includes(form));
    }
    for (const { path } of ego.scripts.flatMap((script) => Object.values(socketsOf(script)))) assert.equal(existsSync(dirname(path)), false, "no socket folder is left");
    return { exitCode: out.exitCode, body: parse(out.stdout) };
  };
  return { h, ego, go };
}

test("S12: fill types a protected item that came through a socket, and the value is in no text zks sends or keeps", async () => {
  const value = `${CANARY} ñ 🔑`;
  const s = await setup({ "app/pw": value });
  const { exitCode, body } = await s.go("capture", "fill", ...PAGE, "--from", "app/pw", "--origin", ORIGIN);
  assert.deepEqual([exitCode, body.ok, body.protected, body.length], [0, true, true, value.length]);
  assert.deepEqual(s.ego.typed, [value]);
  assert.deepEqual(s.ego.args, [["nodejs"]]);
});

test("S12: read sends the captured value to zks, which stores it protected", async () => {
  const s = await setup({}, browser({ value: CANARY }));
  const { exitCode, body } = await s.go("capture", "read", ...PAGE, "--store", "app/new", "--origin", ORIGIN);
  assert.deepEqual([exitCode, body.length, body.protected], [0, CANARY.length, true]);
  assert.match(s.h.keychain.store.get("app/new")!, /^zks1:/);
  assert.equal((await s.h.deps.keychain.get("app", "new"))!.reveal(), CANARY);
});

test("S12: when zks cannot store the captured value, the script and zks say so and the old value stays", async () => {
  const s = await setup({ "app/old": "old-value-1234" }, browser({ value: CANARY }));
  const before = s.h.keychain.store.get("app/old");
  const { set } = s.h.keychain.keychain;
  let failed = false;
  s.h.keychain.keychain.set = async (...args) => {
    if (args[1] !== "old" || failed) return set(...args);
    failed = true;
    throw new Error("denied");
  };
  const { exitCode, body } = await s.go("capture", "read", ...PAGE, "--store", "app/old", "--origin", ORIGIN);
  assert.deepEqual([exitCode, body.error.code, body.restored], [1, "keychain_failed", true]);
  assert.equal((await s.h.deps.keychain.get("app", "old"))!.reveal(), "old-value-1234");
  assert.notEqual(before, undefined);
});

test("S12: a script that says it stored a value zks never got is a failure", async () => {
  const s = await setup({});
  s.h.deps.exec = async () => ({ code: 0, stdout: Buffer.from('ZKS_RESULT {"ok":true,"length":4}\n'), stderr: Buffer.alloc(0) });
  const { exitCode, body } = await s.go("capture", "read", ...PAGE, "--store", "app/new", "--origin", ORIGIN);
  assert.deepEqual([exitCode, body.error.code, s.h.keychain.store.has("app/new")], [1, "keychain_failed", false]);
});

test("S12: a login with a code uses one socket per value", async () => {
  const s = await setup({ "app/pw": CANARY, "app/code": TOTP });
  const { exitCode, body } = await s.go(...LOGIN);
  assert.deepEqual([exitCode, body.loggedIn], [0, true], JSON.stringify(body));
  assert.equal(s.ego.typed[0], CANARY);
  assert.match(s.ego.typed[1]!, /^\d{6}$/);
  const sockets = socketsOf(s.ego.scripts[0]!);
  assert.deepEqual(Object.keys(sockets), ["value", "code"]);
  assert.equal(new Set(Object.values(sockets).flatMap((a) => [a.path, a.token, a.key])).size, 6);
});

test("S9/S12: a damaged item is never typed, and the browser is not even started", async () => {
  const s = await setup({ "app/pw": CANARY, "app/code": TOTP });
  s.h.keychain.store.set("app/pw", s.h.keychain.store.get("app/code")!);
  for (const argv of [["capture", "fill", ...PAGE, "--from", "app/pw", "--origin", ORIGIN], LOGIN]) {
    const { exitCode, body } = await s.go(...argv);
    assert.deepEqual([exitCode, body.error.code], [1, "vault_damaged"]);
  }
  assert.deepEqual([s.ego.scripts.length, s.ego.typed.length], [0, 0]);
});

test("S12/S14: a script with only plain items is byte for byte the one of 3.8.0", async () => {
  const base = { space: 4, page: "p1", selector: "#pw", click: null, origin: ORIGIN, service: "app", account: "key", waitMs: 15000 };
  const login = { url: URL_, user: "u", userSelector: "#u", submitSelector: "#go", successSelector: null, code: { service: "app", account: "code", selector: "#c", submitSelector: null } };
  const digest = (spec: CaptureScriptSpec) => createHash("sha256").update(buildCaptureScript(spec)).digest("hex");
  // Made with 3.8.0.
  assert.equal(digest({ mode: "read", ...base }), "85fce1b9f0cb4f7a1d6311ccc2cac5e1a8e6b13b1637772d80d67d33bb47fd2a");
  assert.equal(digest({ mode: "login", ...base, login }), "b07737104b46bcae033c58557c79895802f691589470b8ea068f483210712b29");
  const sent: string[] = [];
  const spec: CaptureScriptSpec = { mode: "read", ...base };
  await runCapture(async (_c, _a, o) => (sent.push(String(o?.input)), { code: 0, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0) }), "/ego", spec);
  assert.deepEqual(sent, [buildCaptureScript(spec)]);
});

// The socket itself

/** Sends bytes and returns everything the socket answered. */
function talk(path: string, ...parts: Array<string | Buffer>): Promise<Buffer | "refused"> {
  return new Promise((resolve) => {
    const got: Buffer[] = [];
    const socket = connect(path);
    socket.on("connect", async () => {
      for (const part of parts) {
        socket.write(part);
        await sleep(5);
      }
    });
    socket.on("data", (b: Buffer) => got.push(b));
    socket.on("error", () => resolve("refused"));
    socket.on("close", () => resolve(Buffer.concat(got)));
  });
}
const give = (timeoutMs = 5_000) => openValueSocket({ give: SecretBuffer.fromString(CANARY) }, timeoutMs);
const valueOf = (address: SocketAddress, answer: Buffer) => openBytes(Buffer.from(address.key, "hex"), "give", answer.subarray(4))?.toString();

test("S12: the socket is in a new private folder and gives its value once, encrypted, only after the token", async () => {
  const socket = await give();
  const { path, token } = socket.address;
  assert.match(token, /^[0-9a-f]{64}$/);
  assert.equal(statSync(dirname(path)).mode & 0o777, 0o700);
  const answer = await talk(path, token.slice(0, 10), token.slice(10));
  assert.ok(answer !== "refused" && !answer.includes(CANARY));
  assert.equal(valueOf(socket.address, answer), CANARY);
  assert.equal(await talk(path, token), "refused", "a second connection");
  await socket.close();
  assert.equal(existsSync(dirname(path)), false);
});

test("S12: a wrong token closes the socket for good; a second connection gets nothing while the first is open", async () => {
  const wrong = await give();
  assert.equal((await talk(wrong.address.path, "0".repeat(64))).length, 0);
  assert.equal(await talk(wrong.address.path, wrong.address.token), "refused");
  await wrong.close();

  const busy = await give();
  const first = connect(busy.address.path);
  await new Promise((resolve) => first.once("connect", resolve));
  await sleep(20);
  const second = await talk(busy.address.path, busy.address.token);
  assert.ok(second === "refused" || second.length === 0);
  first.destroy();
  await busy.close();
});

test("S12: the socket closes by itself at its deadline", async () => {
  const socket = await give(30);
  const answer = talk(socket.address.path);
  assert.equal((await answer).length, 0);
  await sleep(20);
  assert.equal(existsSync(dirname(socket.address.path)), false);
  assert.equal(await talk(socket.address.path, socket.address.token), "refused");
});

test("S12: a value sent to zks must be whole and made with the key of the socket", async () => {
  const frame = (address: SocketAddress, use: string, text: string, length?: number) => {
    const body = sealBytes(Buffer.from(address.key, "hex"), use, Buffer.from(text));
    const head = Buffer.alloc(4);
    head.writeUInt32BE(length ?? body.length);
    return Buffer.concat([head, body]);
  };
  const taken: string[] = [];
  const attempt = async (parts: (address: SocketAddress) => Array<string | Buffer>) => {
    const socket = await openValueSocket({ take: async (value) => void taken.push(value.reveal()) }, 200);
    const answer = await talk(socket.address.path, ...parts(socket.address));
    await socket.close();
    return answer.toString();
  };
  assert.equal(await attempt((a) => [a.token, frame(a, "take", CANARY).subarray(0, 20), frame(a, "take", CANARY).subarray(20)]), "", "two different frames cut together");
  assert.equal(await attempt((a) => [a.token, frame(a, "give", CANARY)]), "");
  assert.equal(await attempt((a) => [a.token, frame({ ...a, key: "0".repeat(64) }, "take", CANARY)]), "");
  assert.equal(await attempt((a) => [a.token, frame(a, "take", CANARY, 0xffffffff)]), "");
  assert.equal(await attempt((a) => [a.token, frame(a, "take", CANARY, 5000)]), "");
  assert.deepEqual(taken, []);
  assert.equal(
    await attempt((a) => {
      const whole = frame(a, "take", CANARY);
      return [Buffer.concat([Buffer.from(a.token), whole.subarray(0, 7)]), whole.subarray(7)];
    }),
    "ok",
  );
  assert.deepEqual(taken, [CANARY]);
});

test("S12: a build of zks deploy reaches neither the sockets nor the launcher", { skip: process.platform === "darwin" ? false : "sandbox-exec is part of macOS" }, async () => {
  const socket = await give();
  // A native program in a hidden place, as the launcher is. /usr/bin/true itself may run.
  const launcher = "/usr/bin/true";
  const profile = (hidden: string[]) => sandboxProfile({ hidden, hiddenPrefix: join(tmpdir(), HIDDEN_TEMP_PREFIX), readOnly: [] });
  const inside = (hidden: string[], ...argv: string[]) => spawnSync(SANDBOX_EXEC, ["-p", profile(hidden), ...argv], { encoding: "utf8", timeout: 10_000 });
  const script = `const s = require("node:net").connect(process.argv[1]); s.on("connect", () => { console.log("connected"); s.destroy(); }); s.on("error", (e) => console.log(e.code));`;
  assert.equal(inside(["/nonexistent"], process.execPath, "-e", script, socket.address.path).stdout, "EPERM\n");
  assert.equal(inside(["/nonexistent"], launcher).status, 0);
  assert.notEqual(inside([launcher], "/bin/sh", "-c", `${launcher}`).status, 0);
  await socket.close();
  assert.match(readFileSync(join(import.meta.dirname, "..", "src", "services", "deploy-service.ts"), "utf8"), /hidden: \[configDir, stateDir, installDir, launcher, SYSTEM_LIBEXEC/);
});

test("G7: the reason zks could not store a captured value reaches the caller, and an item nobody wrote is not restored", async () => {
  for (const existing of [true, false]) {
    const s = await setup(existing ? { "app/old": "old-value-1234" } : {}, browser({ value: CANARY }));
    const account = existing ? "old" : "new";
    const before = s.h.keychain.store.get(`app/${account}`);
    let writes = 0;
    const { set } = s.h.keychain.keychain;
    s.h.keychain.keychain.set = async (service, name, value, options) => {
      if (name === account) writes++;
      return set(service, name, value, options);
    };
    const vault = s.h.deps.vault;
    let busy = false;
    s.h.deps.keychain = {
      ...vault.keychain,
      set: async (service, name, value, options) => {
        if (name === account && busy) throw new VaultError("vault_busy", "another zks process is changing protected items; nothing was changed, try again");
        return vault.keychain.set(service, name, value, options);
      },
    };
    busy = true;
    const { exitCode, body } = await s.go("capture", "read", ...PAGE, "--store", `app/${account}`, "--origin", ORIGIN);
    assert.deepEqual([exitCode, body.error.code, body.restored, writes], [1, "vault_busy", undefined, 0]);
    assert.equal(s.h.keychain.store.get(`app/${account}`), before);
  }
  // The script stopped before it had a value: nothing was written either.
  const s = await setup({ "app/old": "old-value-1234" });
  s.h.deps.exec = async () => ({ code: 0, stdout: Buffer.from('ZKS_RESULT {"ok":false,"code":"origin_mismatch"}\n'), stderr: Buffer.alloc(0) });
  const { body } = await s.go("capture", "read", ...PAGE, "--store", "app/old", "--origin", ORIGIN);
  assert.deepEqual([body.error.code, body.restored], ["origin_mismatch", undefined]);
});
