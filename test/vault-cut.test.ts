import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { zksPaths } from "../src/platform/paths.ts";
import { lockVaultFile } from "../src/policy/trust-file.ts";
import { SecretBuffer } from "../src/secret/secret-buffer.ts";
import { createVault, sealBytes } from "../src/vault/vault.ts";
import { CANARY, fakeKeychain, tempDir } from "./helpers.ts";

// J6 of odd/tasks/zks-3.9-vault.md: a conversion that is cut, and a lock that another process really holds.

const SRC = join(import.meta.dirname, "..", "src");
const from = (path: string) => JSON.stringify(join(SRC, path));

/** A process with a Keychain of one item in a file; it ends itself, as a power loss would, at one of its steps. */
const CONVERT = `
import { readFileSync, renameSync, writeFileSync } from "node:fs";
import { SecretBuffer } from ${from("secret/secret-buffer.ts")};
import { createVault } from ${from("vault/vault.ts")};
import { lockVaultFile } from ${from("policy/trust-file.ts")};
import { zksPaths } from ${from("platform/paths.ts")};
const [item, master, to, stop, home] = process.argv.slice(2);
let step = 0;
const cut = () => { if (++step === Number(stop)) process.kill(process.pid, "SIGKILL"); };
const raw = {
  async get() { cut(); const value = SecretBuffer.adopt(readFileSync(item)); cut(); return value; },
  // The Keychain replaces a value whole.
  async set(_service, _account, value) { cut(); writeFileSync(item + ".new", value.copyBytes()); renameSync(item + ".new", item); cut(); },
};
const vault = createVault(raw, { state: "on", key: Buffer.from(master, "hex") }, { lock: () => lockVaultFile(zksPaths(home)) });
console.log(await vault.convert("app", "item", to));
`;

test("J6: a conversion cut at any step leaves an item that opens to its value, in the old or in the new state", async () => {
  const dir = tempDir();
  const script = join(dir, "convert.mjs");
  writeFileSync(script, CONVERT);
  const item = join(dir, "item");
  for (const to of ["protected", "plain"] as const) {
    const master = randomBytes(32);
    const before = to === "plain" ? `zks1:${sealBytes(master, "app/item", Buffer.from(CANARY)).toString("base64")}` : CANARY;
    const states = new Set<string>();
    for (let stop = 1, cut = true; cut; stop++) {
      assert.ok(stop < 40, "the conversion ends");
      writeFileSync(item, before);
      const res = spawnSync(process.execPath, ["--disable-warning=ExperimentalWarning", script, item, master.toString("hex"), to, String(stop), dir], { encoding: "utf8" });
      cut = res.signal === "SIGKILL";
      if (!cut) assert.deepEqual([res.status, res.stdout], [0, "changed\n"], res.stderr);
      const after = readFileSync(item, "utf8");
      const { keychain } = createVault(fakeKeychain({ "app/item": after }).keychain, { state: "on", key: Buffer.from(master) });
      assert.equal((await keychain.get("app", "item"))!.reveal(), CANARY, `${to}, step ${stop}`);
      const state = after.startsWith("zks1:") ? "protected" : "plain";
      states.add(cut ? `cut ${state}` : `ended ${state}`);
    }
    assert.deepEqual([...states].sort(), ["cut plain", "cut protected", `ended ${to}`]);
  }
});

test("J6: while another process holds the lock, a write and a conversion are vault_busy and change nothing", { timeout: 60_000 }, async () => {
  const home = tempDir();
  const script = join(home, "hold.mjs");
  writeFileSync(
    script,
    `import { lockVaultFile } from ${from("policy/trust-file.ts")};
import { zksPaths } from ${from("platform/paths.ts")};
const free = lockVaultFile(zksPaths(${JSON.stringify(home)}));
console.log("held");
setInterval(() => void free, 1000);
`,
  );
  const holder = spawn(process.execPath, ["--disable-warning=ExperimentalWarning", script], { stdio: ["ignore", "pipe", "inherit"] });
  try {
    await new Promise((resolve) => holder.stdout.once("data", resolve));
    const fake = fakeKeychain({ "app/item": CANARY });
    const vault = createVault(fake.keychain, { state: "on", key: randomBytes(32) }, { lock: () => lockVaultFile(zksPaths(home)) });
    const before = [...fake.store];
    const busy = (error: unknown) => (error as { code?: string }).code === "vault_busy";
    await assert.rejects(vault.convert("app", "item", "protected"), busy);
    await assert.rejects(vault.keychain.set("app", "item", SecretBuffer.fromString("next")), busy);
    assert.deepEqual([...fake.store], before);
  } finally {
    const closed = new Promise((resolve) => holder.once("close", resolve));
    holder.kill();
    await closed;
  }
});
