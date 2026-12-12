import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { run } from "../src/run.ts";
import { TEST_TOOLS, auditBytes, harness, parse, type ExecCall } from "./helpers.ts";

// odd/tasks/zks-hostinger.md S1: on the failure paths of capture fill --generate-password the generated
// value never reaches stdout, stderr, argv, env, the script or the audit, and the --symbols set is not audited.

const ORIGIN = "http://127.0.0.1:8123";
const HOSTINGER = "-().&@?'#,/;+";
const OLD = "old-root-password-kept";
const ARGV = [
  "capture", "fill", "--space", "4", "--page", "p1", "--selector", "#pw", "--store", "app/root",
  "--generate-password", "24", "--symbols", HOSTINGER, "--origin", ORIGIN,
];

type H = ReturnType<typeof harness>;

/** A harness with a real random source that records every value zks writes to the Keychain. */
function setup(ego: (call: ExecCall) => { stdout?: Buffer }, keychain?: Record<string, string>) {
  const h = harness({ exec: (call) => (call.command === TEST_TOOLS.egoBrowser ? ego(call) : {}), keychain });
  h.deps.randomBytes = randomBytes;
  const written: string[] = [];
  const set = h.keychain.keychain.set;
  h.keychain.keychain.set = async (service, account, value) => {
    if (`${service}/${account}` === "app/root") written.push(value.reveal());
    return set(service, account, value);
  };
  return { h, written };
}

/** Runs zks while recording everything written to process.stderr. */
async function runCapturingStderr(h: H) {
  let stderr = "";
  const write = process.stderr.write;
  process.stderr.write = ((chunk: string | Uint8Array, ...rest: unknown[]) => {
    stderr += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
    return (write as (...args: unknown[]) => boolean).call(process.stderr, chunk, ...rest);
  }) as typeof process.stderr.write;
  try {
    const out = await run(ARGV, h.deps);
    return { ...out, stderr };
  } finally {
    process.stderr.write = write;
  }
}

function records(h: H) {
  const store = h.deps.openAudit();
  try {
    return store.list({ limit: 100 });
  } finally {
    store.close();
  }
}

async function assertNoLeak(h: H, value: string, out: { stdout: string; stderr: string }) {
  const audit = await auditBytes(h.auditDb);
  const decoded = JSON.stringify(records(h));
  assert.ok(decoded.length > 2, "no audit record");
  for (const form of [value, Buffer.from(value).toString("hex"), Buffer.from(value).toString("base64")]) {
    assert.ok(!out.stdout.includes(form), "stdout leaked the generated value");
    assert.ok(!out.stderr.includes(form), "stderr leaked the generated value");
    assert.ok(!audit.includes(form), "the audit bytes leaked the generated value");
    assert.ok(!decoded.includes(form), "an audit record leaked the generated value");
    for (const call of h.exec.calls) {
      assert.ok(!call.input.includes(form), "the script carried the generated value");
      assert.ok(call.args.every((a) => !a.includes(form)), "argv carried the generated value");
      assert.ok(Object.values(call.env ?? {}).every((v) => !v.includes(form)), "env carried the generated value");
    }
  }
  assert.ok(!audit.includes(HOSTINGER), "the audit bytes carry the --symbols set");
  assert.ok(!decoded.includes(HOSTINGER), "an audit record carries the --symbols set");
}

const NOT_FOUND = () => ({ stdout: Buffer.from('ZKS_RESULT {"ok":false,"code":"not_found"}\n') });

test("S1: a failed fill of a new --generate-password item leaks the value nowhere", async () => {
  const { h, written } = setup(NOT_FOUND);
  const out = await runCapturingStderr(h);
  assert.equal(out.exitCode, 1, out.stdout);
  assert.equal(parse(out.stdout).error.code, "not_found");
  assert.equal(written.length, 1);
  assert.equal(written[0]!.length, 24);
  assert.equal(h.keychain.store.get("app/root"), written[0]);
  await assertNoLeak(h, written[0]!, out);
});

test("S1: a failed --generate-password fill over an existing item restores it and leaks the value nowhere", async () => {
  const { h, written } = setup(NOT_FOUND, { "app/root": OLD });
  const out = await runCapturingStderr(h);
  assert.equal(out.exitCode, 1, out.stdout);
  const body = parse(out.stdout);
  assert.deepEqual([body.error.code, body.restored], ["not_found", true]);
  assert.equal(h.keychain.store.get("app/root"), OLD);
  const [value] = written.filter((v) => v !== OLD);
  assert.equal(value!.length, 24);
  await assertNoLeak(h, value!, out);
});

test("S1: ego throwing during a --generate-password fill restores the item and leaks the value nowhere", async () => {
  const { h, written } = setup(() => {
    throw new Error("ego-browser crashed");
  }, { "app/root": OLD });
  const out = await runCapturingStderr(h);
  assert.equal(out.exitCode, 1, out.stdout);
  const body = parse(out.stdout);
  assert.deepEqual([body.error.code, body.restored], ["browser_failed", true]);
  assert.equal(h.keychain.store.get("app/root"), OLD);
  const [value] = written.filter((v) => v !== OLD);
  assert.equal(value!.length, 24);
  await assertNoLeak(h, value!, out);
});
