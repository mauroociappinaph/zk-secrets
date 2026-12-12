import assert from "node:assert/strict";
import { test } from "node:test";
import { SourceError, generatePassword } from "../src/sources/resolve.ts";

// odd/tasks/zks-hostinger.md S1: the policy password generator that capture fill --generate-password uses.
// A deterministic random source steps through every byte value, so rejected bytes, every index and the
// forced class characters are all exercised without relying on chance.

const HOSTINGER = "-().&@?'#,/;+";
/** The generator's default symbol set (src/sources/resolve.ts). */
const DEFAULT_SYMBOLS = "!#$%&()*+,-./:;<=>?@[]^_{|}~";
const LOWER = "abcdefghijklmnopqrstuvwxyz";
const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS = "0123456789";
const LENGTHS = [12, 24, 50, 128];

/** Bytes start, start+1, ... (mod 256) across calls. */
function stepping(start: number): (size: number) => Buffer {
  let next = start;
  return (size) => {
    const out = Buffer.alloc(size);
    for (let i = 0; i < size; i++) out[i] = next++ % 256;
    return out;
  };
}

function check(symbols: string | undefined, label: string) {
  const set = symbols ?? DEFAULT_SYMBOLS;
  const allowed = LOWER + UPPER + DIGITS + set;
  const seen = new Set<string>();
  for (let start = 0; start < 256; start += 7) {
    for (const length of LENGTHS) {
      const secret = generatePassword(length, symbols, stepping(start));
      const value = secret.reveal();
      secret.dispose();
      const where = `${label}, start ${start}, length ${length}`;
      assert.equal(value.length, length, where);
      for (const cls of [LOWER, UPPER, DIGITS, set]) assert.ok([...value].some((c) => cls.includes(c)), `${where}: a class is missing`);
      for (const c of value) {
        assert.ok(allowed.includes(c), `${where}: a character outside the set`);
        seen.add(c);
      }
    }
  }
  for (const c of allowed) assert.ok(seen.has(c), `${label}: an allowed character is never produced`);
}

test("S1: generatePassword has exact length, every class and only allowed characters, for every byte value", () => {
  check(HOSTINGER, "hostinger");
  check(undefined, "default");
  check("#", "single symbol");
});

test("S1: generatePassword refuses a random source that only returns rejected bytes", () => {
  assert.throws(
    () => generatePassword(24, HOSTINGER, (size) => Buffer.alloc(size, 0xff)),
    (error: unknown) => error instanceof SourceError && error.code === "source_failed",
  );
});
