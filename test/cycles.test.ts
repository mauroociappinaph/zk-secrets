import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import madge from "madge";

const options = { fileExtensions: ["ts"] };

test("cycles: madge resolves every module in src/ and finds no cycle", async () => {
  const result = await madge("src/", options);
  assert.deepEqual(result.warnings().skipped, [], "no module may be skipped as unresolved: a skipped edge would hide a cycle");
  assert.deepEqual(result.circular(), []);
});

test("cycles: madge reports a cycle between .ts files that import each other with the .ts suffix", async () => {
  const dir = mkdtempSync(join(tmpdir(), "zks-cycles-"));
  try {
    writeFileSync(join(dir, "a.ts"), 'import { b } from "./b.ts";\nexport const a = () => b;\n');
    writeFileSync(join(dir, "b.ts"), 'import { a } from "./a.ts";\nexport const b = () => a;\n');
    const result = await madge(dir, options);
    assert.deepEqual(result.circular(), [["a.ts", "b.ts"]]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
