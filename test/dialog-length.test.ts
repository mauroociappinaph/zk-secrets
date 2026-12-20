import assert from "node:assert/strict";
import { mkdirSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { MAX_DIALOG_LINE, MAX_DIALOG_TEXT } from "../src/core/types.ts";
import { MAX_LINES } from "../src/gate/dialog.ts";
import { DIALOG_OVERHEAD_LINES, MAX_DIALOG_LINES, MAX_WRITES_PER_DIALOG } from "../src/core/limits.ts";
import { messagesFor, type Lang } from "../src/gate/messages.ts";
import { MAX_OPERATIONS_PER_APPROVAL } from "../src/core/types.ts";
import { run } from "../src/run.ts";
import { CANARY, assertPlainDialog, harness, parse } from "./helpers.ts";

// Realistic applies must show their dialog (never dialog_too_long) in both languages: long AWS identifiers,
// RDS host names and deep project paths all fit in a compact line.

const LANGS: Lang[] = ["en", "es"];
const PROJECT_DIR = "/Users/maria.gonzalez/Documents/Projects/acme-corp/platform-monorepo";
const ENV_PATH = `apps/web/.${"env.local"}`;
const RDS_HOST = "prod-db.c9akciq32xyz.us-east-1.rds.amazonaws.com";
const AWS_TARGET = {
  provider: "aws-ssm",
  region: "us-east-1",
  prefix: "/acme/prod/web/",
  roleArn: "arn:aws:iam::123456789012:role/zks-deploy",
  profile: "prod",
  kmsKeyId: "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab",
};

function check(h: ReturnType<typeof harness>, lang: Lang): string[] {
  assert.equal(h.human.approvals.length, 1, `${lang}: the dialog is shown once`);
  assert.equal(h.human.dialogs.length, 1);
  const dialog = h.human.dialogs[0]!;
  assertPlainDialog(dialog, lang, [CANARY]);
  return dialog.lines;
}

for (const lang of LANGS) {
  test(`${lang}: a db-credential on an RDS host written to a deep project .env file shows its dialog`, async () => {
    const policy = {
      version: 1,
      project: "acme-platform",
      targets: { web: { provider: "dotenv", path: ENV_PATH } },
      variables: {
        DATABASE_URL: {
          sensitive: true,
          source: { kind: "db-credential", database: "appdb", host: RDS_HOST, username: "postgres", admin: { service: "db-admin", account: "appdb" } },
          targets: ["web"],
        },
      },
    };
    const h = harness({ policy: undefined, approve: false, lang, keychain: { "db-admin/appdb": CANARY } });
    h.deps.cwd = PROJECT_DIR;
    h.files.set(join(PROJECT_DIR, "zks.policy.json"), JSON.stringify(policy));
    const out = await run(["apply"], h.deps);
    assert.equal(out.exitCode, 3, out.stdout);
    const lines = check(h, lang);
    const write = lines.find((l) => l.startsWith("- DATABASE_URL"))!;
    for (const part of [`${PROJECT_DIR}/apps/web/.${"env.local"}`, RDS_HOST, "appdb", "postgres"]) assert.ok(write.includes(part), `${part} is shown: ${write}`);
  });

  test(`${lang}: a generated password to aws-ssm with role, profile and key shows its dialog and keeps every identity`, async () => {
    const policy = {
      version: 1,
      project: "acme-platform",
      targets: { ssm: AWS_TARGET },
      variables: { SESSION_SECRET: { sensitive: true, source: { kind: "generate", format: "password" }, targets: ["ssm"] } },
    };
    const h = harness({ policy, approve: false, lang });
    const out = await run(["apply"], h.deps);
    assert.equal(out.exitCode, 3, out.stdout);
    const write = check(h, lang).find((l) => l.startsWith("- SESSION_SECRET"))!;
    for (const part of ["/acme/prod/web/SESSION_SECRET", "us-east-1", "zks-deploy@123456789012", "prod", "567890ab"]) assert.ok(write.includes(part), `${part} is shown: ${write}`);
    assert.ok(write.length <= MAX_DIALOG_LINE);
  });

  test(`${lang}: the file replace dialog fits a path of 170 characters, and a capture of such a file shows it`, () => {
    const path = `/${"d".repeat(84)}/${"e".repeat(84)}`;
    assert.equal(path.length, 170);
    const m = messagesFor(lang);
    for (const dialog of [m.replaceFromFile("app/key", path, 4096), m.storeFile("app/key", path, 4096)]) {
      assertPlainDialog({ kind: "approve", ...dialog }, lang);
      assert.ok(dialog.lines[0]!.includes(path));
    }
  });

  test(`${lang}: a real capture of a file with a 180-character path asks`, async () => {
    const h = harness({ approve: false, lang, keychain: { "app/key": "old" } });
    h.deps.home = dirname(h.dir);
    const base = join(h.dir, "keys");
    const pad = Math.max(1, 180 - base.length - "/key.json".length - 1);
    const deep = join(base, "d".repeat(pad));
    mkdirSync(deep, { recursive: true });
    const file = join(deep, "key.json");
    writeFileSync(file, `{"private_key":"${CANARY}"}\n`);
    assert.ok(realpathSync(file).length >= 170, String(realpathSync(file).length));
    const out = await run(["capture", "file", "--store", "app/key", file], h.deps);
    assert.equal(out.exitCode, 3, out.stdout);
    check(h, lang);
  });

  test(`${lang}: 20 writes of the AWS case fit in one dialog`, async () => {
    const variables = Object.fromEntries(
      Array.from({ length: MAX_WRITES_PER_DIALOG }, (_, i) => [`SERVICE_SESSION_SECRET_${String(i).padStart(2, "0")}`, { sensitive: true, source: { kind: "generate", format: "password" }, targets: ["ssm"] }]),
    );
    const h = harness({ policy: { version: 1, project: "acme-platform", targets: { ssm: AWS_TARGET }, variables }, approve: false, lang });
    const out = await run(["apply"], h.deps);
    assert.equal(out.exitCode, 3, out.stdout);
    const lines = check(h, lang);
    assert.ok(lines.join("\n").length <= MAX_DIALOG_TEXT);
    assert.equal(lines.filter((l) => l.startsWith("- ")).length, 20);
  });

  test(`${lang}: a rotate of 20 writes that reads the clipboard and writes to a new place still shows its dialog`, async () => {
    const dependents = Object.fromEntries(
      Array.from({ length: MAX_WRITES_PER_DIALOG - 1 }, (_, i) => [`T${String(i).padStart(2, "0")}`, { sensitive: true, source: { kind: "template", template: "${ROOT:url}-${CLIP}" }, targets: ["ssm"] }]),
    );
    const variables = {
      ROOT: { sensitive: true, source: { kind: "generate", format: "password" }, targets: ["ssm"] },
      CLIP: { sensitive: true, source: { kind: "clipboard" }, targets: ["gh"] },
      ...dependents,
    };
    const policy = { version: 1, project: "acme-platform", targets: { ssm: AWS_TARGET, gh: { provider: "github", repo: "acme/web" } }, variables };
    const h = harness({ policy, approve: false, lang });
    const out = await run(["rotate", "ROOT"], h.deps);
    assert.equal(out.exitCode, 3, out.stdout);
    const lines = check(h, lang);
    assert.equal(lines.length, MAX_LINES, "header 2 + 20 writes + blank + clipboard note + trust note");
    assert.ok(lines.some((l) => /clipboard|portapapeles/.test(l)));
    assert.ok(lines.some((l) => /zks trust remove/.test(l)));
  });
}

test("the limits are derived in one place: 20 writes plus the fixed overhead lines", () => {
  assert.equal(MAX_OPERATIONS_PER_APPROVAL, MAX_WRITES_PER_DIALOG);
  assert.equal(MAX_LINES, MAX_WRITES_PER_DIALOG + DIALOG_OVERHEAD_LINES);
  assert.equal(MAX_LINES, MAX_DIALOG_LINES);
  assert.equal(MAX_DIALOG_LINE, 420);
  assert.equal(MAX_DIALOG_TEXT, 6000);
});

test("a write line over the limit is still refused as dialog_too_long and nothing is shown", async () => {
  const name = `V_${"N".repeat(120)}`;
  const policy = {
    version: 1,
    project: "p",
    targets: { t: { provider: "aws-ssm", region: "us-east-1", prefix: `/${"a".repeat(150)}/` } },
    variables: { [name]: { sensitive: true, source: { kind: "prompt" }, targets: ["t"] } },
  };
  const h = harness({ policy });
  const out = await run(["apply"], h.deps);
  assert.equal(out.exitCode, 2, out.stdout);
  assert.equal(parse(out.stdout).error.code, "dialog_too_long");
  assert.equal(h.human.dialogs.length, 0);
});

test("a KMS key is shown whole minus the arn:aws:kms: prefix: the same suffix in two accounts or regions reads differently", async () => {
  const kms = (account: string, region = "us-east-1", name = "key/1234abcd-12ab-34cd-56ef-1234567890ab") => `arn:aws:kms:${region}:${account}:${name}`;
  const keys = [
    kms("123456789012"),
    kms("999999999999"),
    kms("123456789012", "eu-west-1"),
    kms("123456789012", "us-east-1", "alias/zks"),
    kms("999999999999", "us-east-1", "alias/zks"),
    "alias/zks",
    "1234abcd-12ab-34cd-56ef-1234567890ab",
    // Other partitions drop their whole constant prefix too.
    "arn:aws-cn:kms:cn-north-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab",
  ];
  for (const lang of LANGS) {
    const lines = keys.map((key) => {
      const policy = { version: 1, project: "p", targets: { ssm: { ...AWS_TARGET, kmsKeyId: key } }, variables: { S: { sensitive: true, source: { kind: "generate", format: "password" }, targets: ["ssm"] } } };
      return { key, policy };
    });
    const written: string[] = [];
    for (const { key, policy } of lines) {
      const h = harness({ policy, approve: false, lang });
      assert.equal((await run(["apply"], h.deps)).exitCode, 3);
      const write = h.human.dialogs[0]!.lines.find((l) => l.startsWith("- S "))!;
      assert.ok(write.includes(key.replace(/^arn:aws[a-z-]*:kms:/, "")), `${key} is shown whole: ${write}`);
      assert.ok(!/arn:aws[a-z-]*:kms:/.test(write), "only the constant prefix is dropped");
      written.push(write);
    }
    assert.equal(new Set(written).size, keys.length, `${lang}: every key reads differently`);
  }
});
