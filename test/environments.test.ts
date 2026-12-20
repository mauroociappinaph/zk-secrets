import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { test } from "node:test";
import { run } from "../src/run.ts";
import type { Policy, VariableSpec, TargetConfig } from "../src/policy/types.ts";
import { PolicyError, planOperations, validatePolicy } from "../src/policy/validate.ts";
import { CANARY, fakeHuman, harness, parse, tempDir } from "./helpers.ts";
import { join } from "node:path";

const tokens = { "zks/vercel": "tok-vercel-1" };

const vercelProdTarget = { provider: "vercel", projectId: "prj_1", environments: ["production"] } satisfies TargetConfig;
const devTarget = { provider: "dotenv", path: "/tmp/test/.env.local" } satisfies TargetConfig;
const stagingTarget = { provider: "dotenv", path: "/tmp/test/.env.staging" } satisfies TargetConfig;
const prodTarget = { provider: "dotenv", path: "/tmp/test/.env.prod" } satisfies TargetConfig;

const targets = {
  "vercel-prod": vercelProdTarget,
  dev: devTarget,
  staging: stagingTarget,
  prod: prodTarget,
};

const apiKeyVar = { sensitive: true, source: { kind: "keychain", service: "app", account: "api" }, targets: ["vercel-prod", "dev"] } satisfies VariableSpec;
const dbUrlVar = { sensitive: true, source: { kind: "keychain", service: "app", account: "db" }, targets: ["dev", "staging"] } satisfies VariableSpec;
const publicUrlVar = { sensitive: false, value: "https://example.com", targets: ["vercel-prod"] } satisfies VariableSpec;
const stagingOnlyVar = { sensitive: true, source: { kind: "keychain", service: "app", account: "staging" }, targets: ["staging"] } satisfies VariableSpec;

const variables = {
  API_KEY: apiKeyVar,
  DB_URL: dbUrlVar,
  PUBLIC_URL: publicUrlVar,
  STAGING_ONLY: stagingOnlyVar,
};

const policy: Policy = {
  version: 1,
  project: "test-project",
  targets,
  variables,
  environments: {
    dev: { targets: ["dev"] },
    staging: { targets: ["staging"] },
    prod: { targets: ["vercel-prod", "prod"] },
  },
};

test("policy: environments validates correctly", () => {
  // Valid policy with environments
  const valid = validatePolicy(policy);
  const envs = valid.environments;
  assert.ok(envs);
  assert.deepEqual(Object.keys(envs), ["dev", "staging", "prod"]);

  // Invalid: environment name must match ^[a-z][a-z0-9-]{0,31}$
  assert.throws(
    () => validatePolicy({ ...policy, environments: { Dev: { targets: ["dev"] } } }),
    (err: Error) => err instanceof PolicyError && err.issues.some((i) => i.includes("name must match")),
  );

  // Invalid: target in environment doesn't exist
  assert.throws(
    () => validatePolicy({ ...policy, environments: { dev: { targets: ["nonexistent"] } } }),
    (err: Error) => err instanceof PolicyError && err.issues.some((i) => i.includes("unknown target")),
  );

  // Invalid: environments must be object with targets array
  assert.throws(
    () => validatePolicy({ ...policy, environments: { dev: "not-an-object" } }),
    (err: Error) => err instanceof PolicyError && err.issues.some((i) => i.includes("must be an object with a targets array")),
  );
});

test("planOperations: filters by --env", () => {
  const opsAll = planOperations(policy, {});
  assert.equal(opsAll.length, 6); // all operations

  const opsDev = planOperations(policy, { environment: "dev" });
  assert.equal(opsDev.length, 2); // API_KEY -> dev, DB_URL -> dev
  assert.deepEqual(opsDev.map((o) => `${o.name}->${o.targetKey}`).sort(), ["API_KEY->dev", "DB_URL->dev"]);

  const opsStaging = planOperations(policy, { environment: "staging" });
  assert.equal(opsStaging.length, 2); // DB_URL -> staging, STAGING_ONLY -> staging
  assert.deepEqual(opsStaging.map((o) => `${o.name}->${o.targetKey}`).sort(), ["DB_URL->staging", "STAGING_ONLY->staging"]);

  const opsProd = planOperations(policy, { environment: "prod" });
  assert.equal(opsProd.length, 2); // API_KEY -> vercel-prod, PUBLIC_URL -> vercel-prod
  assert.deepEqual(opsProd.map((o) => `${o.name}->${o.targetKey}`).sort(), ["API_KEY->vercel-prod", "PUBLIC_URL->vercel-prod"]);
});

test("planOperations: --env rejects unknown environment", () => {
  assert.throws(
    () => planOperations(policy, { environment: "unknown" }),
    (err: Error) => err instanceof PolicyError && err.issues.some((i) => i.includes("unknown environment")),
  );
});

test("planOperations: --env combines with --only and --target", () => {
  const ops = planOperations(policy, { environment: "dev", only: ["API_KEY"] });
  assert.equal(ops.length, 1);
  const op = ops[0]!;
  assert.equal(op.name, "API_KEY");
  assert.equal(op.targetKey, "dev");
});

test("CLI: plan accepts --env", async () => {
  const h = harness({ policy });
  const out = await run(["plan", "--env", "dev"], h.deps);
  assert.equal(out.exitCode, 0, out.stdout);
  const body = parse(out.stdout);
  assert.equal(body.operations.length, 2);
});

/** The shared policy with the dev dotenv target moved into an existing temp dir (the sink does not create parent dirs). */
function policyWithWritableDev(base: Policy, path = join(tempDir(), ".env.local")): Policy {
  return { ...base, targets: { ...base.targets, dev: { provider: "dotenv", path } } };
}

test("CLI: apply accepts --env", async () => {
  const devPath = join(tempDir(), ".env.local");
  const h = harness({ policy: policyWithWritableDev(policy, devPath), keychain: { ...tokens, "app/api": CANARY, "app/db": CANARY } });
  const out = await run(["apply", "--env", "dev"], h.deps);
  assert.equal(out.exitCode, 0, out.stdout);
  const body = parse(out.stdout);
  assert.equal(body.results.length, 2);
  assert.ok(readFileSync(devPath, "utf8").includes(CANARY), "the dotenv sink wrote the value");
});

test("CLI: rotate accepts --env", async () => {
  const policyWithGenerate: Policy = {
    ...policyWithWritableDev(policy),
    variables: {
      ...policy.variables,
      GENERATED_KEY: { sensitive: true, source: { kind: "generate", format: "jwt-secret" }, targets: ["dev", "staging"] },
    },
  };
  const h = harness({ policy: policyWithGenerate, keychain: tokens });
  await run(["apply", "--only", "GENERATED_KEY"], h.deps);
  h.fetch.calls.length = 0;
  const out = await run(["rotate", "GENERATED_KEY", "--env", "dev"], h.deps);
  assert.equal(out.exitCode, 0, out.stdout);
  const body = parse(out.stdout);
  assert.equal(body.rotated, "GENERATED_KEY");
  // Only dev should be rotated
  assert.deepEqual(body.results.map((r: any) => r.target), ["dev"]);
});

test("CLI: inventory accepts --env", async () => {
  const h = harness({ policy });
  const out = await run(["inventory", "--env", "dev"], h.deps);
  assert.equal(out.exitCode, 0, out.stdout);
  const body = parse(out.stdout);
  // Only entries for dev target should have renew hints
  const devEntries = body.entries.filter((e: any) => e.target === "dev" && e.status === "never_written");
  assert.ok(devEntries.length > 0);
});

test("CLI: --env rejected on commands that don't support it", async () => {
  const h = harness({ policy });
  const out = await run(["run", "--env", "dev", "--", "echo", "hi"], h.deps);
  assert.equal(out.exitCode, 2, out.stdout);
  assert.match(out.stdout, /option --env is not valid for run/);
});

test("CLI: dev command finds target named 'dev' and runs with its variables", async () => {
  const h = harness({
    policy: {
      ...policy,
      variables: {
        ...policy.variables,
        DEV_VAR: { sensitive: true, source: { kind: "keychain", service: "app", account: "dev" }, targets: ["dev"] },
      },
    },
    keychain: { ...tokens, "app/dev": CANARY, "app/api": CANARY, "app/db": CANARY },
  });
  const out = await run(["dev", "--", "echo", "hello"], h.deps);
  assert.equal(out.exitCode, 0);
  // On success, zks prints nothing; child's stdout ("hello") goes to process stdout
  // Just verify exit code; parsing stdout as JSON would fail due to child output
});

test("CLI: dev command prefers target named 'local' if no 'dev'", async () => {
  const localTarget = { provider: "dotenv", path: "/tmp/test/.env.local" } satisfies TargetConfig;
  const targetsWithoutDev = { staging: stagingTarget, prod: prodTarget, "vercel-prod": vercelProdTarget, local: localTarget };
  const policyLocal: Policy = {
    ...policy,
    targets: targetsWithoutDev,
    variables: { LOCAL_VAR: { sensitive: true, source: { kind: "keychain", service: "app", account: "local" }, targets: ["local"] } },
    environments: { staging: { targets: ["staging"] }, prod: { targets: ["vercel-prod", "prod"] } },
  };
  const h = harness({ policy: policyLocal, keychain: { ...tokens, "app/local": CANARY } });
  const out = await run(["dev", "--", "echo", "hi"], h.deps);
  assert.equal(out.exitCode, 0);
  // On success, zks prints nothing; child's stdout ("hi") goes to process stdout
});

test("CLI: dev command fails if multiple dotenv targets and none named dev/local", async () => {
  const targetsNoDevLocal = { staging: stagingTarget, prod: prodTarget };
  const policyNoDevLocal: Policy = {
    ...policy,
    targets: targetsNoDevLocal,
    variables: {
      STAGING_ONLY: { sensitive: true, source: { kind: "keychain", service: "app", account: "staging" }, targets: ["staging"] },
      DB_URL: { sensitive: true, source: { kind: "keychain", service: "app", account: "db" }, targets: ["staging"] },
    },
    environments: { staging: { targets: ["staging"] } },
  };
  const h = harness({ policy: policyNoDevLocal, keychain: { ...tokens, "app/db": CANARY } });
  const out = await run(["dev", "--", "echo", "hi"], h.deps);
  assert.equal(out.exitCode, 1, out.stdout);
  assert.match(out.stdout, /ambiguous_dotenv_target/);
});

test("CLI: dev command fails if no dotenv target", async () => {
  const vercelOnlyTarget = { provider: "vercel", projectId: "prj_1", environments: ["production"] } satisfies TargetConfig;
  const policyNoDotenv: Policy = {
    ...policy,
    targets: { "vercel-prod": vercelOnlyTarget },
    variables: { PUBLIC_URL: { sensitive: false, value: "https://example.com", targets: ["vercel-prod"] } },
    environments: { prod: { targets: ["vercel-prod"] } },
  };
  const h = harness({ policy: policyNoDotenv, keychain: tokens });
  const out = await run(["dev", "--", "echo", "hi"], h.deps);
  assert.equal(out.exitCode, 1, out.stdout);
  assert.match(out.stdout, /no_dotenv_target/);
});

test("CLI: dev command fails if no variables target the dotenv target", async () => {
  const policyNoVars: Policy = {
    ...policy,
    variables: { API_KEY: { sensitive: true, source: { kind: "keychain", service: "app", account: "api" }, targets: ["vercel-prod"] } },
    environments: { prod: { targets: ["vercel-prod"] } },
  };
  const h = harness({ policy: policyNoVars, keychain: tokens });
  const out = await run(["dev", "--", "echo", "hi"], h.deps);
  assert.equal(out.exitCode, 1, out.stdout);
  assert.match(out.stdout, /no_variables_for_target/);
});

test("CLI: dev command rejects generated variables", async () => {
  const policyGenerated: Policy = {
    ...policy,
    variables: { GEN: { sensitive: true, source: { kind: "generate", format: "jwt-secret" }, targets: ["dev"] } },
  };
  const h = harness({ policy: policyGenerated, keychain: tokens });
  const out = await run(["dev", "--", "echo", "hi"], h.deps);
  assert.equal(out.exitCode, 2, out.stdout);
  assert.match(out.stdout, /run cannot inject generated values/);
});

test("CLI: help documents zks dev", async () => {
  const h = harness({ policy });
  const out = await run(["help"], h.deps);
  assert.match(out.stdout, /zks dev \[--policy FILE\] -- <command>/);
});

test("CLI: help documents --env in plan/apply/rotate/inventory", async () => {
  const h = harness({ policy });
  const out = await run(["help"], h.deps);
  assert.match(out.stdout, /zks plan \[--policy FILE\] \[--only A,B\] \[--target t1,t2\] \[--env ENV\]/);
  assert.match(out.stdout, /zks apply \[--policy FILE\] \[--only A,B\] \[--target t1,t2\] \[--env ENV\]/);
  assert.match(out.stdout, /zks rotate NAME \[--target t1,t2\] \[--env ENV\]/);
  assert.match(out.stdout, /zks inventory \[--project P\] \[--policy FILE\] \[--older-than <N>d\] \[--env ENV\]/);
});