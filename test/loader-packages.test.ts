import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdirSync, readFileSync, readdirSync, symlinkSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { test } from "node:test";
import { tempDir } from "./helpers.ts";

// launcher/loader.mjs finds modules by its own rules. With the real packages of zks it must load what node loads.

const REPO = join(import.meta.dirname, "..");

/** What zks imports from packages, also the providers that the AWS SDK imports only when a profile needs them. */
const SCRIPT = `
import { registerHooks } from "node:module";
import { join } from "node:path";
import { writeFileSync } from "node:fs";
const loaded = new Set();
registerHooks({ load(url, context, next) { const at = url.indexOf("/node_modules/"); if (at >= 0) loaded.add(url.slice(at + 1)); return next(url, context); } });
const failure = (promise) => promise.then(() => "worked", (error) => error.code ?? error.name);
const said = {};
const { SSMClient, GetParameterCommand } = await import("@aws-sdk/client-ssm");
const { SecretsManagerClient, GetSecretValueCommand } = await import("@aws-sdk/client-secrets-manager");
said.ssm = await failure(new SSMClient({ region: "us-east-1", credentials: { accessKeyId: "a", secretAccessKey: "b" } }).send(new GetParameterCommand({ Name: "x" })));
said.sm = await failure(new SecretsManagerClient({ region: "us-east-1", credentials: { accessKeyId: "a", secretAccessKey: "b" } }).send(new GetSecretValueCommand({ SecretId: "x" })));
const { fromNodeProviderChain, fromTemporaryCredentials, fromIni, fromSSO, fromProcess, fromTokenFile } = await import("@aws-sdk/credential-providers");
const role = { roleArn: "arn:aws:iam::123456789012:role/x", RoleArn: "arn:aws:iam::123456789012:role/x" };
for (const profile of ["plain", "process", "sso", "web", "role", "none"]) said["chain " + profile] = await failure(fromNodeProviderChain({ profile })());
said.ini = await failure(fromIni({ profile: "plain" })());
said.sso = await failure(fromSSO({ profile: "sso" })());
said.process = await failure(fromProcess({ profile: "process" })());
said.web = await failure(fromTokenFile({ webIdentityTokenFile: join(process.env.HOME, "token"), ...role })());
said.temporary = await failure(fromTemporaryCredentials({ masterCredentials: { accessKeyId: "a", secretAccessKey: "b" }, params: { ...role, RoleSessionName: "s" }, clientConfig: { region: "us-east-1" } })());
const sodium = (await import("libsodium-wrappers")).default;
await sodium.ready;
const pair = sodium.crypto_box_keypair();
said.sealed = sodium.to_string(sodium.crypto_box_seal_open(sodium.crypto_box_seal("text", pair.publicKey), pair.publicKey, pair.privateKey));
const { default: pg } = await import("pg");
said.pg = await failure(new pg.Client({ host: "127.0.0.1", port: 1, ssl: false }).connect());
const mysql = await import("mysql2/promise");
said.mysql = await failure(mysql.createConnection({ host: "127.0.0.1", port: 1 }));
writeFileSync(process.env.REPORT, JSON.stringify({ said, loaded: [...loaded].sort() }));
process.exit(0);
`;

/** Every file of the packages zks installs in production that can be loaded, by its path in the repository. */
function productionFiles(): Map<string, Buffer> {
  const lock = JSON.parse(readFileSync(join(REPO, "package-lock.json"), "utf8")) as { packages: Record<string, { dev?: boolean }> };
  const files = new Map<string, Buffer>();
  const walk = (folder: string) => {
    for (const entry of readdirSync(folder, { withFileTypes: true })) {
      const path = join(folder, entry.name);
      // A package inside another one has its own line in the lockfile.
      if (entry.isDirectory() && entry.name !== "node_modules") walk(path);
      else if (entry.isFile() && /\.(js|cjs|mjs|json)$/.test(entry.name)) files.set(relative(REPO, path), readFileSync(path));
    }
  };
  for (const [path, { dev }] of Object.entries(lock.packages)) if (path !== "" && dev !== true) walk(join(REPO, path));
  return files;
}

async function runScript(args: string[], root: string, sent?: Buffer): Promise<{ said: Record<string, string>; loaded: string[] }> {
  const home = join(root, "home");
  const report = join(root, sent ? "loader.json" : "node.json");
  // Nothing leaves this machine: every service of AWS is a closed port here.
  const env = {
    HOME: home, PATH: "/usr/bin:/bin", REPORT: report, AWS_REGION: "us-east-1", AWS_EC2_METADATA_DISABLED: "true", AWS_MAX_ATTEMPTS: "1",
    AWS_ENDPOINT_URL: "http://127.0.0.1:1", ZKS_ARCHIVE_FD: "3",
  };
  const child = spawn(process.execPath, ["--disable-warning=ExperimentalWarning", ...args], { cwd: root, env, stdio: ["ignore", "inherit", "pipe", "pipe"] });
  let errors = "";
  child.stderr!.on("data", (chunk: Buffer) => (errors += chunk));
  const pipe = child.stdio[3] as import("node:stream").Writable;
  pipe.on("error", () => undefined);
  pipe.end(sent);
  assert.equal(await new Promise((resolve) => child.once("close", resolve)), 0, errors);
  return JSON.parse(readFileSync(report, "utf8"));
}

test("J5: the real packages of zks load the same files from the memory of the launcher as from disk", { timeout: 120_000 }, async () => {
  const root = tempDir();
  mkdirSync(join(root, "home", ".aws"), { recursive: true });
  writeFileSync(join(root, "home", "token"), "token");
  writeFileSync(join(root, "home", "process.json"), '{"Version":1,"AccessKeyId":"a","SecretAccessKey":"b"}');
  writeFileSync(
    join(root, "home", ".aws", "config"),
    `[profile plain]
aws_access_key_id = a
aws_secret_access_key = b
[profile process]
credential_process = /bin/cat ${join(root, "home", "process.json")}
[profile sso]
sso_session = s
sso_account_id = 123456789012
sso_role_name = r
[sso-session s]
sso_region = us-east-1
sso_start_url = https://example.com/start
[profile web]
web_identity_token_file = ${join(root, "home", "token")}
role_arn = arn:aws:iam::123456789012:role/x
[profile role]
role_arn = arn:aws:iam::123456789012:role/x
source_profile = plain
`,
  );
  writeFileSync(join(root, "script.mjs"), SCRIPT);
  symlinkSync(join(REPO, "node_modules"), join(root, "node_modules"));
  const disk = await runScript([join(root, "script.mjs")], root);

  const app = new Map([
    ["package.json", Buffer.from('{"type":"module"}')],
    ["dist/vault/handoff.js", Buffer.from("export const receive = () => undefined;")],
    ["dist/cli.js", Buffer.from(SCRIPT)],
    ...productionFiles(),
  ]);
  const size = (n: number) => {
    const bytes = Buffer.alloc(4);
    bytes.writeUInt32BE(n);
    return bytes;
  };
  // This folder does not exist: whatever is read from disk is not there.
  const list = Buffer.from(["/nonexistent/zks", ...[...app].map(([name, bytes]) => `${bytes.length} ${name}`)].join("\n"));
  const archive = Buffer.concat([size(list.length), list, ...app.values()]);
  const loader = readFileSync(join(REPO, "launcher", "loader.mjs"), "utf8");
  const memory = await runScript(["--input-type=module", "-e", loader, "--"], root, Buffer.concat([Buffer.from("0"), Buffer.alloc(32), size(archive.length), archive]));

  assert.deepEqual(memory, disk);
  // The script did reach every one: a provider that was not loaded would say something else.
  const { said } = disk;
  assert.deepEqual([said.sealed, said.pg, said.mysql, said.ini, said.process, said["chain process"]], ["text", "ECONNREFUSED", "ECONNREFUSED", "worked", "worked", "worked"]);
  for (const name of ["ini", "sso", "process", "web-identity"]) assert.ok(disk.loaded.some((file) => file.includes(`/credential-provider-${name}/`)), name);
  for (const file of ["mysql2/lib/auth_41.js", "pg/lib/client.js"]) assert.ok(disk.loaded.includes(`node_modules/${file}`), file);
});

test("J5: the test above imports every package that src/ imports", () => {
  const src = join(REPO, "src");
  const wanted = new Set<string>();
  for (const name of readdirSync(src, { recursive: true, encoding: "utf8" })) {
    if (!name.endsWith(".ts")) continue;
    for (const [, statement, specifier] of readFileSync(join(src, name), "utf8").matchAll(/(import\s+type\b[^;]*?from\s*|\bfrom\s*|\bimport\s*\(\s*|^import\s*)"([^"\n]+)"/gm)) {
      if (!statement!.startsWith("import type") && /^@?[a-z][\w./@-]*$/.test(specifier!)) wanted.add(specifier!);
    }
  }
  assert.ok(wanted.has("mysql2/promise") && wanted.has("pg"), [...wanted].join());
  for (const specifier of wanted) assert.ok(SCRIPT.includes(`import("${specifier}")`), `${specifier} is not in the script`);
});
