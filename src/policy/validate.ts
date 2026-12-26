import { isIP } from "node:net";
import { resolve as resolvePath } from "node:path";
import { MAX_TEMPLATE_LENGTH, TemplateSyntaxError, parseTemplate, templateRefs } from "./template.ts";
import {
  GENERATE_FORMATS,
  NETLIFY_CONTEXTS,
  PROVIDERS,
  VERCEL_ENVIRONMENTS,
  type Operation,
  type Policy,
  type SourceKind,
  type SourceSpec,
  type TargetConfig,
  type VariableSpec,
} from "./types.ts";

export const VARIABLE_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
export const TARGET_KEY = /^[a-z0-9][a-z0-9-]{0,62}$/;
export const PROJECT_NAME = /^[A-Za-z0-9._-]{1,64}$/;
const VERCEL_ID = /^[A-Za-z0-9_.-]{1,100}$/;
/** The ids `zks deploy` needs in full: the Vercel CLI takes a team id without "team_" for a user. */
const VERCEL_TEAM_ID = /^team_[A-Za-z0-9_]{1,95}$/;
const VERCEL_PROJECT_ID = /^prj_[A-Za-z0-9_]{1,95}$/;
/**
 * The version of the Vercel CLI whose code was read and that ran with the sandbox of the build. Another one may run
 * code of the project outside it, next to the token (65.11.0 does, with vercel.ts), so it needs the same check first.
 */
const CHECKED_CLI = "48.12.1";
const HTTPS_URL = /^https:\/\/[\x21-\x7E]{1,190}$/;
/** Lower case, at least two labels, no scheme, port, path or trailing dot. */
const DOMAIN_NAME = /^(?=.{4,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const DEPLOY_FIELDS = ["provider", "teamId", "projectId", "branch", "domain", "cli", "variables", "commitVariable", "healthUrl"];
const LOGIN_FIELDS = [
  "recipe", "origin", "url", "user", "userSelector", "passwordSelector", "submitSelector", "successSelector", "from",
  "totpFrom", "codeSelector", "codeSubmitSelector",
];
const GIT_BRANCH = /^[A-Za-z0-9_.\/-]{1,250}$/;
const GITHUB_ENVIRONMENT = /^[A-Za-z0-9_.-]{1,255}$/;
const RAILWAY_ID = /^[A-Za-z0-9-]{1,64}$/;
const NETLIFY_ID = /^[A-Za-z0-9_-]{1,100}$/;
/**
 * Docker endpoints zks can bind to itself: only `unix:///absolute/path` (the sink lstats it).
 * No `ssh://` (resolved through the user's ssh client config) and no `tcp://` (plain HTTP:
 * the sink never has TLS certificates, so the value would travel unencrypted).
 */
const DOCKER_HOST = /^unix:\/\/\/[\x21-\x7e]{1,200}$/;
/** Docker secret names: letters, digits, `_`, `.`, `-`, starting and ending with a letter or digit. */
const DOCKER_SECRET_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,62}[A-Za-z0-9])?$/;
/** A file system path zks shows in the dialog: printable ASCII, at most 200 characters. */
const FILE_PATH = /^[\x20-\x7E]{1,200}$/;
const DOTENV_FILE_NAME = /(^|\/)\.env[A-Za-z0-9_.-]*$/;
const DATABASE_NAME = /^[A-Za-z0-9_][A-Za-z0-9_]{0,63}$/;
const HOST_PATTERN = /^[A-Za-z0-9][A-Za-z0-9.-]{1,253}$/;
/** Admin user of a database: Supabase pooler users carry the project ref after a dot (postgres.<ref>). */
const DB_USER = /^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,62}$/;
const DB_TTL = /^[1-9][0-9]{0,5}[smhd]$/;
const DB_CREDENTIAL_FIELDS = ["kind", "engine", "database", "host", "port", "username", "admin", "ttl", "grants", "tls", "ca", "urlParams", "client"];
const DB_CA_PATH = /^(?=.{1,200}$)[A-Za-z0-9_][A-Za-z0-9_.-]*(?:\/[A-Za-z0-9_][A-Za-z0-9_.-]*)*$/;
/**
 * The only urlParams keys (exact, case-sensitive) per engine. Closed on purpose: clients copy unknown
 * keys into their options (mysql2 `socketPath`, Prisma `socket`, libpq `host`, `options`), which zks
 * cannot vet.
 */
const URL_PARAM_ALLOWED: Record<"postgres" | "mysql", string[]> = {
  postgres: ["sslmode", "sslrootcert", "sslaccept", "application_name", "connect_timeout", "pgbouncer", "connection_limit", "pool_timeout", "schema", "statement_cache_size", "sslcert"],
  mysql: ["ssl-mode", "sslaccept", "ssl", "connection_limit", "pool_timeout", "connectTimeout", "charset", "timezone", "sslcert", "connect_timeout", "socket_timeout"],
};
const URL_PARAM_KEY = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;
/** Printable ASCII without space, `&` and `#`, so a value cannot add a parameter or a fragment. */
const URL_PARAM_VALUE = /^[\x21-\x7E]{0,256}$/;
const LOCAL_HOSTS = ["localhost", "127.0.0.1"];
/**
 * `https://host[:port]` with a lower-case DNS name or IPv4 host, no path; at most 96 characters so
 * the token account (cpanelTokenAccount) stays within the Keychain id limit of 128.
 */
const CPANEL_ORIGIN = /^(?=.{1,96}$)https:\/\/[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*(?::[0-9]{1,5})?$/;
/** cPanel account names: lower-case letters and digits, starting with a letter (never `_`, so the token account is injective). */
const CPANEL_USER = /^[a-z][a-z0-9]{0,31}$/;
const GROUP_NAME = /^[a-z][a-z0-9-]{0,31}$/;
const AWS_PROFILE = /^[A-Za-z0-9_.-]{1,64}$/;
const KMS_KEY_ID = /^(alias\/[A-Za-z0-9\/_-]{1,250}|[0-9a-f-]{36}|arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:(key|alias)\/[A-Za-z0-9\/_-]+)$/;
const KEYCHAIN_ID = /^[A-Za-z0-9_.-]{1,128}$/;
/** At most 200 characters in total, so every approval line stays readable. */
const OP_REF = /^op:\/\/[\x21-\x7E]{1,195}$/;
const DOTENV_PATH = /^(?=.{1,200}$)(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*\/)*\.env[A-Za-z0-9_.-]*$/;
/** Keychain service holding zks's own provider tokens and audit anchor; never a policy source. */
const RESERVED_KEYCHAIN_SERVICE = "zks";
const AWS_REGION = /^[a-z]{2}(-[a-z]+)+-\d$/;
const SSM_PREFIX = /^(?=.{1,200}$)\/([A-Za-z0-9_.-]+\/)*$/;
const SM_PREFIX = /^(?=.{0,200}$)([A-Za-z0-9_.+=@-]+\/)*$/;
const GITHUB_REPO = /^(?=.{1,100}$)[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
/** Path segments GitHub would resolve as directories in an API URL. */
const DOT_SEGMENTS = [".", ".."];
/** Names that would collide with Object.prototype when used as keys, compared in lower case. */
const RESERVED_VARIABLE_NAMES = ["__proto__", "constructor", "prototype"];
const ROLE_ARN = /^arn:aws[a-z-]*:iam::\d{12}:role\/[A-Za-z0-9+=,.@_\/-]+$/;
const GENERATE_MIN_BYTES = 16;
const GENERATE_MAX_BYTES = 512;
export const PASSWORD_MIN_LENGTH = 12;
export const PASSWORD_MAX_LENGTH = 128;
export const PASSWORD_DEFAULT_LENGTH = 32;
export const RSA_DEFAULT_BITS = 3072;
const RSA_BITS = [2048, 3072, 4096];
const PASSWORD_CLASSES = ["lower", "upper", "digits", "symbols"] as const;
/** Options each generate format accepts besides kind and format. */
const FORMAT_OPTIONS: Record<string, string[]> = {
  random: ["bytes", "encoding"],
  uuid: [],
  "jwt-secret": [],
  password: ["length", ...PASSWORD_CLASSES],
  "rsa-private-key": ["bits"],
  "ed25519-private-key": [],
};
const GENERATE_OPTIONS = ["bytes", "encoding", "length", ...PASSWORD_CLASSES, "bits"];
const PRIVATE_KEY_FORMATS = ["rsa-private-key", "ed25519-private-key"];
const SOURCE_KINDS = ["op", "keychain", "prompt", "clipboard", "generate", "dotenv", "public-key", "template", "db-credential"];

export class PolicyError extends Error {
  readonly issues: string[];
  constructor(issues: string[]) {
    super(`invalid policy: ${issues.join("; ")}`);
    this.issues = issues;
  }
}

type Json = Record<string, unknown>;

const isObject = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);

/** Validates untrusted JSON into a Policy or throws PolicyError listing every issue. */
export function validatePolicy(input: unknown): Policy {
  const issues: string[] = [];
  if (!isObject(input)) throw new PolicyError(["policy: must be a JSON object"]);

  if (input.version !== 1) issues.push("version: must be 1");
  if (typeof input.project !== "string" || !PROJECT_NAME.test(input.project)) {
    issues.push(`project: must match ${PROJECT_NAME}`);
  }

  const targets = isObject(input.targets) ? input.targets : {};
  if (!isObject(input.targets)) issues.push("targets: must be an object");
  for (const [key, target] of Object.entries(targets)) {
    if (!TARGET_KEY.test(key)) issues.push(`targets.${key}: key must match ${TARGET_KEY}`);
    validateTarget(`targets.${key}`, target, issues);
  }

  if (input.environments !== undefined) {
    if (!isObject(input.environments)) {
      issues.push("environments: must be an object");
    } else {
      for (const [envName, env] of Object.entries(input.environments)) {
        if (!/^[a-z][a-z0-9-]{0,31}$/.test(envName)) {
          issues.push(`environments.${envName}: name must match ^[a-z][a-z0-9-]{0,31}$`);
        }
        if (!isObject(env) || !Array.isArray(env.targets)) {
          issues.push(`environments.${envName}: must be an object with a targets array`);
        } else {
          for (const targetKey of env.targets) {
            if (!Object.hasOwn(targets, targetKey)) {
              issues.push(`environments.${envName}.targets: unknown target "${targetKey}"`);
            }
          }
        }
      }
    }
  }

  const variables = isObject(input.variables) ? input.variables : {};
  if (!isObject(input.variables)) issues.push("variables: must be an object");
  for (const [name, spec] of Object.entries(variables)) {
    validateVariable(name, spec, targets, variables, issues);
  }
  validateCycles(variables, issues);
  if (input.logins !== undefined) validateLogins(input.logins, issues);
  if (input.deploy !== undefined) validateDeploy(input.deploy, input as unknown as Policy, variables, issues);

  if (issues.length > 0) throw new PolicyError(issues);
  return input as unknown as Policy;
}

/** The shape only; what each field may hold is checked as the flag it stands for (checkLogins). */
function validateLogins(logins: unknown, issues: string[]): void {
  if (!isObject(logins)) {
    issues.push("logins: must be an object");
    return;
  }
  for (const [name, login] of Object.entries(logins)) {
    if (!TARGET_KEY.test(name)) issues.push(`logins.${name}: name must match ${TARGET_KEY}`);
    if (!isObject(login)) {
      issues.push(`logins.${name}: must be an object`);
      continue;
    }
    for (const [field, value] of Object.entries(login)) {
      if (!LOGIN_FIELDS.includes(field)) issues.push(`logins.${name}.${field}: unknown field`);
      else if (typeof value !== "string") issues.push(`logins.${name}.${field}: must be a string`);
    }
  }
}

function validateDeploy(deploy: unknown, policy: Policy, variables: Json, issues: string[]): void {
  if (!isObject(deploy)) {
    issues.push("deploy: must be an object");
    return;
  }
  for (const key of Object.keys(deploy)) if (!DEPLOY_FIELDS.includes(key)) issues.push(`deploy.${key}: unknown field`);
  if (deploy.provider !== "vercel") issues.push('deploy.provider: must be "vercel"');
  requireString("deploy.teamId", deploy.teamId, VERCEL_TEAM_ID, issues);
  requireString("deploy.projectId", deploy.projectId, VERCEL_PROJECT_ID, issues);
  if (typeof deploy.branch !== "string" || !GIT_BRANCH.test(deploy.branch) || deploy.branch.includes("..")) {
    issues.push(`deploy.branch: must match ${GIT_BRANCH} without ".."`);
  }
  if (typeof deploy.domain !== "string" || !DOMAIN_NAME.test(deploy.domain)) {
    issues.push('deploy.domain: must be a bare host name in lower case, the production domain of the project, for example "www.example.com"');
  }
  if (deploy.cli !== CHECKED_CLI) issues.push(`deploy.cli: must be "${CHECKED_CLI}", the version of the Vercel CLI zks deploy was checked with`);
  if (!Array.isArray(deploy.variables)) {
    issues.push("deploy.variables: must be a list of variable names of this policy (it may be empty)");
  } else {
    for (const [i, name] of deploy.variables.entries()) {
      if (typeof name !== "string" || !Object.hasOwn(variables, name)) issues.push(`deploy.variables: unknown variable "${String(name)}"`);
      else if (deploy.variables.indexOf(name) !== i) issues.push(`deploy.variables: "${name}" is repeated`);
      // Following the sources reads a malformed variable as one without a source, so every issue is listed at once.
      else if (usesClipboard(policy, name)) issues.push(`deploy.variables: "${name}" reads the clipboard; store the value first (zks capture clipboard)`);
      else if (policy.variables[name]?.source?.kind === "generate" || generatedDependencies(policy, name).length > 0) {
        issues.push(`deploy.variables: "${name}" is generated by zks; its value exists only at its destinations`);
      }
    }
  }
  optionalString("deploy.commitVariable", deploy.commitVariable, VARIABLE_NAME, issues);
  if (typeof deploy.commitVariable === "string" && Object.hasOwn(variables, deploy.commitVariable)) {
    issues.push(`deploy.commitVariable: "${deploy.commitVariable}" is already a variable of this policy`);
  }
  if (deploy.healthUrl !== undefined && !isPlainHttpsUrl(deploy.healthUrl)) {
    issues.push("deploy.healthUrl: must be an https:// address of at most 198 characters, without user or password");
  }
}

function isPlainHttpsUrl(value: unknown): boolean {
  if (typeof value !== "string" || !HTTPS_URL.test(value) || !URL.canParse(value)) return false;
  const url = new URL(value);
  return url.username === "" && url.password === "";
}

function requireString(path: string, value: unknown, pattern: RegExp, issues: string[]): void {
  if (typeof value !== "string" || !pattern.test(value)) issues.push(`${path}: must match ${pattern}`);
}

function optionalString(path: string, value: unknown, pattern: RegExp, issues: string[]): void {
  if (value !== undefined) requireString(path, value, pattern, issues);
}

function validateTarget(path: string, target: unknown, issues: string[]): void {
  if (!isObject(target)) {
    issues.push(`${path}: must be an object`);
    return;
  }
  const provider = target.provider;
  if (typeof provider !== "string" || !(PROVIDERS as readonly string[]).includes(provider)) {
    issues.push(`${path}.provider: must be one of ${PROVIDERS.join(", ")}`);
    return;
  }
  switch (provider) {
    case "vercel": {
      requireString(`${path}.projectId`, target.projectId, VERCEL_ID, issues);
      optionalString(`${path}.teamId`, target.teamId, VERCEL_ID, issues);
      if (
        target.gitBranch !== undefined &&
        (typeof target.gitBranch !== "string" || !GIT_BRANCH.test(target.gitBranch) || target.gitBranch.includes(".."))
      ) {
        issues.push(`${path}.gitBranch: must match ${GIT_BRANCH} without ".."`);
      }
      const envs = target.environments;
      if (
        !Array.isArray(envs) ||
        envs.length === 0 ||
        !envs.every((e) => (VERCEL_ENVIRONMENTS as readonly unknown[]).includes(e))
      ) {
        issues.push(`${path}.environments: must be a non-empty subset of ${VERCEL_ENVIRONMENTS.join(", ")}`);
      }
      break;
    }
    case "aws-ssm":
    case "aws-sm": {
      requireString(`${path}.region`, target.region, AWS_REGION, issues);
      requireString(`${path}.prefix`, target.prefix, provider === "aws-ssm" ? SSM_PREFIX : SM_PREFIX, issues);
      optionalString(`${path}.profile`, target.profile, AWS_PROFILE, issues);
      optionalString(`${path}.roleArn`, target.roleArn, ROLE_ARN, issues);
      optionalString(`${path}.kmsKeyId`, target.kmsKeyId, KMS_KEY_ID, issues);
      break;
    }
    case "github":
      requireString(`${path}.repo`, target.repo, GITHUB_REPO, issues);
      if (typeof target.repo === "string" && GITHUB_REPO.test(target.repo) && target.repo.split("/").some((s) => DOT_SEGMENTS.includes(s))) {
        issues.push(`${path}.repo: owner and name must not be "." or ".."`);
      }
      optionalString(`${path}.environment`, target.environment, GITHUB_ENVIRONMENT, issues);
      if (typeof target.environment === "string" && DOT_SEGMENTS.includes(target.environment)) {
        issues.push(`${path}.environment: must not be "." or ".."`);
      }
      break;
    case "railway":
      requireString(`${path}.projectId`, target.projectId, RAILWAY_ID, issues);
      requireString(`${path}.environmentId`, target.environmentId, RAILWAY_ID, issues);
      optionalString(`${path}.serviceId`, target.serviceId, RAILWAY_ID, issues);
      if (target.tokenType !== undefined && target.tokenType !== "account" && target.tokenType !== "project") {
        issues.push(`${path}.tokenType: must be "account" or "project"`);
      }
      if (target.skipDeploys !== undefined && typeof target.skipDeploys !== "boolean") {
        issues.push(`${path}.skipDeploys: must be a boolean`);
      }
      break;
    case "supabase":
      requireString(`${path}.projectRef`, target.projectRef, /^[a-z0-9]{20}$/, issues);
      break;
    case "netlify":
      requireString(`${path}.accountId`, target.accountId, NETLIFY_ID, issues);
      optionalString(`${path}.siteId`, target.siteId, NETLIFY_ID, issues);
      if (!(NETLIFY_CONTEXTS as readonly unknown[]).includes(target.context)) {
        issues.push(`${path}.context: must be one of ${NETLIFY_CONTEXTS.join(", ")}`);
      }
      break;
    case "docker-swarm":
      if (typeof target.host !== "string" || !DOCKER_HOST.test(target.host)) {
        issues.push(`${path}.host: must be unix:///path to a real docker socket`);
      }
      if (target.replace !== undefined && typeof target.replace !== "boolean") issues.push(`${path}.replace: must be a boolean`);
      break;
    case "compose":
      if (typeof target.dir !== "string" || !FILE_PATH.test(target.dir)) issues.push(`${path}.dir: must be a path of 1 to 200 printable characters`);
      break;
    case "dotenv":
      if (typeof target.path !== "string" || !FILE_PATH.test(target.path) || !DOTENV_FILE_NAME.test(target.path)) {
        issues.push(`${path}.path: must be a path of 1 to 200 printable characters to a .env* file`);
      }
      break;
    case "cpanel":
      if (typeof target.origin !== "string" || !isCpanelOrigin(target.origin)) {
        issues.push(`${path}.origin: must be an https:// origin with a lower-case host and an optional port, no path, at most 96 characters`);
      }
      requireString(`${path}.user`, target.user, CPANEL_USER, issues);
      if (
        typeof target.path !== "string" ||
        !FILE_PATH.test(target.path) ||
        !target.path.startsWith("/") ||
        !DOTENV_FILE_NAME.test(target.path) ||
        target.path.split("/").some((s) => DOT_SEGMENTS.includes(s))
      ) {
        issues.push(`${path}.path: must be an absolute path of 1 to 200 printable characters to a .env* file, without . or .. segments`);
      }
      break;
  }
}

/** A cPanel target origin as the policy accepts it (also the origin a cPanel token account encodes). */
export function isCpanelOrigin(origin: string): boolean {
  return CPANEL_ORIGIN.test(origin) && isCanonicalOrigin(origin);
}

/** A cPanel account name as the policy accepts it. */
export function isCpanelUser(user: string): boolean {
  return CPANEL_USER.test(user);
}

/** The URL parser keeps it unchanged: a valid port and no default port written out (`:443`). */
function isCanonicalOrigin(origin: string): boolean {
  try {
    return new URL(origin).origin === origin;
  } catch {
    return false;
  }
}

function validateGenerate(path: string, source: Json, issues: string[]): void {
  const format = source.format ?? "random";
  if (typeof format !== "string" || !(GENERATE_FORMATS as readonly string[]).includes(format)) {
    issues.push(`${path}.format: must be one of ${GENERATE_FORMATS.join(", ")}`);
    return;
  }
  const allowed = FORMAT_OPTIONS[format] as string[];
  for (const option of GENERATE_OPTIONS) {
    if (source[option] !== undefined && !allowed.includes(option)) issues.push(`${path}.${option}: is not valid for format "${format}"`);
  }
  switch (format) {
    case "random": {
      const bytes = source.bytes ?? 32;
      if (!Number.isInteger(bytes) || (bytes as number) < GENERATE_MIN_BYTES || (bytes as number) > GENERATE_MAX_BYTES) {
        issues.push(`${path}.bytes: must be an integer between ${GENERATE_MIN_BYTES} and ${GENERATE_MAX_BYTES}`);
      }
      if (source.encoding !== undefined && source.encoding !== "base64url" && source.encoding !== "hex") {
        issues.push(`${path}.encoding: must be "base64url" or "hex"`);
      }
      break;
    }
    case "password": {
      const length = source.length ?? PASSWORD_DEFAULT_LENGTH;
      if (!Number.isInteger(length) || (length as number) < PASSWORD_MIN_LENGTH || (length as number) > PASSWORD_MAX_LENGTH) {
        issues.push(`${path}.length: must be an integer between ${PASSWORD_MIN_LENGTH} and ${PASSWORD_MAX_LENGTH}`);
      }
      let enabled = 0;
      for (const cls of PASSWORD_CLASSES) {
        const value = source[cls] ?? true;
        if (typeof value !== "boolean") issues.push(`${path}.${cls}: must be true or false`);
        else if (value) enabled++;
      }
      if (enabled === 0 && PASSWORD_CLASSES.every((cls) => typeof (source[cls] ?? true) === "boolean")) {
        issues.push(`${path}: password needs at least one of ${PASSWORD_CLASSES.join(", ")}`);
      }
      break;
    }
    case "rsa-private-key":
      if (source.bits !== undefined && !RSA_BITS.includes(source.bits as number)) issues.push(`${path}.bits: must be 2048, 3072 or 4096`);
      break;
  }
}

function isPrivateKeySource(spec: unknown): boolean {
  return isObject(spec) && isObject(spec.source) && spec.source.kind === "generate" && PRIVATE_KEY_FORMATS.includes(spec.source.format as string);
}

/** Variables another variable's source reads: template references and the private key of a public-key. */
export function dependenciesOf(source: SourceSpec | undefined): string[] {
  if (source?.kind === "public-key") return [source.of];
  if (source?.kind === "template") {
    try {
      return templateRefs(parseTemplate(source.template));
    } catch {
      return [];
    }
  }
  return [];
}

/** What the values of `names` are made of: each of them and every variable they are derived from, without its targets. */
export function valueSpecs(policy: Policy, names: string[]): Array<[name: string, sensitive: boolean, source: SourceSpec | null, value: string | null]> {
  const used = new Set(names);
  for (const name of used) for (const dep of dependenciesOf(policy.variables[name]?.source)) used.add(dep);
  return [...used].map((name) => {
    const { sensitive, source, value } = policy.variables[name] as VariableSpec;
    return [name, sensitive, source ?? null, value ?? null];
  });
}

/** Reports each reference cycle once, at the variable where it is first entered. */
function validateCycles(variables: Json, issues: string[]): void {
  const state = new Map<string, "visiting" | "done">();
  const stack: string[] = [];
  const deps = (name: string): string[] => {
    const spec = variables[name];
    if (!isObject(spec) || !isObject(spec.source) || (spec.source.kind !== "template" && spec.source.kind !== "public-key")) return [];
    if (spec.source.kind === "public-key" && typeof spec.source.of !== "string") return [];
    if (spec.source.kind === "template" && typeof spec.source.template !== "string") return [];
    return dependenciesOf(spec.source as unknown as SourceSpec).filter((d) => d !== name && Object.hasOwn(variables, d));
  };
  const visit = (name: string): void => {
    state.set(name, "visiting");
    stack.push(name);
    for (const dep of deps(name)) {
      if (state.get(dep) === "visiting") {
        const cycle = [...stack.slice(stack.indexOf(dep)), dep];
        issues.push(`variables.${dep}.source.template: reference cycle ${cycle.join(" -> ")}`);
      } else if (!state.has(dep)) {
        visit(dep);
      }
    }
    stack.pop();
    state.set(name, "done");
  };
  for (const name of Object.keys(variables)) if (!state.has(name)) visit(name);
}

function validateSource(path: string, name: string, source: unknown, variables: Json, issues: string[]): void {
  if (!isObject(source)) {
    issues.push(`${path}: must be an object`);
    return;
  }
  switch (source.kind) {
    case "op":
      if (typeof source.ref !== "string" || !OP_REF.test(source.ref)) {
        issues.push(`${path}.ref: must be an op:// reference`);
      }
      break;
    case "keychain":
      if (typeof source.service === "string" && source.service.toLowerCase() === RESERVED_KEYCHAIN_SERVICE) {
        issues.push(`${path}.service: "${RESERVED_KEYCHAIN_SERVICE}" is reserved for zks provider tokens`);
      } else {
        requireString(`${path}.service`, source.service, KEYCHAIN_ID, issues);
      }
      requireString(`${path}.account`, source.account, KEYCHAIN_ID, issues);
      break;
    case "prompt":
      break;
    case "clipboard": {
      // The first read clears the clipboard, so a second variable would always find it empty.
      const first = Object.keys(variables).find((key) => {
        const spec = variables[key];
        return isObject(spec) && isObject(spec.source) && spec.source.kind === "clipboard";
      });
      if (first !== name) issues.push(`${path}: only one variable can use the clipboard source`);
      break;
    }
    case "generate":
      validateGenerate(path, source, issues);
      break;
    case "public-key": {
      const of = source.of;
      if (typeof of !== "string" || !VARIABLE_NAME.test(of) || of === name) issues.push(`${path}.of: must name another variable`);
      else if (!Object.hasOwn(variables, of)) issues.push(`${path}.of: unknown variable "${of}"`);
      else if (!isPrivateKeySource(variables[of])) {
        issues.push(`${path}.of: "${of}" must use a generate rsa-private-key or ed25519-private-key source`);
      }
      break;
    }
    case "template": {
      const text = source.template;
      if (typeof text !== "string" || text.length === 0 || text.length > MAX_TEMPLATE_LENGTH) {
        issues.push(`${path}.template: must be a string of 1 to ${MAX_TEMPLATE_LENGTH} characters`);
        break;
      }
      let refs: string[];
      try {
        refs = templateRefs(parseTemplate(text));
      } catch (error) {
        if (!(error instanceof TemplateSyntaxError)) throw error;
        issues.push(`${path}.template: ${error.message}`);
        break;
      }
      if (refs.length === 0) issues.push(`${path}.template: must reference at least one variable`);
      for (const ref of refs) {
        if (ref === name) issues.push(`${path}.template: references itself`);
        else if (!Object.hasOwn(variables, ref)) issues.push(`${path}.template: unknown variable "${ref}"`);
      }
      break;
    }
    case "dotenv":
      if (typeof source.path !== "string" || !DOTENV_PATH.test(source.path) || source.path.split("/").includes("..")) {
        issues.push(`${path}.path: must be a relative .env* file inside the project`);
      }
      optionalString(`${path}.key`, source.key, VARIABLE_NAME, issues);
      break;
    case "db-credential":
      validateDbCredential(path, source, issues);
      break;
    default:
      issues.push(`${path}.kind: must be one of ${SOURCE_KINDS.join(", ")}`);
  }
}

function validateDbCredential(path: string, source: Json, issues: string[]): void {
  if ("password" in source) {
    issues.push(`${path}.password: not allowed; store the admin password in the Keychain and name it with "admin": { "service", "account" }`);
  }
  for (const key of Object.keys(source)) {
    if (key !== "password" && !DB_CREDENTIAL_FIELDS.includes(key)) issues.push(`${path}.${key}: unknown field`);
  }
  if (source.engine !== undefined && source.engine !== "postgres" && source.engine !== "mysql") {
    issues.push(`${path}.engine: must be "postgres" or "mysql"`);
  }
  requireString(`${path}.database`, source.database, DATABASE_NAME, issues);
  requireString(`${path}.host`, source.host, HOST_PATTERN, issues);
  if (source.port !== undefined && !(Number.isInteger(source.port) && (source.port as number) >= 1 && (source.port as number) <= 65535)) {
    issues.push(`${path}.port: must be an integer from 1 to 65535`);
  }
  requireString(`${path}.username`, source.username, DB_USER, issues);
  if (!isObject(source.admin)) {
    issues.push(`${path}.admin: must be the Keychain item with the admin password: { "service", "account" }`);
  } else {
    if (typeof source.admin.service === "string" && source.admin.service.toLowerCase() === RESERVED_KEYCHAIN_SERVICE) {
      issues.push(`${path}.admin.service: "${RESERVED_KEYCHAIN_SERVICE}" is reserved for zks provider tokens`);
    } else {
      requireString(`${path}.admin.service`, source.admin.service, KEYCHAIN_ID, issues);
    }
    requireString(`${path}.admin.account`, source.admin.account, KEYCHAIN_ID, issues);
    for (const key of Object.keys(source.admin)) {
      if (key !== "service" && key !== "account") issues.push(`${path}.admin.${key}: unknown field`);
    }
  }
  optionalString(`${path}.ttl`, source.ttl, DB_TTL, issues);
  if (source.grants !== undefined && source.grants !== "read" && source.grants !== "write") {
    issues.push(`${path}.grants: must be "read" or "write"`);
  }
  if (source.tls !== undefined && source.tls !== "require" && source.tls !== "disable") {
    issues.push(`${path}.tls: must be "require" or "disable"`);
  } else if (source.tls === "disable" && !LOCAL_HOSTS.includes(String(source.host))) {
    issues.push(`${path}.tls: "disable" is only allowed for ${LOCAL_HOSTS.join(" or ")}`);
  }
  if ((source.engine ?? "postgres") === "mysql" && source.tls !== "disable" && typeof source.host === "string" && isIP(source.host.replace(/^\[|\]$/g, ""))) {
    issues.push(`${path}.host: MySQL TLS cannot verify an IP address before login (mysql2 compares it with "localhost"); use the DNS name in the server certificate`);
  }
  if (source.ca !== undefined) {
    if (typeof source.ca !== "string" || !DB_CA_PATH.test(source.ca) || source.ca.split("/").some((part) => part === "." || part === "..")) {
      issues.push(`${path}.ca: must be a relative path to a PEM file inside the project`);
    } else if (source.tls === "disable") {
      issues.push(`${path}.ca: is only valid with tls "require"`);
    }
  }
  if (source.client !== undefined) {
    // client "prisma" only changes PostgreSQL's verified TLS form, so it needs postgres and TLS.
    if (source.client !== "prisma") issues.push(`${path}.client: must be "prisma"`);
    else if (source.engine === "mysql") issues.push(`${path}.client: "prisma" only changes the PostgreSQL TLS form; MySQL urlParams already cover Prisma (sslaccept=strict)`);
    else if (source.tls === "disable") issues.push(`${path}.client: "prisma" only applies with tls "require"`);
  }
  if (source.urlParams !== undefined) {
    if (!isObject(source.urlParams)) {
      issues.push(`${path}.urlParams: must be an object of string values`);
    } else {
      const before = issues.length;
      const engine = source.engine === "mysql" ? "mysql" : "postgres";
      const allowed = URL_PARAM_ALLOWED[engine];
      for (const [key, value] of Object.entries(source.urlParams)) {
        const exact = allowed.find((name) => name.toLowerCase() === key.toLowerCase());
        if (!URL_PARAM_KEY.test(key)) issues.push(`${path}.urlParams.${key}: name must match ${URL_PARAM_KEY}`);
        else if (!allowed.includes(key)) {
          issues.push(`${path}.urlParams.${key}: not an allowed parameter for ${engine}${exact ? ` (did you mean "${exact}"?)` : ""}; allowed: ${allowed.join(", ")}`);
        } else if (typeof value !== "string" || !URL_PARAM_VALUE.test(value) || /[&#]/.test(value)) {
          issues.push(`${path}.urlParams.${key}: must be printable ASCII without "&", "#" or spaces, at most 256 characters`);
        }
      }
      const prisma = source.client === "prisma";
      if (issues.length === before && source.tls !== "disable" && !keepsVerifiedTls(source.urlParams as Record<string, string>, { mysql: source.engine === "mysql", prisma })) {
        issues.push(
          source.engine === "mysql"
            ? `${path}.urlParams: must keep verified TLS: ssl-mode=VERIFY_IDENTITY, sslaccept=strict, or ssl={"rejectUnauthorized":true,"verifyIdentity":true}`
            : prisma
              ? `${path}.urlParams: must keep verified TLS: for client "prisma", sslmode=require with sslaccept=strict (Prisma's engine treats verify-full as prefer and checks nothing)`
              : `${path}.urlParams: must keep verified TLS: sslmode=verify-full (with sslaccept=strict if sslaccept is given); Prisma's sslmode=require form needs "client": "prisma"`,
        );
      }
    }
  }
}

function validateVariable(name: string, spec: unknown, targets: Json, variables: Json, issues: string[]): void {
  const path = `variables.${name}`;
  if (RESERVED_VARIABLE_NAMES.includes(name.toLowerCase())) issues.push(`${path}: name is reserved`);
  else if (!VARIABLE_NAME.test(name)) issues.push(`${path}: name must match ${VARIABLE_NAME}`);
  if (!isObject(spec)) {
    issues.push(`${path}: must be an object`);
    return;
  }
  if (typeof spec.sensitive !== "boolean") issues.push(`${path}.sensitive: must be true or false`);
  if (spec.description !== undefined && typeof spec.description !== "string") {
    issues.push(`${path}.description: must be a string`);
  }

  if (spec.sensitive === true && spec.value !== undefined) {
    issues.push(`${path}.value: is not allowed when sensitive is true; use a source`);
  }
  if (spec.value !== undefined && typeof spec.value !== "string") issues.push(`${path}.value: must be a string`);
  if (spec.source === undefined && spec.value === undefined) issues.push(`${path}: needs a source or a value`);
  if (spec.source !== undefined && spec.value !== undefined) issues.push(`${path}: use either source or value, not both`);
  // A public key is the one derived value that is not secret.
  if (spec.source !== undefined && spec.sensitive === false && !(isObject(spec.source) && spec.source.kind === "public-key")) {
    issues.push(`${path}.sensitive: must be true when a source is used; only literal values can be non-sensitive`);
  }
  if (spec.source !== undefined) validateSource(`${path}.source`, name, spec.source, variables, issues);

  if (!Array.isArray(spec.targets) || spec.targets.length === 0) {
    issues.push(`${path}.targets: must be a non-empty list of target keys`);
    return;
  }
  for (const key of spec.targets) {
    const target = typeof key === "string" && Object.hasOwn(targets, key) ? targets[key] : undefined;
    if (!isObject(target)) {
      issues.push(`${path}.targets: unknown target "${String(key)}"`);
      continue;
    }
    if (target.provider === "supabase" && name.toUpperCase().startsWith("SUPABASE_")) {
      issues.push(`${path}: Supabase reserves the SUPABASE_ prefix`);
    }
    if (
      target.provider === "vercel" &&
      spec.sensitive === true &&
      Array.isArray(target.environments) &&
      target.environments.includes("development")
    ) {
      issues.push(`${path}: Vercel sensitive variables cannot target development (target "${key}")`);
    }
    if (target.provider === "docker-swarm" && VARIABLE_NAME.test(name) && !DOCKER_SECRET_NAME.test(name)) {
      issues.push(`${path}: docker secret names must start and end with a letter or digit (target "${key}")`);
    }
  }

  if (spec.group !== undefined) {
    if (typeof spec.group !== "string" || !GROUP_NAME.test(spec.group)) {
      issues.push(`${path}.group: must match ${GROUP_NAME}`);
    }
  }
}

export function sourceKindOf(spec: VariableSpec): SourceKind {
  return spec.source ? spec.source.kind : "literal";
}

export interface Selection {
  only?: string[];
  targets?: string[];
  /** Filter to targets in this environment (from policy.environments). */
  environment?: string;
  /** Filter to variables with this group tag. */
  group?: string;
}

/** Expands variables × targets into operations, filtered by --only, --target and --env. */
export function planOperations(policy: Policy, selection: Selection = {}): Operation[] {
  const unknownNames = (selection.only ?? []).filter((n) => !Object.hasOwn(policy.variables, n));
  const unknownTargets = (selection.targets ?? []).filter((t) => !Object.hasOwn(policy.targets, t));
  const issues = [
    ...unknownNames.map((n) => `--only: unknown variable "${n}"`),
    ...unknownTargets.map((t) => `--target: unknown target "${t}"`),
  ];
  if (selection.environment !== undefined) {
    const env = policy.environments?.[selection.environment];
    if (!env) issues.push(`--env: unknown environment "${selection.environment}"`);
  }
  if (issues.length > 0) throw new PolicyError(issues);

  // If environment is specified, restrict targets to those in that environment.
  const envTargets = selection.environment
    ? new Set(policy.environments?.[selection.environment]?.targets ?? [])
    : null;

  const selected = (name: string, variable: VariableSpec) =>
    (!selection.only || selection.only.includes(name)) &&
    (!selection.group || variable.group === selection.group) &&
    variable.targets.some((t) => (envTargets ? envTargets.has(t) : !selection.targets || selection.targets.includes(t)));
  const written = new Set(Object.entries(policy.variables).filter(([n, v]) => selected(n, v)).map(([n]) => n));
  for (const name of written) {
    for (const dep of generatedDependencies(policy, name)) {
      if (!written.has(dep)) {
        issues.push(`selection: ${name} uses ${dep}, a generated value this selection does not write; select it too`);
      }
    }
  }
  if (issues.length > 0) throw new PolicyError(issues);

  const ops: Operation[] = [];
  for (const [name, variable] of Object.entries(policy.variables)) {
    if (selection.only && !selection.only.includes(name)) continue;
    for (const targetKey of variable.targets) {
      if (selection.targets && !selection.targets.includes(targetKey)) continue;
      if (envTargets && !envTargets.has(targetKey)) continue;
      const target = policy.targets[targetKey] as TargetConfig;
      ops.push({ name, targetKey, target, variable, sourceKind: sourceKindOf(variable) });
    }
  }
  return ops;
}

/** Generated variables a variable's value is derived from, directly or through other derived variables. */
export function generatedDependencies(policy: Policy, name: string): string[] {
  const found: string[] = [];
  const seen = new Set<string>([name]);
  const walk = (current: string): void => {
    for (const dep of dependenciesOf(policy.variables[current]?.source)) {
      if (seen.has(dep)) continue;
      seen.add(dep);
      if (policy.variables[dep]?.source?.kind === "generate") found.push(dep);
      walk(dep);
    }
  };
  walk(name);
  return found;
}

/** True when a variable's value is read from the clipboard, directly or through the variables it is derived from. */
export function usesClipboard(policy: Policy, name: string): boolean {
  const seen = new Set<string>();
  const walk = (current: string): boolean => {
    if (seen.has(current)) return false;
    seen.add(current);
    const source = policy.variables[current]?.source;
    if (source?.kind === "clipboard") return true;
    return dependenciesOf(source).some(walk);
  };
  return walk(name);
}

/** Variables whose value is derived from name, directly or through other derived variables, in policy order. */
export function dependentsOf(policy: Policy, name: string): string[] {
  const found = new Set<string>();
  let grew = true;
  while (grew) {
    grew = false;
    for (const [candidate, spec] of Object.entries(policy.variables)) {
      if (candidate === name || found.has(candidate)) continue;
      if (dependenciesOf(spec.source).some((dep) => dep === name || found.has(dep))) {
        found.add(candidate);
        grew = true;
      }
    }
  }
  return Object.keys(policy.variables).filter((n) => found.has(n));
}

const ROTATES = " - NEW value on every apply";

/** Human text for a source; dotenv paths are shown resolved against cwd, as zks will read them. */
export function describeSource(source: SourceSpec | undefined, cwd: string): string {
  if (!source) return "literal";
  switch (source.kind) {
    case "op":
      return `1Password ${source.ref}`;
    case "keychain":
      return `Keychain ${source.service}/${source.account}`;
    case "prompt":
      return "typed by you in a hidden dialog";
    case "clipboard":
      return "the clipboard (cleared once used, if unchanged)";
    case "generate":
      switch (source.format ?? "random") {
        case "random":
          return `NEW random value (${source.bytes ?? 32} bytes) - rotates on every apply`;
        case "password":
          return `generate password(${source.length ?? PASSWORD_DEFAULT_LENGTH})${ROTATES}`;
        case "rsa-private-key":
          return `generate rsa-private-key(${source.bits ?? RSA_DEFAULT_BITS})${ROTATES}`;
        default:
          return `generate ${source.format}${ROTATES}`;
      }
    case "dotenv":
      return `dotenv ${resolvePath(cwd, source.path)}${source.key ? `#${source.key}` : ""}`;
    case "db-credential":
      return `db-credential ${source.engine ?? "postgres"} ${source.database}@${source.host}${source.port ? ":" + source.port : ""} admin=${source.username} ttl=${source.ttl ?? "1h"} grants=${source.grants ?? "read"} tls=${source.tls ?? "require"}`;
    case "public-key":
      return `public-key of ${source.of}`;
    case "template":
      return `template(${dependenciesOf(source).join(", ")})`;
  }
}

/**
 * With tls "require", the delivered URL must ask its client for verified TLS (certificate and host
 * name): every TLS key present must verify, and at least one must be present. Keys are exact (the
 * caller already refused case variants).
 */
function keepsVerifiedTls(params: Record<string, string>, client: { mysql: boolean; prisma: boolean }): boolean {
  if (!client.mysql) {
    // Prisma's Rust engine (the Prisma 6 app, and the Prisma CLI of every version) treats verify-full as
    // "prefer" and checks nothing; it verifies the chain and host name only with sslmode=require plus
    // sslaccept=strict. libpq and node-postgres verify with verify-full, and libpq does NOT verify with
    // require. So client "prisma" requires Prisma's form, and every other consumer requires verify-full.
    if (client.prisma) return params.sslmode === "require" && params.sslaccept === "strict";
    return params.sslmode === "verify-full" && (params.sslaccept === undefined || params.sslaccept === "strict");
  }
  const ssl = (() => {
    try {
      const parsed: unknown = JSON.parse(params.ssl ?? "null");
      return isObject(parsed) && parsed.rejectUnauthorized === true && parsed.verifyIdentity === true;
    } catch {
      return false;
    }
  })();
  const checks: Array<[string, boolean]> = [
    ["ssl-mode", params["ssl-mode"]?.toUpperCase() === "VERIFY_IDENTITY"],
    ["sslaccept", params.sslaccept === "strict"],
    ["ssl", ssl],
  ];
  const present = checks.filter(([key]) => Object.hasOwn(params, key));
  return present.length > 0 && present.every(([, ok]) => ok);
}
