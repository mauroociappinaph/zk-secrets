export const PROVIDERS = [
  "vercel",
  "aws-ssm",
  "aws-sm",
  "github",
  "railway",
  "supabase",
  "netlify",
  "docker-swarm",
  "compose",
  "dotenv",
  "cpanel",
] as const;
export type Provider = (typeof PROVIDERS)[number];

export const VERCEL_ENVIRONMENTS = ["production", "preview", "development"] as const;
export type VercelEnvironment = (typeof VERCEL_ENVIRONMENTS)[number];

export interface VercelTarget {
  provider: "vercel";
  projectId: string;
  teamId?: string;
  environments: VercelEnvironment[];
  gitBranch?: string;
}

export interface AwsTargetBase {
  region: string;
  prefix: string;
  profile?: string;
  roleArn?: string;
  kmsKeyId?: string;
}

export interface AwsSsmTarget extends AwsTargetBase {
  provider: "aws-ssm";
}

export interface AwsSmTarget extends AwsTargetBase {
  provider: "aws-sm";
}

export interface GithubTarget {
  provider: "github";
  repo: string;
  environment?: string;
}

export interface RailwayTarget {
  provider: "railway";
  projectId: string;
  environmentId: string;
  serviceId?: string;
  tokenType?: "account" | "project";
  skipDeploys?: boolean;
}

export interface SupabaseTarget {
  provider: "supabase";
  projectRef: string;
}

export const NETLIFY_CONTEXTS = ["all", "production", "deploy-preview", "branch-deploy", "dev"] as const;

export interface NetlifyTarget {
  provider: "netlify";
  accountId: string;
  siteId?: string;
  context: (typeof NETLIFY_CONTEXTS)[number];
}

export interface DockerSwarmTarget {
  provider: "docker-swarm";
  /** Daemon endpoint passed as `docker --host`: `unix:///path` to a real socket (not a symlink); no `tcp://` (plain HTTP) or `ssh://`, contexts are ignored. */
  host: string;
  /** Swarm secrets are immutable: replace removes an existing one, then creates it. */
  replace?: boolean;
}

export interface ComposeTarget {
  provider: "compose";
  /** Directory of the secret files; absolute after loading (resolved against cwd). */
  dir: string;
}

export interface DotenvTarget {
  provider: "dotenv";
  /** A .env* file; absolute after loading (resolved against cwd). */
  path: string;
}

export interface CpanelTarget {
  provider: "cpanel";
  /** `https://<host>[:port]` of the cPanel server (lower-case host, no path). */
  origin: string;
  /** cPanel account name; the API token is Keychain zks/cpanelTokenAccount(origin, user). */
  user: string;
  /** Absolute path of an existing .env* file in that account. */
  path: string;
}

export type TargetConfig =
  | VercelTarget
  | AwsSsmTarget
  | AwsSmTarget
  | GithubTarget
  | RailwayTarget
  | SupabaseTarget
  | NetlifyTarget
  | DockerSwarmTarget
  | ComposeTarget
  | DotenvTarget
  | CpanelTarget;

export const GENERATE_FORMATS = ["random", "uuid", "jwt-secret", "password", "rsa-private-key", "ed25519-private-key"] as const;
export type GenerateFormat = (typeof GENERATE_FORMATS)[number];

export interface GenerateSource {
  kind: "generate";
  /** Default "random": `bytes` random bytes in `encoding`. */
  format?: GenerateFormat;
  /** random only. */
  bytes?: number;
  encoding?: "base64url" | "hex";
  /** password only. */
  length?: number;
  lower?: boolean;
  upper?: boolean;
  digits?: boolean;
  symbols?: boolean;
  /** rsa-private-key only. */
  bits?: 2048 | 3072 | 4096;
}

export type SourceSpec =
  | { kind: "op"; ref: string }
  | { kind: "keychain"; service: string; account: string }
  | { kind: "prompt" }
  /**
   * macOS clipboard (pbpaste). Cleared once the value is used (apply: after every write succeeded;
   * run and the resolver: right after the read), and only if the clipboard still holds it.
   */
  | { kind: "clipboard" }
  | GenerateSource
  | { kind: "dotenv"; path: string; key?: string }
  /**
   * Short-lived database user created on demand; the value is its connection URL. zks connects as
   * the admin `username`, whose password is read from the Keychain item `admin`, never the policy.
   */
  | DbCredentialSource
  /** SPKI PEM public key of another variable's generated private key. */
  | { kind: "public-key"; of: string }
  /** `${NAME}` raw, `${NAME:url}` percent-encoded, `$${` a literal `${`. */
  | { kind: "template"; template: string };

export type SourceKind = SourceSpec["kind"] | "literal";

export interface VariableSpec {
  sensitive: boolean;
  description?: string;
  source?: SourceSpec;
  /** Literal value, allowed only for non-sensitive env vars. */
  value?: string;
  targets: string[];
  /** Optional group tag for filtering (e.g., "database", "payments"). */
  group?: string;
}

/** What `zks deploy` publishes and where. */
export interface DeployConfig {
  provider: "vercel";
  teamId: string;
  projectId: string;
  /** The commit must be contained in origin/<branch>. */
  branch: string;
  /** Production domain of the project; the deployment its Vercel alias points to is what is live. */
  domain: string;
  /** Exact version of the Vercel CLI. */
  cli: string;
  /** Policy variables the build receives as environment variables. */
  variables: string[];
  /** Environment variable of the build that receives the commit SHA. */
  commitVariable?: string;
  /** https address that must answer 2xx after publishing. */
  healthUrl?: string;
}

/** A website login by name, for `zks capture login --name`: the non-secret flags of capture login. A recipe fills what is absent. */
export interface LoginConfig {
  recipe?: string;
  origin?: string;
  url?: string;
  user: string;
  userSelector?: string;
  passwordSelector?: string;
  submitSelector?: string;
  successSelector?: string;
  /** Keychain item of the password, SERVICE/ACCOUNT. */
  from: string;
  /** Keychain item of the base32 secret that makes the verification code; together with codeSelector. */
  totpFrom?: string;
  codeSelector?: string;
  /** Absent when the page submits the code by itself. */
  codeSubmitSelector?: string;
}

export interface Policy {
  version: 1;
  project: string;
  targets: Record<string, TargetConfig>;
  variables: Record<string, VariableSpec>;
  /** Optional grouping of targets by environment name (e.g., dev, staging, prod). */
  environments?: Record<string, { targets: string[] }>;
  deploy?: DeployConfig;
  logins?: Record<string, LoginConfig>;
}

/** One variable written to one target. */
export interface Operation {
  name: string;
  targetKey: string;
  target: TargetConfig;
  variable: VariableSpec;
  sourceKind: SourceKind;
}

/** Supported database engines for dynamic credential generation. */
export type DbEngine = "postgres" | "mysql";

/**
 * A database credential created on demand. zks connects as the admin user `username`, whose
 * password lives in the Keychain item `admin` (never in the policy), creates a short-lived user
 * and delivers a connection URL for it.
 */
export interface DbCredentialSource {
  kind: "db-credential";
  engine?: DbEngine;
  database: string;
  host: string;
  port?: number;
  /** Admin user zks connects as. */
  username: string;
  /** Keychain item holding the admin password. */
  admin: { service: string; account: string };
  ttl?: string;
  /** read: SELECT; write: SELECT, INSERT, UPDATE, DELETE. Same on both engines. */
  grants?: "read" | "write";
  /** require (default): TLS with certificate and host name verification. disable: localhost only. */
  tls?: "require" | "disable";
  /** Relative path to a PEM CA bundle inside the project that the admin connection trusts. Only with tls "require". */
  ca?: string;
  /** Query parameters of the delivered URL; replaces the default TLS parameters. Does not change how zks connects. */
  urlParams?: Record<string, string>;
  /**
   * "prisma": the URL is used by Prisma's Rust engine (Prisma 6 app, Prisma CLI), which verifies TLS only
   * with sslmode=require&sslaccept=strict; that becomes the default URL and the only accepted urlParams TLS form.
   */
  client?: "prisma";
}
