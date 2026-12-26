import { createHash, createHmac, randomBytes as nodeRandomBytes, timingSafeEqual } from "node:crypto";
import { canonicalJson } from "../audit/store.ts";
import { ZKS_KEYCHAIN_SERVICE, type Keychain } from "../platform/keychain.ts";
import { SecretBuffer } from "../secret/secret-buffer.ts";
import type { Operation, Policy } from "./types.ts";
import { valueSpecs } from "./validate.ts";

/** Keychain account (service "zks") holding the HMAC key that signs trust.json. */
export const TRUST_HMAC_ACCOUNT = "trust-hmac";

/** How long "Remember..." can trust a place for, besides always. */
export const TRUST_DURATIONS_MS = { "15m": 15 * 60_000, "1h": 60 * 60_000, "8h": 8 * 60 * 60_000 } as const;
export type TrustDuration = keyof typeof TRUST_DURATIONS_MS;

/** What "Remember..." may remember, and for how long: a command or a login never for more than 1 hour. */
export const REMEMBER_CHOICES = {
  places: ["15m", "1h", "8h", "always"],
  command: ["15m", "1h"],
  login: ["15m", "1h"],
} as const satisfies Record<string, readonly (TrustDuration | "always")[]>;
export type RememberKind = keyof typeof REMEMBER_CHOICES;

/** One value a remembered approval covers. */
export interface TrustedValue {
  name: string;
  /** valueDigest() of the approved variable. */
  digest: string;
}

export interface TrustedDestination {
  key: string;
  addedAt: string;
  addedBy: string;
  /** ISO time the trust ends at; absent for "always". Signed with the rest of the entry. */
  expiresAt?: string;
  /** The values that may go to the place; absent for a command or a login, and for a place saved before 3.6.1, which covers none. */
  values?: TrustedValue[];
}

/** An entry with no expiry is trusted always; one with an expiry only before it. */
export const isTrustActive = (d: TrustedDestination, nowMs: number): boolean =>
  d.expiresAt === undefined || Date.parse(d.expiresAt) > nowMs;

/**
 * Digest of one exact approved value: the variable's name, `sensitive`, literal or source, and the same of every
 * variable it is derived from. A source that names a file of the project also covers the project's folder.
 */
export function valueDigest(policy: Policy, name: string, cwd: string): string {
  const variables = valueSpecs(policy, [name]);
  const readsFile = variables.some(([, , source]) => source?.kind === "dotenv" || (source?.kind === "db-credential" && source.ca !== undefined));
  return createHash("sha256").update(canonicalJson({ folder: readsFile ? cwd : null, variables })).digest("hex");
}

/** A copy with its keys sorted; expiresAt and values only when set, so files written before they existed still verify. */
const entry = (d: TrustedDestination): TrustedDestination => ({
  addedAt: d.addedAt,
  addedBy: d.addedBy,
  ...(d.expiresAt === undefined ? {} : { expiresAt: d.expiresAt }),
  key: d.key,
  ...(d.values === undefined ? {} : { values: d.values.map(({ digest, name }) => ({ digest, name })) }),
});

/** ~/.config/zks/trust.json: destinations whose writes, and exact commands and logins, skip the approval dialog. */
export interface TrustFile {
  version: 1;
  destinations: TrustedDestination[];
  /** HMAC-SHA256 hex of canonical {version, destinations} with the Keychain trust-hmac key. */
  mac: string;
}

export interface TrustState {
  /** False when the file exists but is unparsable, unsigned or its signature does not match. */
  valid: boolean;
  /** Empty whenever valid is false: a tampered store trusts nothing. */
  destinations: TrustedDestination[];
}

export interface TrustIo {
  keychain: Keychain;
  readTrust(): Promise<TrustFile | null>;
  writeTrust(file: TrustFile): Promise<void>;
  randomBytes?: (size: number) => Buffer;
}

export interface TrustStore extends TrustIo {
  /** Takes the one lock every change of trust.json holds and returns its release; throws when it is not free in 5 s. */
  lockTrust(): () => void;
}

/**
 * The scope "Remember..." trusts: a GitHub owner, a Vercel team (or the personal account),
 * an AWS profile + role + region, a Railway project or a Supabase project. Vercel keys are
 * "vercel:team:<teamId>" or "vercel:personal", so a team named "personal" is not the account.
 */
export function trustKeyOf(op: Operation): string {
  const target = op.target;
  switch (target.provider) {
    case "github":
      return `github:${(target.repo.split("/")[0] as string).toLowerCase()}`;
    case "vercel":
      return target.teamId === undefined ? "vercel:personal" : `vercel:team:${target.teamId}`;
    case "aws-ssm":
    case "aws-sm":
      return `aws:${target.profile ?? "default"}:${target.roleArn ?? "no-role"}:${target.region}`;
    case "railway":
      return `railway:${target.projectId}`;
    case "supabase":
      return `supabase:${target.projectRef}`;
    case "netlify":
      return `netlify:${target.accountId}`;
    case "docker-swarm":
      return `docker-swarm:${target.host}`;
    case "compose":
      return `compose:${target.dir}`;
    case "dotenv":
      return `dotenv:${target.path}`;
    case "cpanel":
      return `cpanel:${target.user}@${target.origin}:${target.path}`;
  }
}

/** The key of one exact `zks run` command: the digest of the command, the digest of its folder, and its executable. */
export const commandTrustKey = (command: string, folder: string, executable: string): string => `run:${command}:${folder}:${executable}`;
/** Before 3.6.2 a key had one digest: it is still a command, and matches no run. */
const COMMAND_KEY = /^run:[0-9a-f]{64}:([0-9a-f]{64}:)?(\/.*)$/s;
/** The executable of a command key; null for any other key. */
export const commandOfTrustKey = (key: string): string | null => COMMAND_KEY.exec(key)?.[2] ?? null;

/** Everything a remembered `zks capture login` covers; any other value asks again. */
export interface LoginIdentity {
  origin: string;
  url: string;
  user: string;
  userSelector: string;
  passwordSelector: string;
  submitSelector: string;
  successSelector: string | null;
  /** SERVICE/ACCOUNT of the password, and when that Keychain item last changed (ISO). */
  item: string;
  itemModified: string;
  /** The same of the secret of the verification code, and its selectors; absent without one, so older keys still match. */
  code?: { item: string; itemModified: string; selector: string; submitSelector: string | null };
  /** The separate browser profile, or null for a window of the agent's browser. */
  profile: string | null;
}
/** The key of one exact login. The user is only in the digest: `zks trust list` never shows it. */
export const loginTrustKey = (login: LoginIdentity): string =>
  `login:${createHash("sha256").update(canonicalJson({ ...login })).digest("hex")}:${login.item}@${login.origin}`;
const LOGIN_KEY = /^login:[0-9a-f]{64}:([^@]+)@(https?:\/\/.+)$/;
/** "login at ORIGIN with SERVICE/ACCOUNT" for a login key; null for any other key. */
export function loginOfTrustKey(key: string): string | null {
  const match = LOGIN_KEY.exec(key);
  return match ? `login at ${match[2]} with ${match[1]}` : null;
}

export function describeTrustKey(key: string): string {
  const login = loginOfTrustKey(key);
  if (login !== null) return `${login}, exact page, user, form and password`;
  const command = commandOfTrustKey(key);
  if (command !== null) {
    return COMMAND_KEY.exec(key)?.[1] === undefined
      ? `command ${command}, saved by an older zks: it matches no run any more, so the command asks again`
      : `command ${command}, exact arguments and values, while its project folder stays the same`;
  }
  const parts = key.split(":");
  const [provider, first] = parts;
  if (first === undefined || first === "") return "unknown destination";
  switch (provider) {
    case "github":
      return `GitHub owner ${first} (every repository)`;
    case "vercel":
      if (first === "personal" && parts.length === 2) return "Vercel personal account";
      if (first === "team") return parts.length === 3 && parts[2] ? `Vercel team ${parts[2]}` : "unknown destination";
      return parts.length === 2 ? "old Vercel key format; it no longer matches any write (remove it)" : "unknown destination";
    case "aws": {
      if (parts.length < 4) return "unknown destination";
      const role = parts.slice(2, -1).join(":");
      const region = parts[parts.length - 1];
      return `AWS profile ${first}, ${role === "no-role" ? "no role" : `role ${role}`}, region ${region} (SSM and Secrets Manager)`;
    }
    case "railway":
      return `Railway project ${first}`;
    case "supabase":
      return `Supabase project ${first}`;
    case "netlify":
      return parts.length === 2 ? `Netlify account ${first} (every site)` : "unknown destination";
    case "docker-swarm":
      return `Docker swarm at ${parts.slice(1).join(":")}`;
    case "compose":
      return `Compose secrets directory ${parts.slice(1).join(":")}`;
    case "dotenv":
      return `dotenv file ${parts.slice(1).join(":")}`;
    case "cpanel": {
      const match = /^cpanel:([^@]+)@(https:\/\/[^/]+):(\/.*)$/.exec(key);
      return match ? `cPanel file ${match[3]} at ${match[2]} as ${match[1]}` : "unknown destination";
    }
    default:
      return "unknown destination";
  }
}

/** A place saved before 3.6.1 says nothing about which values were approved there, so it covers none. */
export const coversNothing = (d: TrustedDestination): boolean =>
  d.values === undefined && commandOfTrustKey(d.key) === null && loginOfTrustKey(d.key) === null;

/** canonicalJson sorts the top-level keys; each entry is built with its keys already sorted. */
function signedText(destinations: TrustedDestination[]): string {
  return canonicalJson({
    version: 1,
    destinations: destinations.map(entry),
  });
}

function sign(key: SecretBuffer, destinations: TrustedDestination[]): string {
  return createHmac("sha256", key.reveal()).update(signedText(destinations)).digest("hex");
}

const isValue = (v: unknown): v is TrustedValue =>
  typeof v === "object" && v !== null && typeof (v as TrustedValue).name === "string" && /^[0-9a-f]{64}$/.test(String((v as TrustedValue).digest));

const isDestination = (d: unknown): d is TrustedDestination =>
  typeof d === "object" &&
  d !== null &&
  typeof (d as TrustedDestination).key === "string" &&
  typeof (d as TrustedDestination).addedAt === "string" &&
  typeof (d as TrustedDestination).addedBy === "string" &&
  ((d as TrustedDestination).values === undefined || (Array.isArray((d as TrustedDestination).values) && (d as TrustedDestination).values!.every(isValue))) &&
  ((d as TrustedDestination).expiresAt === undefined ||
    (typeof (d as TrustedDestination).expiresAt === "string" && Number.isFinite(Date.parse((d as TrustedDestination).expiresAt as string))));

/** Reads and verifies trust.json. A missing file is an empty valid store; anything else unverified trusts nothing. */
export async function loadTrust(io: TrustIo): Promise<TrustState> {
  const file = (await io.readTrust()) as unknown;
  if (file === null) return { valid: true, destinations: [] };
  const invalid: TrustState = { valid: false, destinations: [] };
  const f = file as Partial<TrustFile> | undefined;
  if (typeof f !== "object" || f === null || f.version !== 1 || !Array.isArray(f.destinations) || !f.destinations.every(isDestination)) {
    return invalid;
  }
  if (typeof f.mac !== "string" || !/^[0-9a-f]{64}$/.test(f.mac)) return invalid;
  const key = await io.keychain.get(ZKS_KEYCHAIN_SERVICE, TRUST_HMAC_ACCOUNT);
  if (!key || key.length === 0) return invalid;
  try {
    const expected = Buffer.from(sign(key, f.destinations), "hex");
    if (!timingSafeEqual(expected, Buffer.from(f.mac, "hex"))) return invalid;
  } finally {
    key.dispose();
  }
  return {
    valid: true,
    // Only the signed fields.
    destinations: f.destinations.map(entry),
  };
}

/** Signs and writes trust.json, creating the Keychain HMAC key (32 random bytes) on first use. */
export async function saveTrust(io: TrustIo, destinations: TrustedDestination[]): Promise<void> {
  let key = await io.keychain.get(ZKS_KEYCHAIN_SERVICE, TRUST_HMAC_ACCOUNT);
  if (!key || key.length === 0) {
    const random = (io.randomBytes ?? nodeRandomBytes)(32);
    key = SecretBuffer.fromString(random.toString("hex"));
    random.fill(0);
    await io.keychain.set(ZKS_KEYCHAIN_SERVICE, TRUST_HMAC_ACCOUNT, key);
  }
  try {
    await io.writeTrust({ version: 1, destinations, mac: sign(key, destinations) });
  } finally {
    key.dispose();
  }
}

/**
 * Trusts from now on a command, logins, or the values approved at each place, and returns when that ends (undefined: never).
 * trust.json is read again here, so what `zks trust remove` dropped while the dialog was open stays dropped. Ended
 * entries are dropped too, and so is what this approval replaces: a command, a login, a place saved before 3.6.1, and an
 * older value of the same name at the same place.
 */
export async function rememberTrust(
  store: TrustStore,
  approved: Array<{ key: string; values?: TrustedValue[] }>,
  time: TrustDuration | "always",
  agent: string,
  now: Date,
): Promise<string | undefined> {
  const until = time === "always" ? {} : { expiresAt: new Date(now.getTime() + TRUST_DURATIONS_MS[time]).toISOString() };
  const keep = (d: TrustedDestination): TrustedDestination[] => {
    const replaced = approved.find((a) => a.key === d.key);
    if (!isTrustActive(d, now.getTime()) || (replaced && d.values === undefined)) return [];
    const values = d.values?.filter((v) => !replaced?.values?.some((r) => r.name === v.name));
    return values === undefined ? [d] : values.length === 0 ? [] : [{ ...d, values }];
  };
  await updateTrust(store, (destinations) => [
    ...destinations.flatMap(keep),
    ...approved.map((a) => ({ ...a, addedAt: now.toISOString(), addedBy: agent, ...until })),
  ]);
  return until.expiresAt;
}

/** Reads, changes and writes trust.json under its lock, so a change another process makes meanwhile is never undone. */
export async function updateTrust(store: TrustStore, change: (destinations: TrustedDestination[]) => TrustedDestination[]): Promise<void> {
  const release = store.lockTrust();
  try {
    await saveTrust(store, change((await loadTrust(store)).destinations));
  } finally {
    release();
  }
}
