import { createHmac, randomBytes as nodeRandomBytes, timingSafeEqual } from "node:crypto";
import { canonicalJson } from "../audit/store.ts";
import { ZKS_KEYCHAIN_SERVICE, type Keychain } from "../platform/keychain.ts";
import { SecretBuffer } from "../secret/secret-buffer.ts";
import type { Operation } from "./types.ts";

/** Keychain account (service "zks") holding the HMAC key that signs trust.json. */
export const TRUST_HMAC_ACCOUNT = "trust-hmac";

/** How long "Remember..." can trust a place for, besides always. */
export const TRUST_DURATIONS_MS = { "15m": 15 * 60_000, "1h": 60 * 60_000, "8h": 8 * 60 * 60_000 } as const;
export type TrustDuration = keyof typeof TRUST_DURATIONS_MS;

/** What "Remember..." may remember, and for how long: a command never for more than 1 hour. */
export const REMEMBER_CHOICES = {
  places: ["15m", "1h", "8h", "always"],
  command: ["15m", "1h"],
} as const satisfies Record<string, readonly (TrustDuration | "always")[]>;
export type RememberKind = keyof typeof REMEMBER_CHOICES;

export interface TrustedDestination {
  key: string;
  addedAt: string;
  addedBy: string;
  /** ISO time the trust ends at; absent for "always". Signed with the rest of the entry. */
  expiresAt?: string;
}

/** An entry with no expiry is trusted always; one with an expiry only before it. */
export const isTrustActive = (d: TrustedDestination, nowMs: number): boolean =>
  d.expiresAt === undefined || Date.parse(d.expiresAt) > nowMs;

/** A copy with its keys sorted; expiresAt only when set, so files written before it existed still verify. */
const entry = (d: TrustedDestination): TrustedDestination => ({
  addedAt: d.addedAt,
  addedBy: d.addedBy,
  ...(d.expiresAt === undefined ? {} : { expiresAt: d.expiresAt }),
  key: d.key,
});

/** ~/.config/zks/trust.json: destinations whose writes, and exact commands whose runs, skip the approval dialog. */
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

/** The key of one exact `zks run` command: the digest of everything it is made of, and its executable. */
export const commandTrustKey = (digest: string, executable: string): string => `run:${digest}:${executable}`;
const COMMAND_KEY = /^run:[0-9a-f]{64}:(\/.*)$/s;
/** The executable of a command key; null for any other key. */
export const commandOfTrustKey = (key: string): string | null => COMMAND_KEY.exec(key)?.[1] ?? null;

export function describeTrustKey(key: string): string {
  const command = commandOfTrustKey(key);
  if (command !== null) return `command ${command}, exact arguments, folder, values and files`;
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

const isDestination = (d: unknown): d is TrustedDestination =>
  typeof d === "object" &&
  d !== null &&
  typeof (d as TrustedDestination).key === "string" &&
  typeof (d as TrustedDestination).addedAt === "string" &&
  typeof (d as TrustedDestination).addedBy === "string" &&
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
    destinations: f.destinations.map((d) => ({ key: d.key, addedAt: d.addedAt, addedBy: d.addedBy, ...(d.expiresAt === undefined ? {} : { expiresAt: d.expiresAt }) })),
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
