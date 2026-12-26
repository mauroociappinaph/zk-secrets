import { createCipheriv, createDecipheriv, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { AUDIT_ANCHOR_ACCOUNT } from "../audit/anchor.ts";
import type { AuditStore } from "../audit/types.ts";
import { ZKS_KEYCHAIN_SERVICE, type Keychain, type SetOptions } from "../platform/keychain.ts";
import { TRUST_HMAC_ACCOUNT } from "../policy/trust.ts";
import { SecretBuffer } from "../secret/secret-buffer.ts";
import { SourceError } from "../sources/source-error.ts";
import type { VaultHandoff, VaultState } from "./handoff.ts";

/** What a protected Keychain value starts with; the rest is base64 of iv (12) | tag (16) | ciphertext. */
export const SEALED_PREFIX = "zks1:";
/** Keychain account (service "zks") of the master key. Only the launcher reads it. */
export const VAULT_KEY_ACCOUNT = "vault-key";
export const VAULT_KEY_ITEM = `${ZKS_KEYCHAIN_SERVICE}/${VAULT_KEY_ACCOUNT}`;
/** The items zks makes for itself; its provider tokens are in TOKEN_ACCOUNTS. */
export const OWN_ACCOUNTS = [TRUST_HMAC_ACCOUNT, AUDIT_ANCHOR_ACCOUNT];
const IV = 12;
const TAG = 16;

export type VaultErrorCode =
  | "vault_locked"
  | "vault_damaged"
  | "vault_key_missing"
  | "vault_busy"
  | "item_changed"
  | "keychain_failed"
  | "restore_failed"
  | "not_found";

/** Extends SourceError, so a source that reads a protected item reports the code as its own. */
export class VaultError extends SourceError {
  declare readonly code: VaultErrorCode;
  constructor(code: VaultErrorCode, message: string) {
    super(code, message);
  }
}

/** The item is protected and this process has no key; anything that does not need it goes on. */
export const isLocked = (error: unknown): boolean => error instanceof VaultError && error.code === "vault_locked";

/** AES-256-GCM: iv | tag | ciphertext. It opens only with the same key and context. */
export function sealBytes(key: Buffer, context: string, bytes: Buffer): Buffer {
  const iv = randomBytes(IV);
  const cipher = createCipheriv("aes-256-gcm", key, iv).setAAD(Buffer.from(context, "utf8"));
  const body = Buffer.concat([cipher.update(bytes), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), body]);
}

/** The bytes sealBytes was given, or null when they do not open. */
export function openBytes(key: Buffer, context: string, sealed: Buffer): Buffer | null {
  if (sealed.length < IV + TAG) return null;
  const decipher = createDecipheriv("aes-256-gcm", key, sealed.subarray(0, IV), { authTagLength: TAG });
  decipher.setAAD(Buffer.from(context, "utf8")).setAuthTag(sealed.subarray(IV, IV + TAG));
  const body = decipher.update(sealed.subarray(IV + TAG));
  try {
    decipher.final();
    return body;
  } catch {
    body.fill(0);
    return null;
  }
}

const sameText = (a: string, b: string): boolean => a.length === b.length && timingSafeEqual(Buffer.from(a, "latin1"), Buffer.from(b, "latin1"));

const isSealed = (value: SecretBuffer): boolean => value.reveal().startsWith(SEALED_PREFIX);

export interface Vault {
  state: VaultState;
  /** See VaultHandoff. */
  reason?: string;
  /** The Keychain every part of zks uses: it opens protected items and keeps them protected. */
  keychain: Keychain;
  isProtected(service: string, account: string): Promise<boolean>;
  /** Whether a write to the item would leave it protected; throws vault_locked when that needs the missing key. */
  protects(service: string, account: string, options?: SetOptions): Promise<boolean>;
  /** Protects an item, or makes it plain; puts the old value back when a step fails. */
  convert(service: string, account: string, to: "protected" | "plain"): Promise<"changed" | "unchanged">;
  /**
   * What the audit stores as the modification time of a captured item. For a protected item it adds a proof made
   * with the master key, so a program that writes its own record to audit.db cannot invent where the item came from.
   */
  stamp(service: string, account: string, origin: string, modified: Date | null): Promise<string>;
  /** Whether an item modified at that time is still the one of its stamp. It reads the item only when the times are equal. */
  unchanged(service: string, account: string, recorded: { origin: string; itemModified: string }, modified: Date | null): Promise<boolean>;
  /** Asks the launcher to make the master key or to unlock it; resolves with its exit code. */
  launch(action: "create" | "unlock"): Promise<number>;
  /** Runs another zks through the launcher, which gives it the key this process does not have yet. */
  start(args: string[]): Promise<{ code: number; stdout: string }>;
}

export interface VaultServices extends Pick<Vault, "launch" | "start"> {
  /** Takes the one lock every write holds while the vault is on, and returns its release. */
  lock(): () => void;
  /** Whether the audit log says that the vault was turned on once (see vaultWasOn). */
  used(): boolean;
  /** Whether the audit log says that this item was last left protected (see itemWasProtected). */
  recorded(item: string): boolean;
}

/** `zks vault on` leaves one record about the master key: with it, items may be protected although no key is found. */
export const vaultRecorded = (audit: AuditStore): boolean => audit.keychainItems().includes(VAULT_KEY_ITEM);

/** What the last conversion or store of an item left: a store of a protected item carries a proof after its time. */
export function recordedAsProtected(audit: AuditStore, item: string): boolean {
  const last = audit.lastStored(item);
  return last !== null && (last.action === "protect" || (last.action === "capture" && last.providerVersion.includes(" ")));
}

const asked = <T>(openAudit: () => AuditStore, question: (audit: AuditStore) => T): T => {
  const audit = openAudit();
  try {
    return question(audit);
  } finally {
    audit.close();
  }
};
export const vaultWasOn = (openAudit: () => AuditStore): boolean => asked(openAudit, vaultRecorded);
export const itemWasProtected = (openAudit: () => AuditStore, item: string): boolean => asked(openAudit, (audit) => recordedAsProtected(audit, item));

/** Why this process has no key, and what helps. */
const NO_KEY: Record<Exclude<VaultState, "on">, string> = {
  locked: "macOS does not give it to zks; run `zks vault unlock`",
  off: "it is not in the Keychain any more; run `zks vault on`, which says what to do",
  unsupported: "this install of zks cannot use it; run `xcode-select --install` and ./install.sh again",
  broken: "the launcher could not read it, although macOS did not refuse it: check the Keychain item zks/vault-key, or bring it back from a backup of the Keychain",
};

const ALONE: VaultServices = { launch: async () => 1, start: async () => ({ code: 1, stdout: "" }), lock: () => () => undefined, used: () => false, recorded: () => false };

export function createVault(raw: Keychain, handoff: VaultHandoff, services: Partial<VaultServices> = {}): Vault {
  const { launch, start, lock, used, recorded } = { ...ALONE, ...services };
  const { state, reason, key } = handoff;
  const noKey = (without: Exclude<VaultState, "on">): string => reason ?? NO_KEY[without];
  /** The vault was turned on, whether or not this process has the key. */
  const enabled = state === "on" || state === "locked" || state === "broken";
  const contextOf = (service: string, account: string): string => `${service}/${account}`;
  /**
   * With the vault on, the items zks makes for itself are believed only when they are protected. Any program could
   * replace a plain key of trust.json and sign its own remembered approvals, which open protected values without a
   * dialog, or replace a plain audit anchor and hide records.
   */
  const mustBeProtected = (service: string, account: string): boolean => enabled && service === ZKS_KEYCHAIN_SERVICE && OWN_ACCOUNTS.includes(account);
  /** Nobody but the launcher touches the master key; reading it from here would open a macOS prompt. */
  const refuseMasterKey = (service: string, account: string): void => {
    if (service.toLowerCase() === ZKS_KEYCHAIN_SERVICE && account.toLowerCase() === VAULT_KEY_ACCOUNT) throw new Error("the vault key is not available");
  };
  const needKey = (service: string, account: string): Buffer => {
    if (key !== null) return key;
    throw new VaultError("vault_locked", `${contextOf(service, account)} needs the key of the vault: ${state === "on" ? "it is missing" : noKey(state)}`);
  };
  const seal = (service: string, account: string, value: SecretBuffer): SecretBuffer => {
    const bytes = value.copyBytes();
    const sealed = sealBytes(needKey(service, account), contextOf(service, account), bytes);
    bytes.fill(0);
    return SecretBuffer.fromString(SEALED_PREFIX + sealed.toString("base64"));
  };
  const open = (service: string, account: string, held: SecretBuffer): SecretBuffer => {
    const bytes = openBytes(needKey(service, account), contextOf(service, account), Buffer.from(held.reveal().slice(SEALED_PREFIX.length), "base64"));
    if (bytes === null) {
      throw new VaultError("vault_damaged", `the protected value of ${contextOf(service, account)} does not open: it was moved, damaged or made with another key. If other protected items do not open either, another program touched the Keychain: do not store new values and run \`zks vault status\` (README, Vault)`);
    }
    return SecretBuffer.adopt(bytes);
  };

  /** One change at a time: `last` orders the ones of this process, which would block on their own file lock, and the lock those of every zks. */
  let last: Promise<unknown> = Promise.resolve();
  const alone = <T>(change: () => Promise<T>): Promise<T> => {
    if (!enabled) return change();
    const turn = last.then(async () => {
      let free: () => void;
      try {
        free = lock();
      } catch (error) {
        throw new VaultError("vault_busy", error instanceof Error ? error.message : String(error));
      }
      try {
        return await change();
      } finally {
        free();
      }
    });
    last = turn.catch(() => undefined);
    return turn;
  };

  /** Without a readable audit log nothing says so, and a vault nobody used must not stop a write. */
  const wasUsed = (): boolean => {
    try {
      return used();
    } catch {
      return false;
    }
  };

  const protects = async (service: string, account: string, options?: SetOptions): Promise<boolean> => {
    refuseMasterKey(service, account);
    const held = await raw.get(service, account);
    const sealed = held !== null && isSealed(held);
    held?.dispose();
    const unasked = held === null && options?.plain !== true;
    // A plain value in an item that was left protected is from another program: the item does not stay open for it.
    const replaced = enabled && held !== null && !sealed && recorded(contextOf(service, account));
    if (!sealed && !replaced && !mustBeProtected(service, account) && !(enabled && unasked)) {
      if (unasked && !enabled && wasUsed()) {
        throw new VaultError("vault_key_missing", `${contextOf(service, account)} would be stored without protection: the vault was turned on before, but its key is missing: ${noKey(state === "off" ? "off" : "unsupported")}`);
      }
      return false;
    }
    needKey(service, account);
    return true;
  };

  const keychain: Keychain = {
    async get(service, account) {
      refuseMasterKey(service, account);
      const held = await raw.get(service, account);
      if (held === null) return null;
      if (!isSealed(held)) {
        if (!mustBeProtected(service, account)) return held;
        held.dispose();
        return null;
      }
      try {
        return open(service, account, held);
      } finally {
        held.dispose();
      }
    },
    set: (service, account, value, options) =>
      alone(async () => {
        refuseMasterKey(service, account);
        if ((!enabled && !wasUsed()) || !(await protects(service, account, options))) return raw.set(service, account, value);
        await raw.set(service, account, seal(service, account, value), { sealed: true });
      }),
    async remove(service, account) {
      refuseMasterKey(service, account);
      return raw.remove(service, account);
    },
    has: (service, account) => raw.has(service, account),
    modifiedAt: (service, account) => raw.modifiedAt(service, account),
  };

  const proof = (master: Buffer, service: string, account: string, origin: string, time: string): string =>
    createHmac("sha256", master).update(`zks captured item\n${JSON.stringify([service, account, origin, time])}`).digest("hex");

  const isProtected = async (service: string, account: string): Promise<boolean> => {
    refuseMasterKey(service, account);
    const held = await raw.get(service, account);
    try {
      return held !== null && isSealed(held);
    } finally {
      held?.dispose();
    }
  };

  const convert = async (service: string, account: string, to: "protected" | "plain"): Promise<"changed" | "unchanged"> => {
    refuseMasterKey(service, account);
    const name = contextOf(service, account);
    const before = await raw.get(service, account).catch(() => {
      throw new VaultError("keychain_failed", `the Keychain did not return ${name}; nothing was changed`);
    });
    if (before === null) throw new VaultError("not_found", `${name} is not in the Keychain`);
    const wasSealed = isSealed(before);
    const old = before.copyBytes();
    let value: SecretBuffer | null = null;
    let written: Buffer | null = null;
    /** Whose value the item holds now. */
    const holds = async (): Promise<"old" | "written" | "other" | "unreadable"> => {
      let now: SecretBuffer | null;
      try {
        now = await raw.get(service, account);
      } catch {
        return "unreadable";
      }
      const found = now === null ? "other" : now.equals(old) ? "old" : written !== null && now.equals(written) ? "written" : "other";
      now?.dispose();
      return found;
    };
    /** A program that does not take the lock (another tool, an older zks) wrote the item meanwhile: its value stays. */
    const changed = () => new VaultError("item_changed", `another program changed ${name} at the same time; its new value was kept as it is; try again`);
    try {
      if (wasSealed === (to === "protected")) return "unchanged";
      if (wasSealed) value = open(service, account, before);
      // Another program could have read the plain key and signed its own approvals with it: a new one starts empty.
      else if (mustBeProtected(service, account) && account === TRUST_HMAC_ACCOUNT) value = SecretBuffer.fromString(randomBytes(32).toString("hex"));
      else value = SecretBuffer.adopt(before.copyBytes());
      const next = wasSealed ? value : seal(service, account, value);
      written = next.copyBytes();
      const kept = new VaultError("keychain_failed", `the Keychain did not store ${name}; its previous value is in place`);
      if (!wasSealed) {
        const opened = open(service, account, next);
        const bytes = value.copyBytes();
        const same = opened.equals(bytes);
        bytes.fill(0);
        opened.dispose();
        if (!same) throw kept;
      }
      const ready = await holds();
      if (ready !== "old") throw ready === "unreadable" ? kept : changed();
      let tooLong = false;
      const stored = await raw.set(service, account, next, { sealed: !wasSealed }).then(
        () => true,
        (error: unknown) => {
          tooLong = error instanceof Error && error.message.endsWith("the value is too long");
          return false;
        },
      );
      if (stored && (await holds()) === "written") return "changed";
      let now = await holds();
      if (now === "written") {
        await raw.set(service, account, before, { sealed: wasSealed }).catch(() => undefined);
        now = await holds();
      }
      if (now === "old" && tooLong) throw new VaultError("keychain_failed", `the value of ${name} is too long for a plain item, so it stays protected`);
      if (now === "old") throw kept;
      if (now === "other") throw changed();
      throw new VaultError("restore_failed", `${name} could not be converted and its previous value could not be written back`);
    } finally {
      old.fill(0);
      written?.fill(0);
      value?.dispose();
      before.dispose();
    }
  };

  return {
    state,
    reason,
    keychain,
    isProtected,
    protects,
    launch,
    start,
    convert: (service, account, to) => alone(() => convert(service, account, to)),
    async stamp(service, account, origin, modified) {
      if (modified === null) return "";
      const time = modified.toISOString();
      return key !== null && (await isProtected(service, account)) ? `${time} ${proof(key, service, account, origin, time)}` : time;
    },
    async unchanged(service, account, recorded, modified) {
      const [time, given] = recorded.itemModified.split(" ");
      if (modified === null || time !== modified.toISOString()) return false;
      if (given !== undefined) return key !== null && sameText(given, proof(key, service, account, recorded.origin, time));
      return key === null || !(await isProtected(service, account));
    },
  };
}
