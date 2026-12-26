/**
 * Capture service for zk-secrets
 * Handles capture read/fill/login/clipboard/file operations
 * Extracted from src/run.ts as part of service decomposition
 */

import { randomBytes as nodeRandomBytes } from "node:crypto";
import { join, basename, dirname, relative, resolve as resolvePath, sep, isAbsolute } from "node:path";
import { isUtf8 } from "node:buffer";
import { UNKNOWN_PLACE, resolveMessages } from "../gate/messages.ts";
import { LOGIN_RECIPES, loginRecipe } from "../capture/recipes.ts";
import { runCapture, runLogin, type ProtectedValues } from "../capture/run.ts";
import { CAPTURE_WAIT_MS, ISOLATED_PAGE, type CaptureErrorCode, type CaptureOutcome, type CaptureScriptSpec, type LoginOutcome, type LoginPending, type LoginScriptSpec } from "../capture/script.ts";
import type { FileInfo } from "../platform/files.ts";
import { ZKS_KEYCHAIN_SERVICE, type SetOptions } from "../platform/keychain.ts";
import { REMEMBER_CHOICES, isTrustActive, loadTrust, loginTrustKey, rememberTrust } from "../policy/trust.ts";
import type { LoginConfig } from "../policy/types.ts";
import { MAX_DIALOG_LINES } from "../core/limits.ts";
import type { ApprovalMode, AuditResult, AuditStore, CaptureSourceKind } from "../audit/types.ts";
import { Redactor } from "../secret/redactor.ts";
import { SecretBuffer } from "../secret/secret-buffer.ts";
import { SourceError, clearClipboard, generatePassword, pasteClipboard } from "../sources/resolve.ts";
import { VaultError, vaultRecorded } from "../vault/vault.ts";
import { cpanelTokenOrigin } from "../sinks/cpanel.ts";
import { json, saveAnchor } from "../core/output.ts";
import {
  EXIT_OK,
  EXIT_FAILED,
  EXIT_DENIED,
  EXIT_USAGE,
  MAX_DIALOG_LINE,
  MAX_DIALOG_TEXT,
  TOKEN_ACCOUNTS,
  TOKEN_ACCOUNTS_TEXT,
  UsageError,
  type Deps,
  type RunOutput,
  type TokenAccount,
} from "../core/types.ts";

/** Capture CLI usage text */
export const CAPTURE_USAGE =
  "usage: zks capture read --space ID --page LABEL --selector CSS --store SERVICE/ACCOUNT [--click SELECTOR] [--origin ORIGIN] | " +
  "zks capture fill --space ID --page LABEL --selector CSS (--store SERVICE/ACCOUNT (--generate BYTES | --generate-password LENGTH [--symbols CHARS]) " +
  "| --from SERVICE/ACCOUNT) --origin ORIGIN";

/** Validation regexes */
export const CAPTURE_SPACE = /^[1-9][0-9]{0,9}$/;
export const CAPTURE_PAGE = /^[A-Za-z0-9_-]{1,32}$/;
export const CAPTURE_SELECTOR = /^[\x20-\x7E]{1,300}$/;
export const CAPTURE_ORIGIN = /^(?:https:\/\/[a-z0-9.-]+|http:\/\/(?:127\.0\.0\.1|localhost))(?::\d{1,5})?$/;
export const MAX_CAPTURE_ORIGIN = 200;
export const CAPTURE_URL = /^[\x21-\x7E]{1,1000}$/;
export const CAPTURE_SYMBOLS = /^[!-/:-@[-`{-~]{1,32}$/;
export const CAPTURE_PROFILE = /^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$/;

/** Script refusals of an isolated capture: nothing was read or filled. */
export const ISOLATION_REFUSALS: readonly CaptureErrorCode[] = ["isolated_profile_missing", "isolated_profile_not_isolated", "login_required"];

/** The only zks tokens a capture may write, each only from its provider's own site. */
export const PINNED_CAPTURE_ORIGINS: Record<string, string> = {
  vercel: "https://vercel.com",
  railway: "https://railway.com",
  supabase: "https://supabase.com",
  netlify: "https://app.netlify.com",
  "sheets-hmac": "https://script.google.com",
};

/** The largest key file `zks capture file` stores. */
export const MAX_CAPTURE_FILE = 65536;

/** A path the dialog can show on one line: printable, no control characters. */
export const CAPTURE_FILE_PATH = /^[^\x00-\x1f\x7f]{1,1024}$/;

/** Failures of the vault every kind of capture may report. */
type VaultFailure = "vault_locked" | "vault_damaged" | "vault_key_missing" | "vault_busy";
const VAULT_ERRORS: Record<VaultFailure, string> = {
  vault_locked: "the Keychain item is protected and zks does not have the key of the vault",
  vault_damaged: "the protected value of the Keychain item does not open: it was moved, damaged or made with another key. If other protected items do not open either, another program touched the Keychain: do not store new values and run `zks vault status` (README, Vault)",
  vault_key_missing:
    "the new Keychain item would be stored without protection: the vault was turned on before, but this zks has no key for it; run `zks vault status` " +
    "(off: `zks vault on` says what to do; unsupported: install zks again with Apple's command line tools), or add --plain if another program must read the item",
  vault_busy: "another zks process is changing protected items; try again",
};
type KeychainFailure = { code: VaultFailure; message: string } | { code: "keychain_failed" };
/** What a failed Keychain access is reported as: the vault says itself what helps. */
const keychainFailure = (error: unknown): KeychainFailure =>
  error instanceof VaultError && Object.hasOwn(VAULT_ERRORS, error.code) ? { code: error.code as VaultFailure, message: error.message } : { code: "keychain_failed" };

/** Clipboard failure codes */
export type ClipboardFailure = VaultFailure | "clipboard_empty" | "clipboard_unavailable" | "keychain_failed" | "not_approved" | "restore_failed";

export const CLIPBOARD_ERRORS: Record<ClipboardFailure, string> = {
  ...VAULT_ERRORS,
  clipboard_empty: "the clipboard is empty; nothing was stored",
  clipboard_unavailable: "the clipboard could not be read (pbpaste); nothing was stored",
  keychain_failed: "the macOS Keychain did not accept the item",
  not_approved: "replacing the Keychain item was not approved; the clipboard was not read",
  restore_failed: "the Keychain write failed and the previous value could not be written back",
};

/** File failure codes */
export type FileFailure = VaultFailure | "file_invalid" | "file_not_found" | "keychain_failed" | "not_approved" | "restore_failed";

export const FILE_ERRORS: Record<FileFailure, string> = {
  ...VAULT_ERRORS,
  file_invalid: "the file cannot be stored; nothing was stored or deleted",
  file_not_found: "the file does not exist; nothing was stored",
  keychain_failed: "the macOS Keychain did not accept the item; the file was kept",
  not_approved: "replacing the Keychain item was not approved; the file was not read",
  restore_failed: "the Keychain write failed and the previous value could not be written back; the file was kept",
};

/** Capture failure codes */
export type CaptureFailure =
  | VaultFailure
  | CaptureErrorCode
  | "not_approved"
  | "isolated_profile_unset"
  | "restore_failed";

export const CAPTURE_ERRORS: Record<CaptureFailure, string> = {
  ...VAULT_ERRORS,
  origin_mismatch: "the page is not on --origin; nothing was read or filled",
  not_found: "the element or the Keychain item was not found",
  not_password_field: "the selector does not match exactly one password input in the page's main frame; nothing was filled",
  keychain_failed: "the macOS Keychain did not accept or return the item",
  browser_failed: "ego-browser failed or returned no result",
  not_approved: "replacing the Keychain item was not approved",
  isolated_profile_unset:
    "no capture-profile is configured; run `zks config set capture-profile <profileId>` with a separate ego-browser profile",
  isolated_profile_missing: "the configured capture-profile is not an ego-browser profile; nothing was read or filled",
  isolated_profile_not_isolated: "the configured capture-profile is the default ego-browser profile; pick a separate profile",
  login_required: "the isolated page did not stay on --origin; log in to the site once in the capture profile; nothing was read or filled",
  login_redirected: "the page left --origin during the login",
  totp_invalid: "the secret of --totp-from is not base32 text; no code was typed",
  restore_failed: "the previous value of the Keychain item could not be written back",
};

/** Capture request interface */
export interface CaptureRequest {
  mode: "read" | "fill";
  sourceKind: CaptureSourceKind;
  /** null for --isolated. */
  space: number | null;
  page: string | null;
  /** --isolated: the page zks opens in its own space; its origin equals origin. */
  isolated: { url: string } | null;
  selector: string;
  click: string | null;
  origin: string | null;
  /** The item written (read, fill --generate or --generate-password) or filled (fill --from). */
  service: string;
  account: string;
  /** --plain: a new item stays readable by other programs although the vault is on. */
  plain: boolean;
  /** What fill generates: random bytes (--generate) or a password (--generate-password); null otherwise. */
  generate: { bytes: number } | { length: number; symbols: string | undefined } | null;
}

/** Login request interface */
export interface LoginRequest {
  /** null for --isolated. */
  space: number | null;
  page: string | null;
  isolated: boolean;
  origin: string;
  url: string;
  user: string;
  userSelector: string;
  passwordSelector: string;
  submitSelector: string;
  successSelector: string | null;
  service: string;
  account: string;
  /** The verification code, when the login has one. */
  code: LoginScriptSpec["code"];
  agent: string | undefined;
}

/** KEYCHAIN_ID validation */
const KEYCHAIN_ID = /^[A-Za-z0-9_.-]{1,128}$/;

/**
 * Parse a keychain reference string "SERVICE/ACCOUNT" into service and account parts.
 */
export function keychainRef(value: string, flag: string): { service: string; account: string } {
  const parts = value.split("/");
  if (parts.length !== 2 || !parts.every((part) => KEYCHAIN_ID.test(part))) {
    throw new Error(`${flag} must be SERVICE/ACCOUNT, each matching ^[A-Za-z0-9_.-]{1,128}$`);
  }
  return { service: parts[0]!, account: parts[1]! };
}


/** An http(s) URL of printable ASCII; never echoed. */
export function checkedCaptureUrl(value: string): string {
  const message = "--url must be an http(s) URL of at most 1000 printable ASCII characters";
  if (!CAPTURE_URL.test(value)) {
    throw new Error(message);
  }
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error(message);
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(message);
  }
  return value;
}

/** The configured isolated-capture profile, or null when unset or not a valid id (config.json is not trusted). */
export function captureProfile(config: { capture?: { profileId?: string } }): string | null {
  const id = config.capture?.profileId;
  return typeof id === "string" && CAPTURE_PROFILE.test(id) ? id : null;
}


export const CLIPBOARD_USAGE = "usage: zks capture clipboard --store SERVICE/ACCOUNT";

/**
 * Realpaths of Downloads and of cwd; a root that does not exist is skipped. cwd counts only when it
 * is strictly inside the home directory: from home or / it would reach hidden directories and every other dotfile.
 */
export async function fileCaptureRoots(deps: Deps): Promise<string[]> {
  const real = (path: string) => deps.fileIo.realpath(path).catch(() => null);
  const roots: string[] = [];
  const downloads = await real(join(deps.home, "Downloads"));
  if (downloads !== null) roots.push(downloads);
  const cwd = await real(deps.cwd);
  const home = (await real(deps.home)) ?? resolvePath(deps.home);
  if (cwd !== null && cwd !== home && inside(home, cwd)) roots.push(cwd);
  return roots;
}

/** A directory between the root and the file whose name starts with "." (hidden directories). */
export const throughHiddenDir = (root: string, dir: string): boolean =>
  relative(root, dir)
    .split(sep)
    .some((part) => part.startsWith("."));

export const inside = (root: string, dir: string): boolean => {
  const rel = relative(root, dir);
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
};


export const FILE_USAGE = "usage: zks capture file --store SERVICE/ACCOUNT PATH";


export const LOGIN_USAGE =
  "usage: zks capture login --origin ORIGIN --url URL --user USERNAME --user-selector CSS --password-selector CSS " +
  "--submit-selector SELECTOR --from SERVICE/ACCOUNT [--success-selector CSS] [--recipe NAME] [--agent LABEL] " +
  "(--isolated | --space ID --page LABEL) [--totp-from SERVICE/ACCOUNT --code-selector CSS [--code-submit-selector SELECTOR]]";
/** The flag each field of a policy login stands for. */
const LOGIN_FLAGS: Record<keyof LoginConfig, string> = {
  recipe: "--recipe",
  origin: "--origin",
  url: "--url",
  user: "--user",
  userSelector: "--user-selector",
  passwordSelector: "--password-selector",
  submitSelector: "--submit-selector",
  successSelector: "--success-selector",
  from: "--from",
  totpFrom: "--totp-from",
  codeSelector: "--code-selector",
  codeSubmitSelector: "--code-submit-selector",
};
/** A login name or e-mail: printable ASCII, no leading or trailing space. Not a secret, but never echoed. */
export const LOGIN_USER = /^[\x21-\x7E](?:[\x20-\x7E]{0,252}[\x21-\x7E])?$/;


/**
 * `zks capture clipboard --store SERVICE/ACCOUNT`: the macOS clipboard into a Keychain item, then
 * the clipboard is cleared if it still holds that value. It always asks first, before the clipboard
 * is read (the replace dialog for an existing item); a failed write puts the old value back. Only the length is reported. Not a page capture: it records no
 * origin, so a later `fill --from` of the item always asks.
 */
export async function captureClipboard(deps: Deps, flags: Map<string, string>, redactor: Redactor): Promise<RunOutput> {
  const ref = flags.get("--store");
  if (ref === undefined) throw new UsageError(CLIPBOARD_USAGE);
  let service: string, account: string;
  try {
    ({ service, account } = keychainRef(ref, "--store"));
  } catch (error) {
    throw new UsageError(error instanceof Error ? error.message : String(error));
  }
  if (service.toLowerCase() === ZKS_KEYCHAIN_SERVICE) {
    throw new UsageError("capture clipboard cannot use the Keychain service zks; use `zks auth set` for provider tokens");
  }
  const store = `${service}/${account}`;
  const options = { plain: flags.has("--plain") };
  const base = { command: "capture", mode: "clipboard", store };
  const audit = deps.openAudit();
  try {
    let approval: ApprovalMode | undefined;
    const finish = async (
      result: AuditResult,
      outcome: { code: ClipboardFailure; restored?: true; message?: string } | { length: number; cleared: boolean },
    ) => {
      const errorCode = "code" in outcome ? outcome.code : "";
      const itemModified =
        result === "applied" ? await storedAt(deps, service, account, "") : "";
      const entry = audit.append({
        ts: deps.now().toISOString(),
        actorHuman: deps.user,
        actorAgent: deps.agentId,
        project: service,
        provider: "keychain",
        target: store,
        environment: "",
        variableName: account,
        action: "capture",
        sensitive: true,
        sourceKind: "capture-clipboard",
        result,
        providerVersion: itemModified,
        errorCode,
        ...(approval ? { approval } : {}),
      });
      const anchorError = await saveAnchor(deps, audit);
      const mirror = await deps.mirror.sync(audit);
      if (!("code" in outcome)) {
        return json(EXIT_OK, {
          ok: true,
          ...base,
          length: outcome.length,
          ...(await protectedField(deps, service, account)),
          clipboardCleared: outcome.cleared,
          auditId: entry.auditId,
          mirror,
          ...anchorError,
        });
      }
      return json(result === "denied" ? EXIT_DENIED : EXIT_FAILED, {
        ok: false,
        ...base,
        error: { code: outcome.code, message: outcome.message ?? CLIPBOARD_ERRORS[outcome.code] },
        ...(outcome.restored ? { restored: true } : {}),
        auditId: entry.auditId,
        mirror,
        ...anchorError,
      });
    };

    const missing = await missingKey(deps, audit, [{ service, account }], options);
    if (missing !== null) return await finish("failed", missing);
    // Always one dialog before the clipboard is read: the replace dialog for an existing item.
    let previous: SecretBuffer | null = null;
    const exists = await deps.keychain.has(service, account);
    approval = "dialog";
    const clipboardMessages = await resolveMessages(deps.lang);
    const clipboardDialog = exists ? clipboardMessages.replaceFromClipboard(store) : clipboardMessages.storeClipboard(store);
    const approved = await deps.human.approve(clipboardDialog.title, clipboardDialog.lines);
    if (!approved) {
      const message = exists ? undefined : "storing the clipboard was not approved; the clipboard was not read";
      return await finish("denied", { code: "not_approved", ...(message ? { message } : {}) });
    }
    if (exists) {
      try {
        previous = await previousValue(deps, service, account);
      } catch (error) {
        return await finish("failed", keychainFailure(error));
      }
      if (previous !== null) redactor.register(previous);
    }

    let value: SecretBuffer;
    try {
      value = await pasteClipboard(deps.exec);
    } catch (error) {
      previous?.dispose();
      const empty = error instanceof SourceError && error.code === "source_missing";
      return await finish("failed", { code: empty ? "clipboard_empty" : "clipboard_unavailable" });
    }
    redactor.register(value);
    try {
      try {
        await deps.keychain.set(service, account, value, options);
      } catch (error) {
        const failure = keychainFailure(error);
        // The vault refuses before it writes: there is nothing to put back.
        if (previous === null || error instanceof VaultError) return await finish("failed", failure);
        try {
          await deps.keychain.set(service, account, previous);
          return await finish("failed", { code: "keychain_failed", restored: true });
        } catch {
          return await finish("failed", { code: "restore_failed" });
        }
      }
      // Cleared only once stored (after a failed write the clipboard still holds the value to retry),
      // and only if the clipboard still holds the value read.
      const cleared = await clearClipboard(deps.exec, value);
      return await finish("applied", { length: value.length, cleared });
    } finally {
      value.dispose();
      previous?.dispose();
    }
  } finally {
    audit.close();
  }
}

/** Whether an item may be protected. Before the vault is turned on nothing about it is asked, and no item is read for it. */
const vaultUsed = (deps: Deps, audit: AuditStore): boolean =>
  !["off", "unsupported"].includes(deps.vault.state) || vaultRecorded(audit);

/** Asked before a dialog: vault_locked when one of the items needs the key of the vault and zks does not have it. */
async function missingKey(deps: Deps, audit: AuditStore, items: Array<{ service: string; account: string }>, options?: SetOptions): Promise<KeychainFailure | null> {
  if (deps.vault.state === "on" || !vaultUsed(deps, audit)) return null;
  try {
    for (const { service, account } of items) await deps.vault.protects(service, account, options);
    return null;
  } catch (error) {
    return keychainFailure(error);
  }
}

/** The modification time of the item just stored, for its audit record; "" when the Keychain does not say. */
const storedAt = (deps: Deps, service: string, account: string, origin: string): Promise<string> =>
  deps.keychain
    .modifiedAt(service, account)
    .then((time) => deps.vault.stamp(service, account, origin, time))
    .catch(() => "");

/** The value an approved replacement would put back; null when there is none, or when it is damaged and nobody can use it. */
const previousValue = (deps: Deps, service: string, account: string): Promise<SecretBuffer | null> =>
  deps.keychain.get(service, account).catch((error: unknown) => {
    if (keychainFailure(error).code === "vault_damaged") return null;
    throw error;
  });

/** The value of a protected item, for the browser script; undefined for a plain one, which the script reads by itself. */
const protectedValue = async (deps: Deps, { service, account }: { service: string; account: string }): Promise<SecretBuffer | undefined> =>
  (await deps.vault.isProtected(service, account)) ? ((await deps.keychain.get(service, account)) ?? undefined) : undefined;

/** What a capture says about its item, only with the vault on. */
const protectedField = async (deps: Deps, service: string, account: string): Promise<{ protected?: boolean }> =>
  deps.vault.state === "on" ? { protected: await deps.vault.isProtected(service, account) } : {};

const errnoOf = (error: unknown): string | undefined => (error as { code?: unknown })?.code as string | undefined;

/**
 * `zks capture file --store SERVICE/ACCOUNT PATH`: a downloaded key file into a Keychain item, then
 * the file is deleted. Only a regular, non-symlink file of 1-64 KiB inside ~/Downloads or cwd (after
 * the parent's realpath) is accepted. It always asks first, before the file is read; a failed write
 * puts the old value back and keeps the file. Only the length is reported; the audit holds no path.
 */
export async function captureFile(deps: Deps, flags: Map<string, string>, path: string | undefined, redactor: Redactor): Promise<RunOutput> {
  const ref = flags.get("--store");
  if (ref === undefined || path === undefined) throw new UsageError(FILE_USAGE);
  // Never echoed: a control character would forge a dialog line.
  if (!CAPTURE_FILE_PATH.test(path)) throw new UsageError("PATH must be 1-1024 characters without control characters");
  let service: string, account: string;
  try {
    ({ service, account } = keychainRef(ref, "--store"));
  } catch (error) {
    throw new UsageError(error instanceof Error ? error.message : String(error));
  }
  if (service.toLowerCase() === ZKS_KEYCHAIN_SERVICE) {
    throw new UsageError("capture file cannot use the Keychain service zks; use `zks auth set` for provider tokens");
  }
  const store = `${service}/${account}`;
  const options = { plain: flags.has("--plain") };
  const base = { command: "capture", mode: "file", store };
  const audit = deps.openAudit();
  try {
    let approval: ApprovalMode | undefined;
    const finish = async (
      result: AuditResult,
      outcome: { code: FileFailure; restored?: true; message?: string } | { length: number; deleted: boolean },
    ) => {
      const errorCode = "code" in outcome ? outcome.code : "";
      const itemModified =
        result === "applied" ? await storedAt(deps, service, account, "") : "";
      const entry = audit.append({
        ts: deps.now().toISOString(),
        actorHuman: deps.user,
        actorAgent: deps.agentId,
        project: service,
        provider: "keychain",
        target: store,
        environment: "",
        variableName: account,
        action: "capture",
        sensitive: true,
        sourceKind: "capture-file",
        result,
        providerVersion: itemModified,
        errorCode,
        ...(approval ? { approval } : {}),
      });
      const anchorError = await saveAnchor(deps, audit);
      const mirror = await deps.mirror.sync(audit);
      if (!("code" in outcome)) {
        return json(EXIT_OK, {
          ok: true,
          ...base,
          length: outcome.length,
          ...(await protectedField(deps, service, account)),
          fileDeleted: outcome.deleted,
          auditId: entry.auditId,
          mirror,
          ...anchorError,
        });
      }
      return json(result === "denied" ? EXIT_DENIED : EXIT_FAILED, {
        ok: false,
        ...base,
        error: { code: outcome.code, message: outcome.message ?? FILE_ERRORS[outcome.code] },
        ...(outcome.restored ? { restored: true } : {}),
        auditId: entry.auditId,
        mirror,
        ...anchorError,
      });
    };
    const invalid = (file: string, why: string) =>
      finish("failed", { code: "file_invalid", message: `${file} ${why}; nothing was stored or deleted` });

    // The parent is resolved, the last component never is: the file must not be a symlink.
    const requested = resolvePath(deps.cwd, path);
    const name = basename(requested);
    if (name === "") return await invalid(requested, "is not a file");
    let parent: string;
    try {
      parent = await deps.fileIo.realpath(dirname(requested));
    } catch (error) {
      if (errnoOf(error) === "ENOENT") return await finish("failed", { code: "file_not_found", message: `${requested} does not exist; nothing was stored` });
      return await invalid(requested, "has a parent directory that cannot be resolved");
    }
    const file = join(parent, name);
    const roots = await fileCaptureRoots(deps);
    const root = roots.find((candidate) => inside(candidate, parent));
    if (root === undefined) {
      return await invalid(file, "is outside ~/Downloads and the project directory (a directory inside your home)");
    }
    // Checked from home too: a project directory that is itself inside ~/.ssh is still hidden.
    const realHome = await deps.fileIo.realpath(deps.home).catch(() => resolvePath(deps.home));
    if (throughHiddenDir(root, parent) || (inside(realHome, parent) && throughHiddenDir(realHome, parent))) {
      return await invalid(file, "is inside a hidden directory");
    }
    let info: FileInfo;
    try {
      info = await deps.fileIo.lstat(file);
    } catch (error) {
      if (errnoOf(error) === "ENOENT") return await finish("failed", { code: "file_not_found", message: `${file} does not exist; nothing was stored` });
      return await invalid(file, "cannot be inspected");
    }
    if (info.symlink) return await invalid(file, "is a symbolic link");
    if (!info.regular) return await invalid(file, "is not a regular file");
    if (info.size === 0) return await invalid(file, "is empty");
    // Another name for the same inode (a hard link into ~/.ssh) would store that file's contents.
    if (info.links > 1) return await invalid(file, "has other hard links");
    if (info.size > MAX_CAPTURE_FILE) return await invalid(file, `is larger than ${MAX_CAPTURE_FILE} bytes`);

    const missing = await missingKey(deps, audit, [{ service, account }], options);
    if (missing !== null) return await finish("failed", missing);
    // Always one dialog before the file is read: the replace dialog for an existing item.
    let previous: SecretBuffer | null = null;
    const exists = await deps.keychain.has(service, account);
    const fileDialog = exists
      ? (await resolveMessages(deps.lang)).replaceFromFile(store, file, info.size)
      : (await resolveMessages(deps.lang)).storeFile(store, file, info.size);
    const lines = fileDialog.lines;
    // The dialog shows the whole path or nothing: a cut line could hide where the file is.
    if (lines.some((line) => line.length > MAX_DIALOG_LINE)) {
      return json(EXIT_USAGE, {
        ok: false,
        ...base,
        error: { code: "dialog_too_long", message: "the approval text is too long for one dialog (a line over 420 characters: shorten the path)" },
      });
    }
    approval = "dialog";
    const approved = await deps.human.approve(fileDialog.title, lines);
    if (!approved) {
      const message = exists ? undefined : "storing the file was not approved; the file was not read";
      return await finish("denied", { code: "not_approved", ...(message ? { message } : {}) });
    }
    if (exists) {
      try {
        previous = await previousValue(deps, service, account);
      } catch (error) {
        return await finish("failed", keychainFailure(error));
      }
      if (previous !== null) redactor.register(previous);
    }

    let bytes: Buffer;
    try {
      bytes = await deps.fileIo.readNoFollow(file, info);
    } catch (error) {
      previous?.dispose();
      const code = errnoOf(error);
      if (code === "ENOENT") return await finish("failed", { code: "file_not_found", message: `${file} does not exist; nothing was stored` });
      return await invalid(file, code === "ELOOP" ? "is a symbolic link" : "changed or could not be read");
    }
    // The Keychain write passes the value as UTF-8 text: any other bytes would not be stored exactly.
    if (!isUtf8(bytes)) {
      bytes.fill(0);
      previous?.dispose();
      return await invalid(file, "is not UTF-8 text");
    }
    // Adopted, so dispose() zeroes the read buffer on every path from here.
    const value = SecretBuffer.adopt(bytes);
    try {
      redactor.register(value);
      try {
        await deps.keychain.set(service, account, value, options);
      } catch (error) {
        const failure = keychainFailure(error);
        // The vault refuses before it writes: there is nothing to put back.
        if (previous === null || error instanceof VaultError) return await finish("failed", failure);
        try {
          await deps.keychain.set(service, account, previous);
          return await finish("failed", { code: "keychain_failed", restored: true });
        } catch {
          return await finish("failed", { code: "restore_failed" });
        }
      }
      // Deleted only once stored, and only while the path still names the file that was read.
      let deleted = false;
      const now = await deps.fileIo.lstat(file).catch(() => null);
      if (now !== null && !now.symlink && now.dev === info.dev && now.ino === info.ino) {
        deleted = await deps.fileIo.unlink(file).then(
          () => true,
          () => false,
        );
      }
      return await finish("applied", { length: value.length, deleted });
    } finally {
      value.dispose();
      previous?.dispose();
    }
  } finally {
    audit.close();
  }
}

/** Validates every capture option. Messages never echo a value: a selector could be a pasted secret. */
export function parseCapture(sub: string | undefined, flags: Map<string, string>): CaptureRequest {
  if (sub !== "read" && sub !== "fill") throw new UsageError(CAPTURE_USAGE);
  const space = flags.get("--space");
  const page = flags.get("--page");
  const selector = flags.get("--selector");
  const isolated = flags.has("--isolated");
  const url = flags.get("--url");
  if (isolated) {
    if (space !== undefined || page !== undefined) throw new UsageError("--isolated cannot be combined with --space or --page");
    if (selector === undefined || (sub === "read" && !flags.has("--store"))) throw new UsageError(CAPTURE_USAGE);
    if (url === undefined || !flags.has("--origin")) throw new UsageError("--isolated needs --url and --origin");
  } else {
    if (url !== undefined) throw new UsageError("--url needs --isolated");
    if (space === undefined || page === undefined || selector === undefined) throw new UsageError(CAPTURE_USAGE);
    if (sub === "read" && !flags.has("--store")) throw new UsageError(CAPTURE_USAGE);
    if (!CAPTURE_SPACE.test(space)) throw new UsageError("--space must be a positive integer (the TaskSpace id)");
    if (!CAPTURE_PAGE.test(page)) throw new UsageError("--page must be an ego page label (letters, digits, _ or -, at most 32)");
  }
  if (!CAPTURE_SELECTOR.test(selector)) throw new UsageError("--selector must be 1-300 printable ASCII characters");
  const click = flags.get("--click") ?? null;
  if (click !== null && !CAPTURE_SELECTOR.test(click)) throw new UsageError("--click must be 1-300 printable ASCII characters");
  const origin = flags.get("--origin") ?? null;
  if (origin !== null && (origin.length > MAX_CAPTURE_ORIGIN || !CAPTURE_ORIGIN.test(origin))) {
    throw new UsageError("--origin must be https://host[:port] or http://127.0.0.1|localhost[:port]");
  }
  if (isolated) {
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(checkedCaptureUrl(url as string));
    } catch (error) {
      throw new UsageError(error instanceof Error ? error.message : String(error));
    }
    if (parsedUrl.origin !== origin) throw new UsageError("--url must be on --origin");
  }
  const common = {
    space: isolated ? null : Number(space),
    page: isolated ? null : (page as string),
    isolated: isolated ? { url: url as string } : null,
    selector,
    click,
    origin,
    plain: flags.has("--plain"),
  };

  if (sub === "read") {
    let service: string, account: string;
    try {
      ({ service, account } = keychainRef(flags.get("--store") as string, "--store"));
    } catch (error) {
      throw new UsageError(error instanceof Error ? error.message : String(error));
    }
    if (service.toLowerCase() === ZKS_KEYCHAIN_SERVICE) {
      // Any other spelling of the service would store a token zks never reads.
      // A cPanel token account is pinned to the origin its name encodes.
      const pinned = (TOKEN_ACCOUNTS as readonly string[]).includes(account) ? PINNED_CAPTURE_ORIGINS[account as TokenAccount] : cpanelTokenOrigin(account);
      if (service !== ZKS_KEYCHAIN_SERVICE || pinned === null) {
        throw new UsageError(`the Keychain service zks only takes captured provider tokens: ${TOKEN_ACCOUNTS_TEXT}`);
      }
      if (origin !== pinned) throw new UsageError(`zks/${account} can only be captured with --origin ${pinned}`);
    }
    return { mode: "read", sourceKind: "capture-read", service, account, generate: null, ...common };
  }

  const store = flags.get("--store");
  const generate = flags.get("--generate");
  const generatePasswordLength = flags.get("--generate-password");
  const symbols = flags.get("--symbols");
  const from = flags.get("--from");
  const generating = store !== undefined && (generate === undefined) !== (generatePasswordLength === undefined) && from === undefined;
  if (symbols !== undefined && generatePasswordLength === undefined) throw new UsageError("--symbols needs --generate-password");
  if (!generating && !(from !== undefined && store === undefined && generate === undefined && generatePasswordLength === undefined)) {
    throw new UsageError("capture fill takes --store with --generate or --generate-password, or --from alone");
  }
  // The origin pins where a value may go: page JavaScript on any other site could read the field.
  if (origin === null) throw new UsageError("capture fill needs --origin");
  let service: string, account: string;
  try {
    ({ service, account } = generating ? keychainRef(store as string, "--store") : keychainRef(from as string, "--from"));
  } catch (error) {
    throw new UsageError(error instanceof Error ? error.message : String(error));
  }
  if (service.toLowerCase() === ZKS_KEYCHAIN_SERVICE) throw new UsageError("capture fill cannot use the Keychain service zks");
  if (!generating && common.plain) throw new UsageError("--plain needs --store");
  if (!generating) return { mode: "fill", sourceKind: "capture-from", service, account, generate: null, ...common };
  if (generatePasswordLength !== undefined) {
    const length = Number(generatePasswordLength);
    if (!/^[0-9]{1,3}$/.test(generatePasswordLength) || length < 12 || length > 128) {
      throw new UsageError("--generate-password must be an integer between 12 and 128");
    }
    // Not secret, but a repeated symbol would weight the draw toward it.
    if (symbols !== undefined && (!CAPTURE_SYMBOLS.test(symbols) || new Set(symbols).size !== symbols.length)) {
      throw new UsageError("--symbols must be 1-32 distinct printable ASCII punctuation characters");
    }
    return { mode: "fill", sourceKind: "capture-generate", service, account, generate: { length, symbols }, ...common };
  }
  const bytes = Number(generate);
  if (!/^[0-9]{1,3}$/.test(generate as string) || bytes < 16 || bytes > 128) {
    throw new UsageError("--generate must be an integer between 16 and 128");
  }
  return { mode: "fill", sourceKind: "capture-generate", service, account, generate: { bytes }, ...common };
}

/**
 * Runs zks's own ego-browser script against the agent's TaskSpace page: the value goes from the
 * page to the Keychain (read) or from the Keychain to the page (fill) inside that script, and zks
 * reports only its length. Every capture is audited and mirrored; replacing an existing item needs
 * approval, and so does filling a stored item into any origin other than the one it came from.
 */
export async function capture(
  deps: Deps,
  sub: string | undefined,
  flags: Map<string, string>,
  redactor: Redactor,
  path: string | undefined,
): Promise<RunOutput> {
  if (sub === "recipes") {
    return json(EXIT_OK, { ok: true, recipes: Object.entries(LOGIN_RECIPES).map(([name, recipe]) => ({ name, ...recipe })) });
  }
  if (sub === "clipboard") return captureClipboard(deps, flags, redactor);
  if (sub === "file") return captureFile(deps, flags, path, redactor);
  const req = parseCapture(sub, flags);
  const store = `${req.service}/${req.account}`;
  const base = { command: "capture", mode: req.mode, store, origin: req.origin, ...(req.isolated ? { isolated: true } : {}) };
  const audit = deps.openAudit();
  try {
    let approval: ApprovalMode | undefined;
    const finish = async (
      result: AuditResult,
      outcome: { code: CaptureFailure; message?: string; restored?: true } | { length: number },
    ) => {
      const errorCode = "code" in outcome ? outcome.code : "";
      // A successful read or generate records the stored item's modification time, which a later
      // fill --from must match exactly to stay silent.
      const itemModified =
        result === "applied" && req.sourceKind !== "capture-from"
          ? await storedAt(deps, req.service, req.account, req.origin ?? "")
          : "";
      const entry = audit.append({
        ts: deps.now().toISOString(),
        actorHuman: deps.user,
        actorAgent: deps.agentId,
        project: req.service,
        provider: "keychain",
        target: store,
        environment: req.origin ?? "",
        variableName: req.account,
        action: "capture",
        sensitive: true,
        sourceKind: req.sourceKind,
        result,
        providerVersion: itemModified,
        errorCode,
        ...(approval ? { approval } : {}),
      });
      const anchorError = await saveAnchor(deps, audit);
      const mirror = await deps.mirror.sync(audit);
      if (!("code" in outcome)) {
        return json(EXIT_OK, { ok: true, ...base, length: outcome.length, ...(await protectedField(deps, req.service, req.account)), auditId: entry.auditId, mirror, ...anchorError });
      }
      return json(result === "denied" ? EXIT_DENIED : EXIT_FAILED, {
        ok: false,
        ...base,
        error: { code: outcome.code, message: outcome.message ?? CAPTURE_ERRORS[outcome.code] },
        ...(outcome.restored ? { restored: true } : {}),
        auditId: entry.auditId,
        mirror,
        ...anchorError,
      });
    };

    const egoBrowser = deps.tools.egoBrowser;
    if (!egoBrowser) return await finish("failed", { code: "browser_failed" });
    // Isolated: checked before any dialog or Keychain write, so a refusal stores nothing.
    const profileId = req.isolated ? captureProfile(await deps.readConfig()) : null;
    if (req.isolated && profileId === null) return await finish("failed", { code: "isolated_profile_unset" });
    let existed = false;
    if (req.sourceKind === "capture-from" && !(await deps.keychain.has(req.service, req.account))) return await finish("failed", { code: "not_found" });
    const missing = await missingKey(deps, audit, [req], req);
    if (missing !== null) return await finish("failed", missing);

    if (req.sourceKind === "capture-from") {
      // Silent only into the origin the item was last captured or generated from.
      // ...and only while the item is unchanged since that capture (a later replacement
      // outside zks could be any secret).
      const recorded = audit.lastCapture(store);
      const modified = await deps.keychain.modifiedAt(req.service, req.account);
      // The item must still carry exactly the modification time recorded by that capture.
      const unchanged = recorded !== null && (await deps.vault.unchanged(req.service, req.account, recorded, modified));
      if (recorded === null || recorded.origin !== req.origin || !unchanged) {
        approval = "dialog";
        const from = recorded?.origin || UNKNOWN_PLACE;
        const changed = recorded !== null && recorded.origin === req.origin && !unchanged;
        const fill = (await resolveMessages(deps.lang)).fillStored({ store, origin: req.origin ?? "", from, changed });
        if (!(await deps.human.approve(fill.title, fill.lines))) {
          return await finish("denied", { code: "not_approved", message: "filling the stored item into this origin was not approved" });
        }
      }
    } else if (await deps.keychain.has(req.service, req.account)) {
      existed = true;
      approval = "dialog";
      const replace = (await resolveMessages(deps.lang)).replaceFromBrowser({
        store,
        mode: req.mode === "read" ? "read" : "generate",
        where: req.isolated
          ? { isolated: true, origin: req.origin, profile: profileId ?? "" }
          : { isolated: false, origin: req.origin ?? null, space: String(req.space), page: String(req.page) },
      });
      if (!(await deps.human.approve(replace.title, replace.lines))) return await finish("denied", { code: "not_approved" });
    }

    // Whether the item is, or will be, one that only zks can open.
    let sealed: boolean;
    try {
      sealed = vaultUsed(deps, audit) && (await deps.vault.protects(req.service, req.account, req));
    } catch (error) {
      return await finish("failed", keychainFailure(error));
    }

    // An approved replacement keeps the old value in memory only, to write it back if the capture
    // does not end ok (a read stores from inside the script, so this runs after the script returns).
    let previous: SecretBuffer | null = null;
    if (existed) {
      try {
        previous = await previousValue(deps, req.service, req.account);
      } catch (error) {
        return await finish("failed", keychainFailure(error));
      }
      if (previous !== null) redactor.register(previous);
    }
    try {
      /** Writes the old value back; false when that write failed. */
      const restore = async (): Promise<boolean> => {
        if (previous === null) return true;
        try {
          await deps.keychain.set(req.service, req.account, previous);
          return true;
        } catch {
          return false;
        }
      };
      /** A failure after the item may have been replaced: restore first, then audit it. */
      const fail = async (code: CaptureFailure, said: { message?: string } = {}) => {
        if (previous === null || !written.maybe) return await finish("failed", { code, ...said });
        if (await restore()) return await finish("failed", { code, ...said, restored: true });
        return await finish("failed", {
          code: "restore_failed",
          message:
            `the capture failed (${code}) and the previous value of the Keychain item could not be written back; ` +
            "the item now holds whatever the capture left",
        });
      };

      // The script itself writes a plain item, and does not say how far it came.
      const written = { maybe: req.mode === "read" && !sealed };
      let outcome: CaptureOutcome;
      try {
        if (req.generate !== null) {
          const randomSource = deps.randomBytes ?? nodeRandomBytes;
          let value: SecretBuffer;
          if ("length" in req.generate) {
            value = generatePassword(req.generate.length, req.generate.symbols, randomSource);
          } else {
            const random = randomSource(req.generate.bytes);
            value = SecretBuffer.adopt(Buffer.from(random.toString("base64url"), "utf8"));
            random.fill(0);
          }
          redactor.register(value);
          try {
            written.maybe = true;
            await deps.keychain.set(req.service, req.account, value, req);
          } catch (error) {
            return error instanceof VaultError ? await finish("failed", keychainFailure(error)) : await fail("keychain_failed");
          } finally {
            value.dispose();
          }
        }
        outcome = await captureStep(deps, egoBrowser, req, profileId, sealed, redactor, written);
      } catch (error) {
        if (error instanceof VaultError) {
          const { code, ...said } = keychainFailure(error);
          return await fail(code, said);
        }
        // A thrown error is still reported as before, after the old value is back.
        if (!(await restore())) return await fail("browser_failed");
        throw error;
      }
      // A refused isolated fill --generate(-password) filled nothing: drop the item zks just created for it.
      if (!outcome.ok && req.generate !== null && !existed && ISOLATION_REFUSALS.includes(outcome.code)) {
        await deps.keychain.remove(req.service, req.account).catch(() => false);
      }
      // Awaited inside the try: the audit store must stay open until finish has synced the mirror.
      return outcome.ok ? await finish("applied", { length: outcome.length }) : await fail(outcome.code);
    } finally {
      previous?.dispose();
    }
  } finally {
    audit.close();
  }
}

/** Validates `capture login`, with a --recipe filling only the flags that were not given. Never echoes a value. */
export function parseLogin(flags: Map<string, string>): LoginRequest {
  const recipeName = flags.get("--recipe");
  const recipe = recipeName === undefined ? null : loginRecipe(recipeName);
  if (recipeName !== undefined && recipe === null) throw new UsageError("unknown recipe; `zks capture recipes` lists them");
  if (recipe !== null && recipe.requiresOrigin && !flags.has("--origin")) throw new UsageError(`recipe ${recipeName} needs --origin`);
  const origin = flags.get("--origin") ?? recipe?.origin ?? undefined;
  const url = flags.get("--url") ?? recipe?.url ?? (recipe !== null && origin !== undefined ? `${origin}/` : undefined);
  const user = flags.get("--user");
  const userSelector = flags.get("--user-selector") ?? recipe?.userSelector;
  const passwordSelector = flags.get("--password-selector") ?? recipe?.passwordSelector;
  const submitSelector = flags.get("--submit-selector") ?? recipe?.submitSelector;
  const successSelector = flags.get("--success-selector") ?? recipe?.successSelector ?? null;
  const from = flags.get("--from");
  const totpFrom = flags.get("--totp-from");
  const codeSelector = flags.get("--code-selector");
  const codeSubmitSelector = flags.get("--code-submit-selector") ?? null;
  const isolated = flags.has("--isolated");
  const space = flags.get("--space");
  const page = flags.get("--page");
  if (isolated && (space !== undefined || page !== undefined)) throw new UsageError("--isolated cannot be combined with --space or --page");
  if (
    origin === undefined || url === undefined || user === undefined || userSelector === undefined || passwordSelector === undefined ||
    submitSelector === undefined || from === undefined || (!isolated && (space === undefined || page === undefined))
  ) {
    throw new UsageError(LOGIN_USAGE);
  }
  if (!isolated) {
    if (!CAPTURE_SPACE.test(space as string)) throw new UsageError("--space must be a positive integer (the TaskSpace id)");
    if (!CAPTURE_PAGE.test(page as string)) throw new UsageError("--page must be an ego page label (letters, digits, _ or -, at most 32)");
  }
  if (origin.length > MAX_CAPTURE_ORIGIN || !CAPTURE_ORIGIN.test(origin)) {
    throw new UsageError("--origin must be https://host[:port] or http://127.0.0.1|localhost[:port]");
  }
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(checkedCaptureUrl(url));
  } catch (error) {
    throw new UsageError(error instanceof Error ? error.message : String(error));
  }
  if (parsedUrl.origin !== origin) throw new UsageError("--url must be on --origin");
  if (!LOGIN_USER.test(user)) throw new UsageError("--user must be 1-254 printable ASCII characters");
  const selectors: Array<[string, string | null]> = [
    ["--user-selector", userSelector],
    ["--password-selector", passwordSelector],
    ["--submit-selector", submitSelector],
    ["--success-selector", successSelector],
    ["--code-selector", codeSelector ?? null],
    ["--code-submit-selector", codeSubmitSelector],
  ];
  for (const [flag, value] of selectors) {
    if (value !== null && !CAPTURE_SELECTOR.test(value)) throw new UsageError(`${flag} must be 1-300 printable ASCII characters`);
  }
  const itemOf = (value: string, flag: string) => {
    let ref: { service: string; account: string };
    try {
      ref = keychainRef(value, flag);
    } catch (error) {
      throw new UsageError(error instanceof Error ? error.message : String(error));
    }
    if (ref.service.toLowerCase() === ZKS_KEYCHAIN_SERVICE) throw new UsageError("capture login cannot use the Keychain service zks");
    return ref;
  };
  const { service, account } = itemOf(from, "--from");
  if (codeSubmitSelector !== null && (totpFrom === undefined || codeSelector === undefined)) {
    throw new UsageError("--code-submit-selector needs --totp-from and --code-selector");
  }
  if ((totpFrom === undefined) !== (codeSelector === undefined)) throw new UsageError("--totp-from and --code-selector go together");
  const code =
    totpFrom === undefined || codeSelector === undefined
      ? undefined
      : { ...itemOf(totpFrom, "--totp-from"), selector: codeSelector, submitSelector: codeSubmitSelector };
  return {
    space: isolated ? null : Number(space),
    page: isolated ? null : (page as string),
    isolated,
    origin,
    url,
    user,
    userSelector,
    passwordSelector,
    submitSelector,
    successSelector,
    service,
    account,
    code,
    agent: flags.get("--agent"),
  };
}

const loginFlags = (login: LoginConfig): Map<string, string> =>
  new Map(Object.entries(login).map(([field, value]) => [LOGIN_FLAGS[field as keyof LoginConfig], value as string]));

/** What is wrong with the logins of a policy: each one is checked as the flags it stands for. */
export function checkLogins(logins: Record<string, LoginConfig>): string[] {
  return Object.entries(logins).flatMap(([name, login]) => {
    try {
      parseLogin(new Map([...loginFlags(login), ["--isolated", ""]]));
      return [];
    } catch (error) {
      if (!(error instanceof UsageError)) throw error;
      if (error.message === LOGIN_USAGE) {
        return [`logins.${name}: needs origin, url, user, userSelector, passwordSelector, submitSelector and from (a recipe can fill some)`];
      }
      const fields = Object.entries(LOGIN_FLAGS);
      return [`logins.${name}: ${error.message.replace(/--[a-z-]+/g, (flag) => fields.find(([, f]) => f === flag)?.[0] ?? flag)}`];
    }
  });
}

/** The login to start and, with --name, the other logins of the policy that --with adds to the same dialog. */
function requestedLogins(
  flags: Map<string, string>,
  logins: Record<string, LoginConfig>,
): { req: LoginRequest; others: Array<{ name: string; req: LoginRequest }> } {
  const name = flags.get("--name");
  if (name === undefined) {
    for (const flag of ["--with", "--policy"]) if (flags.has(flag)) throw new UsageError(`${flag} needs --name`);
    return { req: parseLogin(flags), others: [] };
  }
  const mixed = Object.values(LOGIN_FLAGS).find((flag) => flags.has(flag));
  if (mixed !== undefined) throw new UsageError(`${mixed} cannot be combined with --name: the login comes from the policy`);
  if (!Object.hasOwn(logins, name)) throw new UsageError('unknown login; declare it in "logins" of the policy');
  const names = flags.get("--with")?.split(",") ?? [];
  if (names.some((other, i) => other === name || names.indexOf(other) !== i || !Object.hasOwn(logins, other))) {
    throw new UsageError("--with must list other logins of the policy, separated by commas, each one once");
  }
  const request = (login: string) => parseLogin(new Map([...flags, ...loginFlags(logins[login]!)]));
  return { req: request(name), others: names.map((other) => ({ name: other, req: request(other) })) };
}

/** SERVICE/ACCOUNT of the secret that makes the verification code; undefined for a login without one. */
const codeItemOf = ({ code }: LoginRequest): string | undefined => (code === undefined ? undefined : `${code.service}/${code.account}`);

const hasItems = async (deps: Deps, req: LoginRequest): Promise<boolean> =>
  (await deps.keychain.has(req.service, req.account)) && (req.code === undefined || (await deps.keychain.has(req.code.service, req.code.account)));

/**
 * What the dialog says about the secrets of a login, from metadata only, and the key that remembers the login:
 * null when the Keychain does not say when an item changed, because another secret could not be told apart.
 */
async function loginFacts(deps: Deps, audit: AuditStore, req: LoginRequest, profile: string | null) {
  const item = `${req.service}/${req.account}`;
  const recorded = audit.lastCapture(item);
  const modified = await deps.keychain.modifiedAt(req.service, req.account);
  const { origin, url, user, userSelector, passwordSelector, submitSelector, successSelector } = req;
  const identity = { origin, url, user, userSelector, passwordSelector, submitSelector, successSelector, item, profile };
  const codeItem = codeItemOf(req);
  const codeModified = req.code === undefined ? undefined : await deps.keychain.modifiedAt(req.code.service, req.code.account);
  const code =
    req.code === undefined || codeItem === undefined || !codeModified
      ? {}
      : { code: { item: codeItem, itemModified: codeModified.toISOString(), selector: req.code.selector, submitSelector: req.code.submitSelector } };
  return {
    item,
    codeItem,
    from: recorded?.origin || UNKNOWN_PLACE,
    changed: recorded !== null && !(await deps.vault.unchanged(req.service, req.account, recorded, modified)),
    trustKey: modified === null || codeModified === null ? null : loginTrustKey({ ...identity, itemModified: modified.toISOString(), ...code }),
  };
}

/**
 * Logs an ego-browser session into a site with a stored password: zks's own script sets the
 * username, reads the Keychain item and types it into the password field inside ego, submits, does
 * the same with the verification code when the login has one, and reports booleans only. A login
 * asks first unless that exact login is remembered (15 minutes or 1 hour); the audit holds the origin and the item. `logins` are the policy's, for --name and --with.
 */
export async function captureLogin(deps: Deps, flags: Map<string, string>, logins: Record<string, LoginConfig> = {}): Promise<RunOutput> {
  const { req, others } = requestedLogins(flags, logins);
  const name = flags.get("--name");
  const item = `${req.service}/${req.account}`;
  const codeFrom = codeItemOf(req);
  const base = {
    command: "capture",
    mode: "login",
    ...(name === undefined ? {} : { name }),
    origin: req.origin,
    from: item,
    ...(codeFrom === undefined ? {} : { codeFrom }),
    ...(req.isolated ? { isolated: true } : {}),
  };
  const audit = deps.openAudit();
  try {
    let approval: ApprovalMode | undefined;
    /** What a remembered login adds to the output. */
    let remembered: { approval?: "trusted"; trustedUntil?: string; trustError?: string } = {};
    const finish = async (
      result: AuditResult,
      outcome:
        | { code: CaptureFailure; message?: string; finalOrigin?: string }
        | { loggedIn: boolean; finalOrigin: string; pending?: LoginPending; left?: { space: string; page: string } },
    ) => {
      const entry = audit.append({
        ts: deps.now().toISOString(),
        actorHuman: deps.user,
        actorAgent: req.agent ?? deps.agentId,
        project: req.service,
        provider: "capture",
        target: req.origin,
        environment: codeFrom === undefined ? "" : `code:${codeFrom}`,
        variableName: item,
        action: "capture",
        sensitive: true,
        sourceKind: "capture-login",
        result,
        providerVersion: "",
        errorCode: "code" in outcome ? outcome.code : "",
        ...(approval ? { approval } : {}),
      });
      const anchorError = await saveAnchor(deps, audit);
      const mirror = await deps.mirror.sync(audit);
      if (!("code" in outcome)) {
        return json(EXIT_OK, {
          ok: true,
          ...base,
          loggedIn: outcome.loggedIn,
          finalOrigin: outcome.finalOrigin,
          ...(outcome.pending ? { pending: outcome.pending } : {}),
          ...(outcome.left ?? {}),
          ...remembered,
          auditId: entry.auditId,
          mirror,
          ...anchorError,
        });
      }
      return json(result === "denied" ? EXIT_DENIED : EXIT_FAILED, {
        ok: false,
        ...base,
        error: { code: outcome.code, message: outcome.message ?? CAPTURE_ERRORS[outcome.code] },
        ...(outcome.finalOrigin !== undefined ? { finalOrigin: outcome.finalOrigin } : {}),
        ...remembered,
        auditId: entry.auditId,
        mirror,
        ...anchorError,
      });
    };

    const egoBrowser = deps.tools.egoBrowser;
    if (!egoBrowser) return await finish("failed", { code: "browser_failed" });
    const profileId = req.isolated ? captureProfile(await deps.readConfig()) : null;
    if (req.isolated && profileId === null) return await finish("failed", { code: "isolated_profile_unset" });
    if (!(await hasItems(deps, req))) return await finish("failed", { code: "not_found" });

    for (const other of others) {
      if (await hasItems(deps, other.req)) continue;
      return await finish("failed", { code: "not_found", message: `the Keychain item of login "${other.name}" was not found` });
    }

    const missing = await missingKey(deps, audit, req.code === undefined ? [req] : [req, req.code]);
    if (missing !== null) return await finish("failed", missing);

    const { from, changed, trustKey } = await loginFacts(deps, audit, req, profileId);
    // A trust.json that cannot be read or verified remembers nothing: the dialog opens.
    const trust = deps.human.unattended ? [] : (await loadTrust(deps).catch(() => ({ destinations: [] }))).destinations;
    if (trustKey !== null && trust.some((d) => d.key === trustKey && isTrustActive(d, deps.now().getTime()))) {
      approval = "trusted";
      remembered = { approval };
    } else {
      const otherFacts = await Promise.all(
        others.map(async (o) => ({ name: o.name, url: o.req.url, user: o.req.user, ...(await loginFacts(deps, audit, o.req, profileId)) })),
      );
      const keys = [trustKey, ...otherFacts.map((o) => o.trustKey)].filter((key) => key !== null);
      const rememberable = keys.length === 1 + others.length;
      const { title, lines } = (await resolveMessages(deps.lang)).login({
        origin: req.origin,
        url: req.url,
        user: req.user,
        item,
        codeItem: codeFrom,
        from,
        changed,
        browser: req.isolated ? { isolated: true, profile: profileId ?? "" } : { isolated: false, space: String(req.space), page: String(req.page) },
        rememberable,
        others: otherFacts,
      });
      if (lines.length > MAX_DIALOG_LINES || lines.some((line) => line.length > MAX_DIALOG_LINE) || lines.join("\n").length > MAX_DIALOG_TEXT) {
        const fix =
          name === undefined
            ? "a line over 420 characters: shorten --url, --user or the --from item name"
            : "list fewer logins in --with, or shorten a url, a user or an item name in the policy";
        return json(EXIT_USAGE, { ok: false, error: { code: "dialog_too_long", message: `the approval text is too long for one dialog (${fix})` } });
      }
      approval = "dialog";
      const decision = rememberable ? await deps.human.approveWithTrust(title, lines, "login") : (await deps.human.approve(title, lines)) ? "once" : "deny";
      const time = REMEMBER_CHOICES.login.find((t) => t === decision);
      if (decision !== "once" && time === undefined) {
        return await finish("denied", { code: "not_approved", message: "the login was not approved; nothing was read" });
      }
      if (time !== undefined) {
        remembered = await rememberTrust(deps, keys.map((key) => ({ key })), time, req.agent ?? deps.agentId, deps.now()).then(
          (trustedUntil) => ({ trustedUntil }),
          () => ({ trustError: "could not remember the login; this one was still approved" }),
        );
      }
    }

    const spaceName = req.isolated ? `zks-capture-${(deps.randomBytes ?? nodeRandomBytes)(8).toString("hex")}` : null;
    const values: ProtectedValues = {};
    const spec: CaptureScriptSpec = {
      mode: "login",
      space: req.space,
      page: req.page,
      selector: req.passwordSelector,
      click: null,
      origin: req.origin,
      service: req.service,
      account: req.account,
      waitMs: CAPTURE_WAIT_MS,
      ...(profileId !== null && spaceName !== null ? { isolated: { profileId, url: req.url, name: spaceName } } : {}),
      login: { url: req.url, user: req.user, userSelector: req.userSelector, submitSelector: req.submitSelector, successSelector: req.successSelector, code: req.code },
    };
    let outcome: LoginOutcome;
    try {
      if (vaultUsed(deps, audit)) {
        values.value = await protectedValue(deps, req);
        if (req.code !== undefined) values.code = await protectedValue(deps, req.code);
      }
      outcome = await runLogin(deps.exec, egoBrowser, spec, values);
    } catch (error) {
      if (!(error instanceof VaultError)) throw error;
      return await finish("failed", keychainFailure(error));
    } finally {
      values.value?.dispose();
      values.code?.dispose();
    }
    if (outcome.ok) {
      // A pending isolated login left its page open in the capture profile: name it for the human.
      const left = outcome.pending !== undefined && outcome.pending !== "unknown" && spaceName !== null ? { space: spaceName, page: ISOLATED_PAGE } : undefined;
      return await finish("applied", { ...outcome, ...(left ? { left } : {}) });
    }
    if (outcome.code === "login_redirected") {
      return await finish("failed", {
        code: "login_redirected",
        message: `the page left --origin during the login (final origin ${outcome.finalOrigin})`,
        finalOrigin: outcome.finalOrigin,
      });
    }
    return await finish("failed", { code: outcome.code });
  } finally {
    audit.close();
  }
}

/** Runs zks's capture script for req; the value never leaves it, except to zks itself when the item is protected (`sealed`). */
async function captureStep(
  deps: Deps,
  egoBrowser: string,
  req: CaptureRequest,
  profileId: string | null,
  sealed: boolean,
  redactor: Redactor,
  written: { maybe: boolean },
): Promise<CaptureOutcome> {
  let stored = false;
  let refused: VaultError | null = null;
  const values: ProtectedValues = {};
  if (sealed && req.mode === "read") {
    values.store = async (value) => {
      redactor.register(value);
      try {
        await deps.keychain.set(req.service, req.account, value, req);
      } catch (error) {
        if (error instanceof VaultError) refused = error;
        else written.maybe = true;
        throw error;
      }
      written.maybe = true;
      stored = true;
    };
  } else if (sealed) {
    values.value = await protectedValue(deps, req);
  }
  const spec: CaptureScriptSpec = {
    mode: req.mode,
    space: req.space,
    page: req.page,
    selector: req.selector,
    click: req.click,
    origin: req.origin,
    service: req.service,
    account: req.account,
    waitMs: CAPTURE_WAIT_MS,
    ...(req.isolated && profileId !== null
      ? {
          isolated: {
            profileId,
            url: req.isolated.url,
            name: `zks-capture-${(deps.randomBytes ?? nodeRandomBytes)(8).toString("hex")}`,
          },
        }
      : {}),
  };
  try {
    const outcome = await runCapture(deps.exec, egoBrowser, spec, values);
    // The script only knows that it was not stored; the vault said why.
    if (refused !== null) throw refused;
    // The script cannot say it stored a value that never arrived.
    return outcome.ok && values.store && !stored ? { ok: false, code: "keychain_failed" } : outcome;
  } finally {
    values.value?.dispose();
  }
}
