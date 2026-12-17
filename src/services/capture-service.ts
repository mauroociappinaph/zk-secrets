/**
 * Capture service for zk-secrets
 * Handles capture read/fill/login/clipboard/file operations
 * Extracted from src/run.ts as part of service decomposition
 */

import { randomBytes as nodeRandomBytes } from "node:crypto";
import { join, basename, dirname, relative, resolve as resolvePath, sep, isAbsolute } from "node:path";
import { isUtf8 } from "node:buffer";
import { openAuditStore, GENESIS_HASH } from "../audit/store.ts";
import { readAuditAnchor, writeAuditAnchor } from "../audit/anchor.ts";
import { createSheetsMirror } from "../audit/mirror.ts";
import { LOGIN_RECIPES, loginRecipe } from "../capture/recipes.ts";
import { runCapture, runLogin } from "../capture/run.ts";
import { CAPTURE_WAIT_MS, ISOLATED_PAGE, type CaptureErrorCode, type CaptureOutcome, type LoginPending } from "../capture/script.ts";
import { MAX_LINES, type HumanChannel } from "../gate/dialog.ts";
import { SAFE_PATH, resolveExecutable, type Exec, type SpawnInherited, type SpawnedChild } from "../platform/exec.ts";
import { zksPaths } from "../platform/paths.ts";
import type { FileInfo, FileIo } from "../platform/files.ts";
import { ZKS_KEYCHAIN_SERVICE, type Keychain } from "../platform/keychain.ts";
import { TokenBucketRateLimiter } from "../rate-limit/rate-limiter.ts";
import type { ApprovalMode, AuditRecord, AuditResult, AuditStore, CaptureSourceKind, Mirror, MirrorResult, WrittenDestination } from "../audit/types.ts";
import { Redactor } from "../secret/redactor.ts";
import { SecretBuffer } from "../secret/secret-buffer.ts";
import { SourceError, clearClipboard, createResolver, generatePassword, pasteClipboard } from "../sources/resolve.ts";
import type { Provider, SourceSpec, TargetConfig } from "../policy/types.ts";
import { VARIABLE_NAME } from "../policy/validate.ts";
import { cpanelTokenOrigin } from "../sinks/cpanel.ts";
import type { Deps, RunOutput } from "../run.ts";
import { EXIT_OK, EXIT_FAILED, EXIT_DENIED, EXIT_USAGE } from "../run.ts";
import { MAX_OPERATIONS_PER_APPROVAL, MAX_DIALOG_LINE, MAX_DIALOG_TEXT } from "../run.ts";

/** Local json helper (not exported from run.ts) */
function json(exitCode: number, body: Record<string, unknown>): RunOutput {
  return { exitCode, stdout: `${JSON.stringify(body, null, 2)}\n` };
}

/** Local saveAnchor helper (not exported from run.ts) */
async function saveAnchor(deps: Deps, store: AuditStore): Promise<{ anchorError?: string }> {
  try {
    await writeAuditAnchor(deps.keychain, store.head());
    return {};
  } catch {
    return { anchorError: "could not store the audit anchor in the Keychain" };
  }
}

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

/** Clipboard failure codes */
export type ClipboardFailure = "clipboard_empty" | "clipboard_unavailable" | "keychain_failed" | "not_approved" | "restore_failed";

export const CLIPBOARD_ERRORS: Record<ClipboardFailure, string> = {
  clipboard_empty: "the clipboard is empty; nothing was stored",
  clipboard_unavailable: "the clipboard could not be read (pbpaste); nothing was stored",
  keychain_failed: "the macOS Keychain did not accept the item",
  not_approved: "replacing the Keychain item was not approved; the clipboard was not read",
  restore_failed: "the Keychain write failed and the previous value could not be written back",
};

/** File failure codes */
export type FileFailure = "file_invalid" | "file_not_found" | "keychain_failed" | "not_approved" | "restore_failed";

export const FILE_ERRORS: Record<FileFailure, string> = {
  file_invalid: "the file cannot be stored; nothing was stored or deleted",
  file_not_found: "the file does not exist; nothing was stored",
  keychain_failed: "the macOS Keychain did not accept the item; the file was kept",
  not_approved: "replacing the Keychain item was not approved; the file was not read",
  restore_failed: "the Keychain write failed and the previous value could not be written back; the file was kept",
};

/** Capture failure codes */
export type CaptureFailure =
  | CaptureErrorCode
  | "not_approved"
  | "isolated_profile_unset"
  | "restore_failed";

export const CAPTURE_ERRORS: Record<CaptureFailure, string> = {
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
  agent: string | undefined;
}

/** KEYCHAIN_ID validation */
const KEYCHAIN_ID = /^[A-Za-z0-9_.-]{1,128}$/;

/** The only zks tokens a capture may write (typed). */
export type TokenAccount = "vercel" | "railway" | "supabase" | "netlify" | "sheets-hmac";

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

/**
 * Parse capture command options into a CaptureRequest.
 * Messages never echo a value: a selector could be a pasted secret.
 */
export function parseCapture(sub: string | undefined, flags: Map<string, string>): CaptureRequest {
  if (sub !== "read" && sub !== "fill") {
    throw new Error(CAPTURE_USAGE);
  }
  const space = flags.get("--space");
  const page = flags.get("--page");
  const selector = flags.get("--selector");
  const isolated = flags.has("--isolated");
  const url = flags.get("--url");
  if (isolated) {
    if (space !== undefined || page !== undefined) {
      throw new Error("--isolated cannot be combined with --space or --page");
    }
    if (selector === undefined || (sub === "read" && !flags.has("--store"))) {
      throw new Error(CAPTURE_USAGE);
    }
    if (url === undefined || !flags.has("--origin")) {
      throw new Error("--isolated needs --url and --origin");
    }
  } else {
    if (url !== undefined) {
      throw new Error("--url needs --isolated");
    }
    if (space === undefined || page === undefined || selector === undefined) {
      throw new Error(CAPTURE_USAGE);
    }
    if (sub === "read" && !flags.has("--store")) {
      throw new Error(CAPTURE_USAGE);
    }
    if (!CAPTURE_SPACE.test(space as string)) {
      throw new Error("--space must be a positive integer (the TaskSpace id)");
    }
    if (!CAPTURE_PAGE.test(page as string)) {
      throw new Error("--page must be an ego page label (letters, digits, _ or -, at most 32)");
    }
  }
  if (!CAPTURE_SELECTOR.test(selector as string)) {
    throw new Error("--selector must be 1-300 printable ASCII characters");
  }
  const click = flags.get("--click") ?? null;
  if (click !== null && !CAPTURE_SELECTOR.test(click)) {
    throw new Error("--click must be 1-300 printable ASCII characters");
  }
  const origin = flags.get("--origin") ?? null;
  if (origin !== null && (origin.length > MAX_CAPTURE_ORIGIN || !CAPTURE_ORIGIN.test(origin))) {
    throw new Error("--origin must be https://host[:port] or http://127.0.0.1|localhost[:port]");
  }
  if (isolated && new URL(checkedCaptureUrl(url as string)).origin !== origin) {
    throw new Error("--url must be on --origin");
  }
  const common = {
    space: isolated ? null : Number(space),
    page: isolated ? null : (page as string),
    isolated: isolated ? { url: url as string } : null,
    selector,
    click,
    origin,
  };

  if (sub === "read") {
    const store = flags.get("--store");
    if (store === undefined) {
      throw new Error(CAPTURE_USAGE);
    }
    const { service, account } = keychainRef(store, "--store");
    if (service.toLowerCase() === ZKS_KEYCHAIN_SERVICE) {
      const pinned = (Object.keys(PINNED_CAPTURE_ORIGINS) as string[]).includes(account)
        ? PINNED_CAPTURE_ORIGINS[account as keyof typeof PINNED_CAPTURE_ORIGINS]
        : cpanelTokenOrigin(account);
      if (service !== ZKS_KEYCHAIN_SERVICE || pinned === null) {
        throw new Error(
          `the Keychain service zks only takes captured provider tokens: ${Object.keys(PINNED_CAPTURE_ORIGINS).join(", ")}`,
        );
      }
      if (origin !== pinned) {
        throw new Error(`zks/${account} can only be captured with --origin ${pinned}`);
      }
    }
    return { mode: "read", sourceKind: "capture-read", service, account, generate: null, ...common };
  }

  const storeFlag = flags.get("--store");
  const generate = flags.get("--generate");
  const generatePasswordLength = flags.get("--generate-password");
  const symbols = flags.get("--symbols");
  const from = flags.get("--from");
  const generating =
    storeFlag !== undefined && (generate === undefined) !== (generatePasswordLength === undefined) && from === undefined;
  if (symbols !== undefined && generatePasswordLength === undefined) {
    throw new Error("--symbols needs --generate-password");
  }
  if (
    !generating &&
    !(from !== undefined && storeFlag === undefined && generate === undefined && generatePasswordLength === undefined)
  ) {
    throw new Error("capture fill takes --store with --generate or --generate-password, or --from alone");
  }
  // The origin pins where a value may go: page JavaScript on any other site could read the field.
  if (origin === null) {
    throw new Error("capture fill needs --origin");
  }
  const { service, account } = generating ? keychainRef(storeFlag as string, "--store") : keychainRef(from as string, "--from");
  if (service.toLowerCase() === ZKS_KEYCHAIN_SERVICE) {
    throw new Error("capture fill cannot use the Keychain service zks");
  }
  if (!generating) {
    return { mode: "fill", sourceKind: "capture-from", service, account, generate: null, ...common };
  }
  if (generatePasswordLength !== undefined) {
    const length = Number(generatePasswordLength);
    if (!/^[0-9]{1,3}$/.test(generatePasswordLength) || length < 12 || length > 128) {
      throw new Error("--generate-password must be an integer between 12 and 128");
    }
    // Not secret, but a repeated symbol would weight the draw toward it.
    if (symbols !== undefined && (!CAPTURE_SYMBOLS.test(symbols) || new Set(symbols).size !== symbols.length)) {
      throw new Error("--symbols must be 1-32 distinct printable ASCII punctuation characters");
    }
    return { mode: "fill", sourceKind: "capture-generate", service, account, generate: { length, symbols }, ...common };
  }
  const bytes = Number(generate);
  if (!/^[0-9]{1,3}$/.test(generate as string) || bytes < 16 || bytes > 128) {
    throw new Error("--generate must be an integer between 16 and 128");
  }
  return { mode: "fill", sourceKind: "capture-generate", service, account, generate: { bytes }, ...common };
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

/**
 * zks capture clipboard --store SERVICE/ACCOUNT: the macOS clipboard into a Keychain item, then
 * the clipboard is cleared if it still holds that value. It always asks first, before the clipboard
 * is read (the replace dialog for an existing item); a failed write puts the old value back. Only the length is reported. Not a page capture: it records no
 * origin, so a later fill --from of the item always asks.
 */
export async function captureClipboard(
  deps: Deps,
  flags: Map<string, string>,
  redactor: Redactor,
): Promise<RunOutput> {
  const ref = flags.get("--store");
  if (ref === undefined) throw new Error(CLIPBOARD_USAGE);
  const { service, account } = keychainRef(ref, "--store");
  if (service.toLowerCase() === ZKS_KEYCHAIN_SERVICE) {
    throw new Error("capture clipboard cannot use the Keychain service zks; use zks auth set for provider tokens");
  }
  const store = `${service}/${account}`;

  const base = { command: "capture", mode: "clipboard", store };
  const audit = deps.openAudit();
  try {
    let approval: ApprovalMode | undefined;
    const finish = async (
      result: AuditResult,
      outcome:
        | { code: ClipboardFailure; restored?: true; message?: string }
        | { length: number; cleared: boolean },
    ) => {
      const errorCode = "code" in outcome ? outcome.code : "";
      const itemModified =
        result === "applied"
          ? ((await deps.keychain.modifiedAt(service, account).catch(() => null))?.toISOString() ?? "")
          : "";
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

    // Always one dialog before the clipboard is read: the replace dialog for an existing item.
    let previous: SecretBuffer | null = null;
    const exists = await deps.keychain.has(service, account);
    approval = "dialog";
    const approved = exists
      ? await deps.human.approve("zks: replace Keychain item", [
          `Replace the Keychain item ${store}?`,
          "New value: read from the clipboard, which zks then clears",
        ])
      : await deps.human.approve("zks: store the clipboard", [
          `Store the clipboard in the Keychain item ${store}?`,
          "zks clears the clipboard afterwards",
        ]);
    if (!approved) {
      const message = exists ? undefined : "storing the clipboard was not approved; the clipboard was not read";
      return await finish("denied", { code: "not_approved", ...(message ? { message } : {}) });
    }
    if (exists) {
      try {
        previous = await deps.keychain.get(service, account);
      } catch {
        return await finish("failed", { code: "keychain_failed" });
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
        await deps.keychain.set(service, account, value);
      } catch {
        if (previous === null) return await finish("failed", { code: "keychain_failed" });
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

/**
 * zks capture file --store SERVICE/ACCOUNT PATH: a downloaded key file into a Keychain item, then
 * the file is deleted. Only a regular, non-symlink file of 1-64 KiB inside Downloads or cwd (after
 * the parent's realpath) is accepted. It always asks first, before the file is read; a failed write
 * puts the old value back and keeps the file. Only the length is reported; the audit holds no path.
 */
export async function captureFile(
  deps: Deps,
  flags: Map<string, string>,
  path: string | undefined,
  redactor: Redactor,
): Promise<RunOutput> {
  const ref = flags.get("--store");
  if (ref === undefined || path === undefined) throw new Error(FILE_USAGE);
  // Never echoed: a control character would forge a dialog line.
  if (!CAPTURE_FILE_PATH.test(path)) throw new Error("PATH must be 1-1024 characters without control characters");
  const { service, account } = keychainRef(ref, "--store");
  if (service.toLowerCase() === ZKS_KEYCHAIN_SERVICE) {
    throw new Error("capture file cannot use the Keychain service zks; use zks auth set for provider tokens");
  }
  const store = `${service}/${account}`;
  const base = { command: "capture", mode: "file", store };
  const audit = deps.openAudit();
  try {
    let approval: ApprovalMode | undefined;
    const finish = async (
      result: AuditResult,
      outcome:
        | { code: FileFailure; restored?: true; message?: string }
        | { length: number; deleted: boolean },
    ) => {
      const errorCode = "code" in outcome ? outcome.code : "";
      const itemModified =
        result === "applied"
          ? ((await deps.keychain.modifiedAt(service, account).catch(() => null))?.toISOString() ?? "")
          : "";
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
      if ((error as { code?: string }).code === "ENOENT") {
        return await finish("failed", { code: "file_not_found", message: `${requested} does not exist; nothing was stored` });
      }
      return await invalid(requested, "has a parent directory that cannot be resolved");
    }
    const file = join(parent, name);
    const roots = await fileCaptureRoots(deps);
    const root = roots.find((candidate) => inside(candidate, parent));
    if (root === undefined) {
      return await invalid(file, "is outside Downloads and the project directory (a directory inside your home)");
    }
    // Checked from home too: a project directory that is itself inside a hidden directory is still hidden.
    const realHome = await deps.fileIo.realpath(deps.home).catch(() => resolvePath(deps.home));
    if (throughHiddenDir(root, parent) || (inside(realHome, parent) && throughHiddenDir(realHome, parent))) {
      return await invalid(file, "is inside a hidden directory");
    }
    let info: FileInfo;
    try {
      info = await deps.fileIo.lstat(file);
    } catch (error) {
      if ((error as { code?: string }).code === "ENOENT") {
        return await finish("failed", { code: "file_not_found", message: `${file} does not exist; nothing was stored` });
      }
      return await invalid(file, "cannot be inspected");
    }
    if (info.symlink) return await invalid(file, "is a symbolic link");
    if (!info.regular) return await invalid(file, "is not a regular file");
    if (info.size === 0) return await invalid(file, "is empty");
    // Another name for the same inode (a hard link into a hidden directory) would store that file's contents.
    if (info.links > 1) return await invalid(file, "has other hard links");
    if (info.size > MAX_CAPTURE_FILE) return await invalid(file, `is larger than ${MAX_CAPTURE_FILE} bytes`);

    // Always one dialog before the file is read: the replace dialog for an existing item.
    let previous: SecretBuffer | null = null;
    const exists = await deps.keychain.has(service, account);
    const lines = exists
      ? [`Replace the Keychain item ${store}?`, `New value: the file ${file} (${info.size} bytes), which zks then deletes`]
      : [`Store the file ${file} (${info.size} bytes) in the Keychain item ${store}?`, "zks deletes the file afterwards"];
    // The dialog shows the whole path or nothing: a cut line could hide where the file is.
    if (lines.some((line) => line.length > MAX_DIALOG_LINE)) {
      return json(EXIT_USAGE, {
        ok: false,
        ...base,
        error: { code: "dialog_too_long", message: "the approval text is too long for one dialog (a line over 300 characters: shorten the path)" },
      });
    }
    approval = "dialog";
    const approved = await deps.human.approve(exists ? "zks: replace Keychain item" : "zks: store a file", lines);
    if (!approved) {
      const message = exists ? undefined : "storing the file was not approved; the file was not read";
      return await finish("denied", { code: "not_approved", ...(message ? { message } : {}) });
    }
    if (exists) {
      try {
        previous = await deps.keychain.get(service, account);
      } catch {
        return await finish("failed", { code: "keychain_failed" });
      }
      if (previous !== null) redactor.register(previous);
    }

    let bytes: Buffer;
    try {
      bytes = await deps.fileIo.readNoFollow(file, info);
    } catch (error) {
      previous?.dispose();
      const code = (error as { code?: string }).code;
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
        await deps.keychain.set(service, account, value);
      } catch {
        if (previous === null) return await finish("failed", { code: "keychain_failed" });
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

export const FILE_USAGE = "usage: zks capture file --store SERVICE/ACCOUNT PATH";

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
  if (sub === "login") return captureLogin(deps, flags);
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
      outcome:
        | { code: CaptureFailure; message?: string; restored?: true }
        | { length: number },
    ) => {
      const errorCode = "code" in outcome ? outcome.code : "";
      // A successful read or generate records the stored item's modification time, which a later
      // fill --from must match exactly to stay silent.
      const itemModified =
        result === "applied" && req.sourceKind !== "capture-from"
          ? ((await deps.keychain.modifiedAt(req.service, req.account).catch(() => null))?.toISOString() ?? "")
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
        return json(EXIT_OK, { ok: true, ...base, length: outcome.length, auditId: entry.auditId, mirror, ...anchorError });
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

    if (req.sourceKind === "capture-from") {
      if (!(await deps.keychain.has(req.service, req.account))) return await finish("failed", { code: "not_found" });
      // Silent only into the origin the item was last captured or generated from.
      // ...and only while the item is unchanged since that capture (a later replacement
      // outside zks could be any secret).
      const recorded = audit.lastCapture(store);
      const modified = await deps.keychain.modifiedAt(req.service, req.account);
      // The item must still carry exactly the modification time recorded by that capture.
      const unchanged = recorded !== null && modified !== null && recorded.itemModified !== "" && modified.toISOString() === recorded.itemModified;
      if (recorded === null || recorded.origin !== req.origin || !unchanged) {
        approval = "dialog";
        const from = recorded?.origin || "unknown";
        const changed = recorded !== null && recorded.origin === req.origin && !unchanged;
        const lines = [
          `Fill ${store} into ${req.origin}?`,
          changed ? `It was captured from ${from}, but the item changed after that capture.` : `It was captured from ${from}.`,
        ];
        if (!(await deps.human.approve("zks: fill a stored secret", lines))) {
          return await finish("denied", { code: "not_approved", message: "filling the stored item into this origin was not approved" });
        }
      }
    } else if (await deps.keychain.has(req.service, req.account)) {
      existed = true;
      approval = "dialog";
      const where = req.isolated
        ? `${req.origin} (isolated ego-browser profile ${profileId})`
        : `${req.origin ?? "the current page, origin not checked"} (TaskSpace ${req.space}, page ${req.page})`;
      const lines = [
        `Replace the Keychain item ${store}?`,
        req.mode === "read" ? `New value: read from ${where}` : `New value: a random password zks generates, filled into ${where}`,
      ];
      if (!(await deps.human.approve("zks: replace Keychain item", lines))) return await finish("denied", { code: "not_approved" });
    }

    // An approved replacement keeps the old value in memory only, to write it back if the capture
    // does not end ok (a read stores from inside the script, so this runs after the script returns).
    let previous: SecretBuffer | null = null;
    if (existed) {
      try {
        previous = await deps.keychain.get(req.service, req.account);
      } catch {
        return await finish("failed", { code: "keychain_failed" });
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
      const fail = async (code: CaptureFailure) => {
        if (previous === null) return await finish("failed", { code });
        if (await restore()) return await finish("failed", { code, restored: true });
        return await finish("failed", {
          code: "restore_failed",
          message:
            `the capture failed (${code}) and the previous value of the Keychain item could not be written back; ` +
            "the item now holds whatever the capture left",
        });
      };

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
            await deps.keychain.set(req.service, req.account, value);
          } catch {
            return await fail("keychain_failed");
          } finally {
            value.dispose();
          }
        }
        outcome = await captureStep(deps, egoBrowser, req, profileId);
      } catch (error) {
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

/** Runs zks's capture script for req; the value never leaves it. */
export function captureStep(deps: Deps, egoBrowser: string, req: CaptureRequest, profileId: string | null): Promise<CaptureOutcome> {
  return runCapture(deps.exec, egoBrowser, {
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
  });
}


export const LOGIN_USAGE =
  "usage: zks capture login --origin ORIGIN --url URL --user USERNAME --user-selector CSS --password-selector CSS " +
  "--submit-selector SELECTOR --from SERVICE/ACCOUNT [--success-selector CSS] [--recipe NAME] [--agent LABEL] " +
  "(--isolated | --space ID --page LABEL)";
/** A login name or e-mail: printable ASCII, no leading or trailing space. Not a secret, but never echoed. */
export const LOGIN_USER = /^[\x21-\x7E](?:[\x20-\x7E]{0,252}[\x21-\x7E])?$/;

/** Validates zks capture login, with a --recipe filling only the flags that were not given. Never echoes a value. */
export function parseLogin(flags: Map<string, string>): LoginRequest {
  const recipeName = flags.get("--recipe");
  const recipe = recipeName === undefined ? null : loginRecipe(recipeName);
  if (recipeName !== undefined && recipe === null) throw new Error("unknown recipe; zks capture recipes lists them");
  if (recipe !== null && recipe.requiresOrigin && !flags.has("--origin")) throw new Error(`recipe ${recipeName} needs --origin`);
  const origin = flags.get("--origin") ?? recipe?.origin ?? undefined;
  const url = flags.get("--url") ?? recipe?.url ?? (recipe !== null && origin !== undefined ? `${origin}/` : undefined);
  const user = flags.get("--user");
  const userSelector = flags.get("--user-selector") ?? recipe?.userSelector;
  const passwordSelector = flags.get("--password-selector") ?? recipe?.passwordSelector;
  const submitSelector = flags.get("--submit-selector") ?? recipe?.submitSelector;
  const successSelector = flags.get("--success-selector") ?? recipe?.successSelector ?? null;
  const from = flags.get("--from");
  const isolated = flags.has("--isolated");
  const space = flags.get("--space");
  const page = flags.get("--page");
  if (isolated && (space !== undefined || page !== undefined)) throw new Error("--isolated cannot be combined with --space or --page");
  if (
    origin === undefined || url === undefined || user === undefined || userSelector === undefined || passwordSelector === undefined ||
    submitSelector === undefined || from === undefined || (!isolated && (space === undefined || page === undefined))
  ) {
    throw new Error(LOGIN_USAGE);
  }
  if (!isolated) {
    if (!CAPTURE_SPACE.test(space as string)) throw new Error("--space must be a positive integer (the TaskSpace id)");
    if (!CAPTURE_PAGE.test(page as string)) throw new Error("--page must be an ego page label (letters, digits, _ or -, at most 32)");
  }
  if (origin.length > MAX_CAPTURE_ORIGIN || !CAPTURE_ORIGIN.test(origin)) {
    throw new Error("--origin must be https://host[:port] or http://127.0.0.1|localhost[:port]");
  }
  if (new URL(checkedCaptureUrl(url)).origin !== origin) throw new Error("--url must be on --origin");
  if (!LOGIN_USER.test(user)) throw new Error("--user must be 1-254 printable ASCII characters");
  const selectors: Array<[string, string | null]> = [
    ["--user-selector", userSelector],
    ["--password-selector", passwordSelector],
    ["--submit-selector", submitSelector],
    ["--success-selector", successSelector],
  ];
  for (const [flag, value] of selectors) {
    if (value !== null && !CAPTURE_SELECTOR.test(value)) throw new Error(`${flag} must be 1-300 printable ASCII characters`);
  }
  const { service, account } = keychainRef(from, "--from");
  if (service.toLowerCase() === ZKS_KEYCHAIN_SERVICE) throw new Error("capture login cannot use the Keychain service zks");
  return {
    space: isolated ? null : Number(space),
    page: isolated ? null : (page as string),
    isolated,
    origin: origin!,
    url,
    user,
    userSelector,
    passwordSelector,
    submitSelector,
    successSelector,
    service,
    account,
    agent: flags.get("--agent"),
  };
}

/**
 * Logs an ego-browser session into a site with a stored password: zks's own script sets the
 * username, reads the Keychain item and types it into the password field inside ego, submits and
 * reports booleans only. Every login asks first (no trust); the audit holds the origin and the item.
 */
export async function captureLogin(deps: Deps, flags: Map<string, string>): Promise<RunOutput> {
  const req = parseLogin(flags);
  const item = `${req.service}/${req.account}`;
  const base = { command: "capture", mode: "login", origin: req.origin, from: item, ...(req.isolated ? { isolated: true } : {}) };
  const audit = deps.openAudit();
  try {
    let approval: ApprovalMode | undefined;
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
        environment: "",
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
        auditId: entry.auditId,
        mirror,
        ...anchorError,
      });
    };

    const egoBrowser = deps.tools.egoBrowser;
    if (!egoBrowser) return await finish("failed", { code: "browser_failed" });
    const profileId = req.isolated ? captureProfile(await deps.readConfig()) : null;
    if (req.isolated && profileId === null) return await finish("failed", { code: "isolated_profile_unset" });
    if (!(await deps.keychain.has(req.service, req.account))) return await finish("failed", { code: "not_found" });

    // Metadata only: where the item came from, and whether it changed since that capture.
    const recorded = audit.lastCapture(item);
    const modified = await deps.keychain.modifiedAt(req.service, req.account);
    const from = recorded?.origin || "unknown";
    const changed = recorded !== null && (recorded.itemModified === "" || modified === null || modified.toISOString() !== recorded.itemModified);
    const browser = req.isolated ? `isolated ego-browser profile ${profileId}` : `TaskSpace ${req.space}, page ${req.page}`;
    const lines = [
      `Log in to ${req.origin}?`,
      `Page: ${req.url}`,
      `User: ${req.user}`,
      `Password: Keychain item ${item}, typed into the password field, then the form is submitted (log in).`,
      changed ? `The item was captured from ${from}, but it changed after that capture.` : `The item was captured from ${from}.`,
      `Browser: ${browser}; the logged-in session then stays in that browser profile.`,
      "zks asks on every login.",
    ];
    if (lines.some((line) => line.length > MAX_DIALOG_LINE)) {
      return json(EXIT_USAGE, {
        ok: false,
        error: { code: "dialog_too_long", message: "the approval text is too long for one dialog (a line over 300 characters: shorten --url, --user or the --from item name)" },
      });
    }
    approval = "dialog";
    if (!(await deps.human.approve("zks: log in to a website", lines))) {
      return await finish("denied", { code: "not_approved", message: "the login was not approved; nothing was read" });
    }

    const spaceName = req.isolated ? `zks-capture-${(deps.randomBytes ?? nodeRandomBytes)(8).toString("hex")}` : null;
    const outcome = await runLogin(deps.exec, egoBrowser, {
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
      login: { url: req.url, user: req.user, userSelector: req.userSelector, submitSelector: req.submitSelector, successSelector: req.successSelector },
    });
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

