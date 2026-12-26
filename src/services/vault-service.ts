import { TOKEN_ACCOUNTS, EXIT_DENIED, EXIT_FAILED, EXIT_OK, EXIT_USAGE, MAX_DIALOG_LINE, MAX_DIALOG_TEXT, UsageError, type Deps, type RunOutput } from "../core/types.ts";
import type { ApprovalMode, AuditEntryInput, AuditResult, AuditStore } from "../audit/types.ts";
import { json, saveAnchor } from "../core/output.ts";
import { MAX_LINES } from "../gate/dialog.ts";
import { resolveMessages } from "../gate/messages.ts";
import { ZKS_KEYCHAIN_SERVICE } from "../platform/keychain.ts";
import { otherZksVersions } from "../platform/processes.ts";
import { OWN_ACCOUNTS, VAULT_KEY_ACCOUNT, VAULT_KEY_ITEM, VaultError } from "../vault/vault.ts";
import { keychainRef } from "./capture-service.ts";

export const VAULT_USAGE =
  "usage: zks vault status | zks vault on | zks vault unlock | zks vault protect SERVICE/ACCOUNT... | " +
  "zks vault protect --all [--except SERVICE/ACCOUNT,...] | zks vault unprotect SERVICE/ACCOUNT...";

/** Exit codes of the launcher's own actions (launcher/main.swift). */
const LAUNCHED = { ok: 0, keyExists: 10, refused: 11 };

const UNSUPPORTED =
  "this zks was not started by the protected launcher; it needs macOS and an install made with swiftc and codesign " +
  "(run `xcode-select --install`, then ./install.sh; its output says why when it cannot build the launcher)";

const BROKEN = "the launcher could not read the key of the vault, although macOS did not refuse it: check the Keychain item zks/vault-key, or bring it back from a backup of the Keychain; `zks vault unlock` does not help";

const KEYCHAIN_ITEM = /^[A-Za-z0-9_.-]{1,128}\/[A-Za-z0-9_.-]{1,128}$/;

const failure = (code: string, message: string): RunOutput => json(EXIT_FAILED, { ok: false, error: { code, message } });

/** The items zks knows and that still exist: its own ones, and every item of an applied capture or conversion. */
async function knownItems(deps: Deps, audit: AuditStore): Promise<string[]> {
  const own = [...TOKEN_ACCOUNTS, ...OWN_ACCOUNTS].map((account) => `${ZKS_KEYCHAIN_SERVICE}/${account}`);
  const found: string[] = [];
  // An imported audit log may name anything.
  for (const item of new Set([...own, ...audit.keychainItems().filter((target) => KEYCHAIN_ITEM.test(target) && target !== VAULT_KEY_ITEM)])) {
    const { service, account } = keychainRef(item, "item");
    if (await deps.keychain.has(service, account)) found.push(item);
  }
  return found;
}

async function byProtection(deps: Deps, audit: AuditStore): Promise<{ protected: string[]; plain: string[] }> {
  const lists = { protected: [] as string[], plain: [] as string[] };
  for (const item of await knownItems(deps, audit)) {
    const { service, account } = keychainRef(item, "item");
    lists[(await deps.vault.isProtected(service, account)) ? "protected" : "plain"].push(item);
  }
  return lists;
}

/** Validates SERVICE/ACCOUNT names, each one once; a wrong one is never echoed. */
function parseItems(items: string[], flag: string): string[] {
  for (const item of items) {
    let ref: { service: string; account: string };
    try {
      ref = keychainRef(item, flag);
    } catch (error) {
      throw new UsageError(error instanceof Error ? error.message : String(error));
    }
    if (ref.service.toLowerCase() === ZKS_KEYCHAIN_SERVICE && ref.account.toLowerCase() === VAULT_KEY_ACCOUNT) {
      throw new UsageError("the key of the vault cannot be converted");
    }
  }
  return [...new Set(items)];
}

function entry(deps: Deps, action: "protect" | "unprotect", item: string, result: AuditResult): AuditEntryInput {
  const { service, account } = keychainRef(item, "item");
  return {
    ts: deps.now().toISOString(),
    actorHuman: deps.user,
    actorAgent: deps.agentId,
    project: service,
    provider: "keychain",
    target: item,
    environment: "",
    variableName: account,
    action,
    sensitive: true,
    sourceKind: "keychain",
    result,
    providerVersion: "",
    errorCode: "",
  };
}

interface ItemResult {
  item: string;
  result: "protected" | "plain" | "unchanged" | "failed";
  error?: { code: string; message: string };
}

/** `zks vault`: which Keychain items other programs cannot read, and the changes to that. Names only, never a value. */
export async function vault(deps: Deps, sub: string | undefined, args: string[], flags: Map<string, string>): Promise<RunOutput> {
  const { state, reason } = deps.vault;
  const audit = deps.openAudit();
  try {
    switch (sub) {
      case "status":
        return json(EXIT_OK, { ok: true, state, ...(reason === undefined ? {} : { reason }), ...(await byProtection(deps, audit)) });
      case "on": {
        if (state === "unsupported") return failure("vault_unsupported", reason ?? UNSUPPORTED);
        if (await deps.keychain.has(ZKS_KEYCHAIN_SERVICE, VAULT_KEY_ACCOUNT)) {
          return failure("vault_exists", `the vault already has a key; ${state === "locked" ? "run `zks vault unlock`" : "nothing was changed"}`);
        }
        const lost = (await byProtection(deps, audit)).protected;
        if (lost.length > 0) {
          return failure(
            "vault_key_missing",
            `the key of the vault is not in the Keychain, but these items were protected with it: ${lost.join(", ")}; a new key would not open them. ` +
              "Bring the key back from a backup of the Keychain, or delete those items and store them again. Nothing was created",
          );
        }
        const old = await oldVersions(deps);
        if (old !== null) return old;
        const code = await deps.vault.launch("create");
        if (code === LAUNCHED.ok) {
          // The trace that items may be protected, also for a later zks that finds no key (see vaultWasOn).
          audit.append(entry(deps, "protect", VAULT_KEY_ITEM, "applied"));
          return await protectOwn(deps, audit);
        }
        if (code === LAUNCHED.keyExists) return failure("vault_exists", "the vault already has a key; nothing was changed");
        return failure("keychain_failed", "the Keychain did not store the key of the vault");
      }
      case "unlock": {
        if (state === "broken") return failure("vault_broken", reason ?? BROKEN);
        if (state === "unsupported") return failure("vault_unsupported", reason ?? UNSUPPORTED);
        if (state === "off") return failure("vault_off", "there is no key to unlock; run `zks vault on` first");
        if (state === "on") return json(EXIT_OK, { ok: true, state });
        if ((await deps.vault.launch("unlock")) === LAUNCHED.ok) return json(EXIT_OK, { ok: true, state: "on" });
        return failure("vault_locked", 'macOS still refuses the key; run `zks vault unlock` again, type the login password and choose "Always Allow"');
      }
      case "protect":
      case "unprotect":
        return await convert(deps, audit, sub, args, flags);
      default:
        throw new UsageError(VAULT_USAGE);
    }
  } finally {
    audit.close();
  }
}

/** Refuses while a zks of another version runs: it would read the text of a protected item as its value and could send it. */
async function oldVersions(deps: Deps): Promise<RunOutput | null> {
  const pids = await otherZksVersions(deps.exec, deps.version);
  if (pids === null) return failure("processes_unchecked", "the running programs could not be listed to look for an older zks; nothing was changed");
  if (pids.length === 0) return null;
  const message = `a zks of another version is running (process ${pids.join(", ")}) and would take encrypted text for a value; let it end or stop it, then try again. Nothing was changed`;
  return json(EXIT_FAILED, { ok: false, error: { code: "old_zks_running", message, pids } });
}

/**
 * The end of `vault on`: from here on a plain trust key or audit anchor is not believed, so both are protected at
 * once. This process has no key; the zks the launcher starts gets it, and stores the audit anchor too.
 */
async function protectOwn(deps: Deps, audit: AuditStore): Promise<RunOutput> {
  const items: string[] = [];
  for (const account of OWN_ACCOUNTS) if (await deps.keychain.has(ZKS_KEYCHAIN_SERVICE, account)) items.push(`${ZKS_KEYCHAIN_SERVICE}/${account}`);
  let results: unknown[] = [];
  let ok = true;
  if (items.length > 0) {
    const done = await deps.vault.start(["vault", "protect", ...items]).catch(() => ({ code: 1, stdout: "" }));
    ok = done.code === EXIT_OK;
    try {
      const said = (JSON.parse(done.stdout) as { results?: unknown }).results;
      if (Array.isArray(said)) results = said;
    } catch {
      ok = false;
    }
  }
  const mirror = await deps.mirror.sync(audit);
  if (ok) return json(EXIT_OK, { ok, state: "on", results, mirror });
  const message = `the vault is on, but the items zks makes for itself could not all be protected; until then it does not believe them. Run \`zks vault protect ${items.join(" ")}\``;
  return json(EXIT_FAILED, { ok, state: "on", error: { code: "not_protected", message }, results, mirror });
}

async function convert(deps: Deps, audit: AuditStore, action: "protect" | "unprotect", args: string[], flags: Map<string, string>): Promise<RunOutput> {
  const all = flags.has("--all");
  const except = parseItems(flags.get("--except")?.split(",") ?? [], "--except");
  if (all === args.length > 0) throw new UsageError(VAULT_USAGE);
  if (except.length > 0 && !all) throw new UsageError("--except needs --all");
  let items = parseItems(args, "each item");

  const { state, reason } = deps.vault;
  if (state === "unsupported") return failure("vault_unsupported", reason ?? UNSUPPORTED);
  if (state === "off") return failure("vault_off", "the vault has no key; run `zks vault on` first");
  const old = action === "protect" && state === "on" ? await oldVersions(deps) : null;
  if (old !== null) return old;
  if (state === "broken") return failure("vault_broken", reason ?? BROKEN);
  if (state === "locked") return failure("vault_locked", "macOS does not give zks the key of the vault; run `zks vault unlock`");

  if (all) {
    const known = await knownItems(deps, audit);
    // A mistyped name would be protected in silence, and the tool that reads it would stop working.
    if (except.some((item) => !known.includes(item))) throw new UsageError("--except names an item that `zks vault status` does not list");
    items = known.filter((item) => !except.includes(item));
  }

  const results: ItemResult[] = [];
  let approval: ApprovalMode | undefined;
  const record = (item: string, result: AuditResult, errorCode: string, origin?: string, modified = "") => {
    audit.append({
      ...entry(deps, action, item, result),
      errorCode,
      // Only a record with an origin stands for the capture it carries forward (see AuditStore.lastCapture).
      ...(origin === undefined ? {} : { environment: origin, sourceKind: "capture-read" as const, providerVersion: modified }),
      ...(approval ? { approval } : {}),
    });
  };

  let auditError: { code: string; message: string } | undefined;
  let denied = false;
  if (action === "unprotect") {
    const open: string[] = [];
    for (const item of items) {
      const { service, account } = keychainRef(item, "item");
      if (await deps.vault.isProtected(service, account)) open.push(item);
    }
    if (open.length > 0) {
      const { title, lines } = (await resolveMessages(deps.lang)).unprotect(open);
      if (lines.length > MAX_LINES || lines.some((line) => line.length > MAX_DIALOG_LINE) || lines.join("\n").length > MAX_DIALOG_TEXT) {
        return json(EXIT_USAGE, { ok: false, error: { code: "dialog_too_long", message: "the approval text is too long for one dialog; name fewer items" } });
      }
      approval = "dialog";
      denied = !(await deps.human.approve(title, lines));
      if (denied) for (const item of open) record(item, "denied", "not_approved");
    }
  }

  if (!denied) {
    for (const item of items) {
      const { service, account } = keychainRef(item, "item");
      let origin: string | undefined;
      try {
        const last = audit.lastCapture(item);
        // A long origin comes back in its stored form, which must not be stored again: the next fill asks.
        const same = last !== null && !last.origin.startsWith("gz:") && (await deps.vault.unchanged(service, account, last, await deps.keychain.modifiedAt(service, account)));
        if ((await deps.vault.convert(service, account, action === "protect" ? "protected" : "plain")) === "unchanged") {
          results.push({ item, result: "unchanged" });
          continue;
        }
        if (same) origin = last.origin;
      } catch (error) {
        const code = error instanceof VaultError ? error.code : "keychain_failed";
        record(item, "failed", code);
        results.push({ item, result: "failed", error: { code, message: error instanceof VaultError ? error.message : `${item} could not be converted` } });
        continue;
      }
      // Converted: nothing that fails from here on undoes it.
      results.push({ item, result: action === "protect" ? "protected" : "plain" });
      // Without its time the origin is not carried forward, and the next fill asks.
      const modified = origin === undefined ? "" : await deps.keychain.modifiedAt(service, account).then((time) => deps.vault.stamp(service, account, origin!, time)).catch(() => "");
      try {
        record(item, "applied", "", modified === "" ? undefined : origin, modified);
      } catch {
        auditError = { code: "audit_failed", message: "items were converted but their audit records could not be written" };
      }
    }
  }
  const anchorError = await saveAnchor(deps, audit);
  const mirror = await deps.mirror.sync(audit);
  if (denied) {
    return json(EXIT_DENIED, { ok: false, error: { code: "not_approved", message: "removing the protection was not approved; nothing was changed" }, mirror, ...anchorError });
  }
  const ok = results.every((r) => r.result !== "failed") && auditError === undefined;
  return json(ok ? EXIT_OK : EXIT_FAILED, { ok, results, ...(auditError ? { auditError } : {}), mirror, ...anchorError });
}
