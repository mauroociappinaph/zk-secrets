import { readFileSync } from "node:fs";
import { join } from "node:path";

/**
 * off: no master key yet. locked: macOS refuses it to this launcher. broken: it could not be read for another reason.
 * unsupported: no protected launcher started zks.
 */
export type VaultState = "off" | "on" | "locked" | "broken" | "unsupported";

export interface VaultHandoff {
  state: VaultState;
  /** Why the vault does not work here, when the state alone does not say it. */
  reason?: string;
  /** Only with state "on". */
  key: Buffer | null;
}

let handoff: VaultHandoff = { state: "unsupported", key: null };
/** A file of the app as the launcher checked it; null without the protected launcher. */
let checkedFile: ((name: string) => Buffer | undefined) | null = null;

/** Called once by launcher/loader.mjs, which read all this from the launcher before any other module ran. */
export function receive({ file, ...given }: VaultHandoff & { file: (name: string) => Buffer | undefined }): void {
  handoff = given;
  checkedFile = file;
}

/** The state and key the launcher handed over. */
export const takeVault = (): VaultHandoff => handoff;

/** A file of the app that decides something while zks runs: the checked one, never what is on disk now. */
export function installedFile(root: string, name: string): Buffer {
  if (checkedFile === null) return readFileSync(join(root, name));
  const bytes = checkedFile(name);
  if (bytes === undefined) throw Object.assign(new Error(`${name} is not part of this install`), { code: "ENOENT" });
  return bytes;
}
