import { mkdirSync } from "node:fs";
import { mkdir, readFile } from "node:fs/promises";
import { DatabaseSync } from "node:sqlite";
import type { ZksPaths } from "../platform/paths.ts";
import { writeFileAtomic } from "../sinks/files.ts";
import type { TrustFile, TrustStore } from "./trust.ts";

/** ~/.config/zks/trust.json on disk, as main.ts and mcp/deps.ts use it. */
export function createTrustFile(paths: ZksPaths): Pick<TrustStore, "readTrust" | "writeTrust" | "lockTrust"> {
  return {
    async readTrust() {
      let text: string;
      try {
        text = await readFile(paths.trustFile, "utf8");
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
        throw error;
      }
      try {
        return JSON.parse(text) as TrustFile;
      } catch {
        // Unparsable: an unsigned empty file, which loadTrust reports as invalid.
        return { version: 1, destinations: [], mac: "" };
      }
    },
    async writeTrust(file) {
      await mkdir(paths.configDir, { recursive: true, mode: 0o700 });
      await writeFileAtomic(paths.trustFile, Buffer.from(`${JSON.stringify(file, null, 2)}\n`));
    },
    lockTrust: () => lockTrustFile(paths),
  };
}

export const lockTrustFile = (paths: ZksPaths): (() => void) => lockFile(paths, paths.trustLock, "trust.json");
/** Held by every write of the Keychain while the vault is on, so a conversion never undoes one. */
export const lockVaultFile = (paths: ZksPaths): (() => void) => lockFile(paths, paths.vaultLock, "protected items");

/** An exclusive SQLite lock, waited for at most 5 s; the system drops it when the process ends, however it ends. */
function lockFile(paths: ZksPaths, file: string, what: string): () => void {
  mkdirSync(paths.stateDir, { recursive: true, mode: 0o700 });
  const lock = new DatabaseSync(file);
  try {
    lock.exec("PRAGMA busy_timeout=5000; BEGIN EXCLUSIVE");
  } catch (error) {
    lock.close();
    if (!/locked|busy/i.test(String(error))) throw new Error(`cannot lock ${what} with ${file}; nothing was changed`, { cause: error });
    throw new Error(`another zks process is changing ${what}; nothing was changed, try again`);
  }
  return () => lock.close();
}
