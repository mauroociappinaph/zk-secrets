import { join } from "node:path";

export interface ZksPaths {
  configDir: string;
  configFile: string;
  integrityFile: string;
  trustFile: string;
  /** Held while trust.json is read, changed and written (see policy/trust-file.ts); it stores nothing. */
  trustLock: string;
  /** The same for a write of the Keychain while the vault is on (see vault/vault.ts). */
  vaultLock: string;
  stateDir: string;
  auditDb: string;
  /** Where install.sh puts a user install, and the command that starts it. */
  installDir: string;
  launcher: string;
}

/** zks paths under the real home directory (os.userInfo().homedir); $HOME is never used. */
export function zksPaths(home: string): ZksPaths {
  const configDir = join(home, ".config", "zks");
  const stateDir = join(home, ".local", "state", "zks");
  return {
    configDir,
    configFile: join(configDir, "config.json"),
    integrityFile: join(configDir, "integrity.json"),
    trustFile: join(configDir, "trust.json"),
    trustLock: join(stateDir, "trust.lock"),
    vaultLock: join(stateDir, "vault.lock"),
    stateDir,
    auditDb: join(stateDir, "audit.db"),
    installDir: join(home, ".local", "libexec", "zks"),
    launcher: join(home, ".local", "bin", "zks"),
  };
}

/** Root-owned install prefix written by `sudo ./install.sh --system`. */
export const SYSTEM_LIBEXEC = "/usr/local/libexec/zks";

export interface InstallLayout {
  mode: "system" | "user";
  /** System installs keep the manifest root-owned next to the app, out of the user's reach. */
  integrityFile: string;
  launcher: string;
}

export function installLayout(appRoot: string, home: string): InstallLayout {
  if (appRoot.startsWith(`${SYSTEM_LIBEXEC}/`)) return { mode: "system", integrityFile: join(SYSTEM_LIBEXEC, "integrity.json"), launcher: join(SYSTEM_LIBEXEC, "bin", "zks") };
  const { integrityFile, launcher } = zksPaths(home);
  return { mode: "user", integrityFile, launcher };
}
