import type { Exec } from "../platform/exec.ts";
import type { Vault } from "./vault.ts";

/** Longer than a person takes to type the login password in the dialog of macOS. */
const UNLOCK_TIMEOUT_MS = 300_000;
/** For another zks, which asks nothing. */
const START_TIMEOUT_MS = 60_000;

/** What only the launcher can do: it alone may read the master key, so it makes it, unlocks it and hands it to a new zks. */
export const launcherActions = (exec: Exec, launcher: string, agentId: string): Pick<Vault, "launch" | "start"> => ({
  launch: async (action) => (await exec(launcher, [`--zks-vault-${action}`], { timeoutMs: UNLOCK_TIMEOUT_MS })).code,
  async start(args) {
    // The audit of the new process names the agent that asked this one.
    const res = await exec(launcher, args, { env: { AI_AGENT: agentId }, timeoutMs: START_TIMEOUT_MS });
    return { code: res.code, stdout: res.stdout.toString("utf8") };
  },
});
