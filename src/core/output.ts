import { writeAuditAnchor } from "../audit/anchor.ts";
import type { AuditStore } from "../audit/types.ts";
import type { Deps, RunOutput } from "./types.ts";

export function json(exitCode: number, body: Record<string, unknown>): RunOutput {
  return { exitCode, stdout: `${JSON.stringify(body, null, 2)}\n` };
}

/** Stores the audit head in the Keychain so `zks audit verify` detects a deleted tail. */
export async function saveAnchor(deps: Deps, store: AuditStore): Promise<{ anchorError?: string }> {
  try {
    await writeAuditAnchor(deps.keychain, store.head());
    return {};
  } catch {
    return { anchorError: "could not store the audit anchor in the Keychain" };
  }
}
