import type { Exec } from "../platform/exec.ts";
import type { SecretBuffer } from "../secret/secret-buffer.ts";
import { openValueSocket, type ValueSocket } from "../vault/socket.ts";
import {
  buildCaptureScript,
  parseCaptureOutput,
  parseLoginOutput,
  type CaptureOutcome,
  type CaptureScriptSpec,
  type LoginOutcome,
} from "./script.ts";

// Longer than every wait inside the script (click, selector, value poll, Keychain, login settle),
// so the script's own cleanup (about:blank after a reveal) runs before zks gives up on it.
export const CAPTURE_TIMEOUT_MS = 120_000;
/** A verification code adds a Keychain read, a wait for the next period, a click and another settle. */
export const captureTimeout = (spec: Pick<CaptureScriptSpec, "login">): number => CAPTURE_TIMEOUT_MS + (spec.login?.code ? 60_000 : 0);

/** The protected values of one script: the ones it types, and what stores the one it reads. Plain items are absent. */
export interface ProtectedValues {
  value?: SecretBuffer;
  code?: SecretBuffer;
  store?: (value: SecretBuffer) => Promise<void>;
}

/**
 * Pipes zks's own script to `ego-browser nodejs` (absolute path, no shell, fixed env) and returns
 * its output text for the marker parser only; null when ego failed. No other ego output, stdout
 * or stderr, ever leaves this module. Each protected value gets its own socket, closed when the script ends.
 */
async function runScript(exec: Exec, egoBrowser: string, spec: CaptureScriptSpec, values: ProtectedValues = {}): Promise<string | null> {
  const timeoutMs = captureTimeout(spec);
  const opened: ValueSocket[] = [];
  const open = async (use: Parameters<typeof openValueSocket>[0]) => {
    const socket = await openValueSocket(use, timeoutMs);
    opened.push(socket);
    return socket.address;
  };
  let res;
  try {
    const sockets = {
      ...(values.value ? { value: await open({ give: values.value }) } : {}),
      ...(values.code ? { code: await open({ give: values.code }) } : {}),
      ...(values.store ? { store: await open({ take: values.store }) } : {}),
    };
    res = await exec(egoBrowser, ["nodejs"], { input: buildCaptureScript(opened.length > 0 ? { ...spec, sockets } : spec), timeoutMs });
  } catch {
    return null;
  } finally {
    for (const socket of opened) await socket.close();
  }
  // `ego-browser nodejs` prints the script's console output on stderr; look for the one marker in both.
  const text = `${res.stdout.toString("utf8")}\n${res.stderr.toString("utf8")}`;
  res.stdout.fill(0);
  res.stderr.fill(0);
  return res.code === 0 ? text : null;
}

export async function runCapture(exec: Exec, egoBrowser: string, spec: CaptureScriptSpec, values?: ProtectedValues): Promise<CaptureOutcome> {
  const text = await runScript(exec, egoBrowser, spec, values);
  return text === null ? { ok: false, code: "browser_failed" } : parseCaptureOutput(text);
}

/** `zks capture login`: the same pipe, read with the login result parser. */
export async function runLogin(exec: Exec, egoBrowser: string, spec: CaptureScriptSpec, values?: ProtectedValues): Promise<LoginOutcome> {
  const text = await runScript(exec, egoBrowser, spec, values);
  return text === null ? { ok: false, code: "browser_failed" } : parseLoginOutput(text);
}
