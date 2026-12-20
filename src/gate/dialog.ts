import { SecretBuffer } from "../secret/secret-buffer.ts";
import type { Exec } from "../platform/exec.ts";
import { messagesFor, type Lang } from "./messages.ts";

/** Answer of the apply dialog: "always" also trusts the new places for later applies. */
export type TrustDecision = "deny" | "once" | "always";

/** Human channel the agent cannot read: native macOS dialogs driven through osascript stdin. */
export interface HumanChannel {
  approve(title: string, lines: string[]): Promise<boolean>;
  /** Deny / Approve this time / Always approve here; anything but an explicit button press is "deny". */
  approveWithTrust(title: string, lines: string[]): Promise<TrustDecision>;
  promptSecret(title: string, message: string): Promise<SecretBuffer | null>;
}

/** Hard cap: a dialog with more lines is denied, never truncated (zks builds every dialog within this cap). */
export const MAX_LINES = 25;
const APPROVAL_TIMEOUT_SECONDS = 180;
const PROMPT_TIMEOUT_SECONDS = 300;

export function appleScriptString(text: string): string {
  return `"${text.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

/**
 * Keeps what a person can read safely: printable ASCII, the Latin letters with accents of Spanish and
 * other Western European languages (á é í ó ú ñ ü ç...) and ¿ ¡. Everything else becomes "?":
 * newlines, tabs and other control characters, bidi and zero-width characters, combining marks,
 * non-Latin look-alike letters (Cyrillic, Greek...) and unassigned code points.
 */
export function sanitizeLine(text: string): string {
  let out = "";
  for (const ch of text.normalize("NFC")) {
    const code = ch.codePointAt(0)!;
    const printableAscii = code >= 0x20 && code <= 0x7e;
    const inverted = code === 0xa1 || code === 0xbf;
    const latinLetter = code >= 0xc0 && code <= 0x24f && /^\p{L}$/u.test(ch);
    out += printableAscii || inverted || latinLetter ? ch : "?";
  }
  return out;
}

export function createMacDialogs(exec: Exec, platform: NodeJS.Platform = process.platform, lang: Lang = "en"): HumanChannel {
  const buttons = messagesFor(lang).buttons;
  /**
   * Shows a caution dialog whose default and cancel button is the first (deny) one. The script answers
   * with an ASCII token, never the (possibly non-ASCII) label: "deny" | "timeout" | one of `choices`' tokens.
   */
  const ask = async (title: string, lines: string[], choices: Array<[label: string, token: string]>): Promise<string | null> => {
    if (platform !== "darwin" || lines.length > MAX_LINES) return null;
    const deny = appleScriptString(buttons.deny);
    const script = [
      `set msg to ${appleScriptString(lines.map(sanitizeLine).join("\n"))}`,
      `set r to display dialog msg with title ${appleScriptString(sanitizeLine(title))} buttons {${[[buttons.deny, "deny"] as [string, string], ...choices].map(([label]) => appleScriptString(label)).join(", ")}} default button ${deny} cancel button ${deny} with icon caution giving up after ${APPROVAL_TIMEOUT_SECONDS}`,
      `if gave up of r then return "timeout"`,
      `set b to button returned of r`,
      ...choices.map(([label, token]) => `if b is ${appleScriptString(label)} then return "${token}"`),
      `return "deny"`,
    ].join("\n");
    try {
      const res = await exec("/usr/bin/osascript", ["-"], { input: script, timeoutMs: (APPROVAL_TIMEOUT_SECONDS + 10) * 1000 });
      return res.code === 0 ? res.stdout.toString("utf8").trim() : null;
    } catch {
      return null;
    }
  };

  return {
    async approve(title, lines) {
      return (await ask(title, lines, [[buttons.approve, "approve"]])) === "approve";
    },
    async approveWithTrust(title, lines) {
      const answer = await ask(title, lines, [
        [buttons.approveOnce, "once"],
        [buttons.approveAlways, "always"],
      ]);
      return answer === "once" ? "once" : answer === "always" ? "always" : "deny";
    },
    async promptSecret(title, message) {
      if (platform !== "darwin") return null;
      const script = [
        `set r to display dialog ${appleScriptString(sanitizeLine(message))} with title ${appleScriptString(sanitizeLine(title))} default answer "" with hidden answer buttons {${appleScriptString(buttons.cancel)}, ${appleScriptString(buttons.save)}} default button ${appleScriptString(buttons.save)} cancel button ${appleScriptString(buttons.cancel)} giving up after ${PROMPT_TIMEOUT_SECONDS}`,
        `if gave up of r then error number -128`,
        `return text returned of r`,
      ].join("\n");
      try {
        const res = await exec("/usr/bin/osascript", ["-"], { input: script, timeoutMs: (PROMPT_TIMEOUT_SECONDS + 10) * 1000 });
        if (res.code !== 0) return null;
        const bytes = res.stdout;
        const end = bytes.length > 0 && bytes[bytes.length - 1] === 0x0a ? bytes.length - 1 : bytes.length;
        const copy = Buffer.from(bytes.subarray(0, end));
        bytes.fill(0);
        if (copy.length === 0) return null;
        return SecretBuffer.adopt(copy);
      } catch {
        return null;
      }
    },
  };
}
