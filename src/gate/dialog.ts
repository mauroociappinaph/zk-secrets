import { SecretBuffer } from "../secret/secret-buffer.ts";
import type { Exec } from "../platform/exec.ts";
import { MAX_DIALOG_LINES } from "../core/limits.ts";
import { REMEMBER_CHOICES, type RememberKind, type TrustDuration } from "../policy/trust.ts";
import { messagesFor, type Buttons, resolveLang, type LangSource } from "./messages.ts";

/** Answer of the apply, run or login dialog: "always" or a duration also trusts the new places, the command or the logins, for later. */
export type TrustDecision = "deny" | "once" | "always" | TrustDuration;

/** Human channel the agent cannot read: native macOS dialogs driven through osascript stdin. */
export interface HumanChannel {
  approve(title: string, lines: string[]): Promise<boolean>;
  /** Deny / Approve this time / Remember... (then the list of REMEMBER_CHOICES for `kind`, "places" by default); anything but an explicit choice is "deny". */
  approveWithTrust(title: string, lines: string[], kind?: RememberKind): Promise<TrustDecision>;
  promptSecret(title: string, message: string): Promise<SecretBuffer | null>;
  /** Set where no human can be asked (the MCP server): a remembered command does not run there either. */
  unattended?: true;
}

/** Hard cap: a dialog with more lines is denied, never truncated. Derived from the writes one dialog may list (see MAX_DIALOG_LINES). */
export const MAX_LINES = MAX_DIALOG_LINES;
const APPROVAL_TIMEOUT_SECONDS = 180;
const PROMPT_TIMEOUT_SECONDS = 300;

export function appleScriptString(text: string): string {
  return `"${text.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

/**
 * Keeps what a person can read safely: printable ASCII, ¿ ¡, the accented letters of Spanish, French,
 * German, Portuguese and the like (U+00C0-U+00FF without the signs × and ÷) and Œ œ. Everything else
 * becomes "?": newlines, tabs and other control characters, bidi and zero-width characters, combining
 * marks, other alphabets and look-alike letters (Cyrillic, Greek, Latin Extended such as ǀ ı ſ) and
 * unassigned code points.
 */
export function sanitizeLine(text: string): string {
  let out = "";
  for (const ch of text.normalize("NFC")) {
    const code = ch.codePointAt(0)!;
    const printableAscii = code >= 0x20 && code <= 0x7e;
    const inverted = code === 0xa1 || code === 0xbf;
    const latinLetter = (code >= 0xc0 && code <= 0xff && code !== 0xd7 && code !== 0xf7) || code === 0x152 || code === 0x153;
    out += printableAscii || inverted || latinLetter ? ch : "?";
  }
  return out;
}

export function createMacDialogs(exec: Exec, platform: NodeJS.Platform = process.platform, lang: LangSource = "en"): HumanChannel {
  /** The button labels, in the language found when the dialog is about to be shown. */
  const messages = async () => messagesFor(await resolveLang(lang));
  const labels = async () => (await messages()).buttons;
  /**
   * Shows a caution dialog whose default and cancel button is the first (deny) one. The script answers
   * with an ASCII token, never the (possibly non-ASCII) label: "deny" | "timeout" | one of `choices`' tokens.
   */
  const ask = async (title: string, lines: string[], choicesOf: (buttons: Buttons) => Array<[label: string, token: string]>): Promise<string | null> => {
    if (platform !== "darwin" || lines.length > MAX_LINES) return null;
    const buttons = await labels();
    const choices = choicesOf(buttons);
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
      return (await ask(title, lines, (b) => [[b.approve, "approve"]])) === "approve";
    },
    async approveWithTrust(title, lines, kind = "places") {
      const answer = await ask(title, lines, (b) => [
        [b.approveOnce, "once"],
        [b.remember, "remember"],
      ]);
      if (answer === "once") return "once";
      if (answer !== "remember") return "deny";
      // "Remember..." grants nothing by itself: the time is chosen in a list whose shortest entry is preselected.
      const { buttons, remember } = await messages();
      const tokens: readonly string[] = REMEMBER_CHOICES[kind];
      const choices = REMEMBER_CHOICES[kind].map((token) => [appleScriptString(remember.choices[token]), token] as const);
      const script = [
        `set c to choose from list {${choices.map(([label]) => label).join(", ")}} with title ${appleScriptString(sanitizeLine(title))} with prompt ${appleScriptString(remember.prompts[kind])} default items {${choices[0]![0]}} OK button name ${appleScriptString(buttons.approve)} cancel button name ${appleScriptString(buttons.deny)}`,
        `if c is false then return "deny"`,
        `set c to item 1 of c`,
        ...choices.map(([label, token]) => `if c is ${label} then return "${token}"`),
        `return "deny"`,
      ].join("\n");
      try {
        const res = await exec("/usr/bin/osascript", ["-"], { input: script, timeoutMs: APPROVAL_TIMEOUT_SECONDS * 1000 });
        const token = res.code === 0 ? res.stdout.toString("utf8").trim() : "";
        return tokens.includes(token) ? (token as TrustDecision) : "deny";
      } catch {
        return "deny";
      }
    },
    async promptSecret(title, message) {
      if (platform !== "darwin") return null;
      const buttons = await labels();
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
