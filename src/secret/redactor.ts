import type { SecretBuffer } from "./secret-buffer.ts";

const REDACTED = "[REDACTED]";
const MIN_REDACT_LENGTH = 4;

/** text with & and < escaped for HTML, and each usual way to write > and the quotes. */
function htmlForms(text: string): string[] {
  let forms = [text.replaceAll("&", "&amp;").replaceAll("<", "&lt;")];
  for (const [char, entities] of [[">", ["&gt;"]], ['"', ["&quot;", "&#34;", "&#x22;"]], ["'", ["&#39;", "&#x27;", "&#039;", "&apos;"]]] as const) {
    if (text.includes(char)) forms = forms.flatMap((form) => [form, ...entities.map((entity) => form.replaceAll(char, entity))]);
  }
  return forms;
}

/** A JSON or JavaScript string whose characters that are unsafe in HTML are \u00XX, in both cases of the digits. */
function unicodeForms(raw: string, json: string): string[] {
  const escaped = (text: string, chars: RegExp, upper: boolean) =>
    text.replace(chars, (c) => {
      const hex = c.charCodeAt(0).toString(16).padStart(4, "0");
      return `\\u${upper ? hex.toUpperCase() : hex}`;
    });
  return [false, true].flatMap((upper) => [escaped(json, /[<>&]/g, upper), escaped(json, /[<>&']/g, upper), escaped(raw, /[\u0000-\u001f<>&'"\\]/g, upper)]);
}

/** The forms a value may take in text: raw, JSON-escaped, HTML-escaped, with \u00XX, URL-encoded, base64, base64url and hex. */
export function secretForms(raw: string): string[] {
  const bytes = Buffer.from(raw, "utf8");
  const json = JSON.stringify(raw).slice(1, -1);
  return [
    ...new Set([raw, json, ...htmlForms(raw), ...htmlForms(json), ...unicodeForms(raw, json), encodeURIComponent(raw), bytes.toString("base64"), bytes.toString("base64url"), bytes.toString("hex")]),
  ];
}

/**
 * Last line of defense: every text that leaves the process passes through scrub(),
 * which removes any registered secret in every form of secretForms.
 */
export class Redactor {
  #needles = new Set<string>();

  register(secret: SecretBuffer): void {
    const raw = secret.reveal();
    if (raw.length < MIN_REDACT_LENGTH) return;
    for (const form of secretForms(raw)) this.#needles.add(form);
  }

  scrub(text: string): string {
    let out = text;
    for (const needle of [...this.#needles].sort((a, b) => b.length - a.length)) {
      if (needle.length >= MIN_REDACT_LENGTH) out = out.split(needle).join(REDACTED);
    }
    return out;
  }

  clear(): void {
    this.#needles.clear();
  }
}
