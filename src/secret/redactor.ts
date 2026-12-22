import type { SecretBuffer } from "./secret-buffer.ts";

const REDACTED = "[REDACTED]";
const MIN_REDACT_LENGTH = 4;

/** The forms a value may take in text: raw, JSON-escaped, URL-encoded, base64, base64url and hex. */
export function secretForms(raw: string): string[] {
  const bytes = Buffer.from(raw, "utf8");
  return [raw, JSON.stringify(raw).slice(1, -1), encodeURIComponent(raw), bytes.toString("base64"), bytes.toString("base64url"), bytes.toString("hex")];
}

/**
 * Last line of defense: every text that leaves the process passes through scrub(),
 * which removes any registered secret in raw, JSON-escaped, URL-encoded, base64, base64url or hex form.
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
