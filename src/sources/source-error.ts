/** A source could not produce a value. `code` is stable and safe to print; `message` never holds a value. */
export class SourceError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}
