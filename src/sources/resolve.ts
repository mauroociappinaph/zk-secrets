import { createPublicKey, generateKeyPair, randomBytes as nodeRandomBytes } from "node:crypto";
import { promisify } from "node:util";
import { constants as fsConstants } from "node:fs";
import { open as nodeOpen, realpath as nodeRealpath, stat as nodeStat } from "node:fs/promises";
import { basename, dirname, isAbsolute, relative, resolve as resolvePath } from "node:path";
import type { GenerateSource, SourceSpec, VariableSpec } from "../policy/types.ts";
import { parseTemplate } from "../policy/template.ts";
import { PASSWORD_DEFAULT_LENGTH, RSA_DEFAULT_BITS } from "../policy/validate.ts";
import type { HumanChannel } from "../gate/dialog.ts";
import { resolveMessages, type LangSource } from "../gate/messages.ts";
import type { Exec } from "../platform/exec.ts";
import type { Keychain } from "../platform/keychain.ts";
import type { ToolPaths } from "../platform/tools.ts";
import { SecretBuffer } from "../secret/secret-buffer.ts";
import { SourceError } from "./source-error.ts";
import { resolveDBCredential, type DbConnect } from "./db-credential.ts";

export interface SourceDeps {
  exec: Exec;
  tools: ToolPaths;
  keychain: Keychain;
  human: HumanChannel;
  /** Language of the dialogs; English when absent. */
  lang?: LangSource;
  cwd: string;
  readFile?: (path: string) => Promise<Buffer>;
  randomBytes?: (size: number) => Buffer;
  realpath?: (path: string) => Promise<string>;
  /** Opens a database connection for db-credential; tests inject a fake. */
  dbConnect?: DbConnect;
  /** Receives a non-fatal source warning (variable, code, message without values). */
  warn?: (variable: string, code: string, message: string) => void;
  /** Leave the clipboard as is after reading it; the caller clears it (apply, once every write succeeded). */
  keepClipboard?: boolean;
}

export { SourceError } from "./source-error.ts";

/** Resolves the value of one variable. The returned buffer must be disposed by the caller. */
export async function resolveValue(name: string, spec: VariableSpec, deps: SourceDeps): Promise<SecretBuffer> {
  if (!spec.source) return SecretBuffer.fromString(spec.value ?? "");
  return resolveSource(name, spec.source, deps);
}

async function resolveSource(name: string, source: SourceSpec, deps: SourceDeps): Promise<SecretBuffer> {
  switch (source.kind) {
    case "op": {
      const op = deps.tools.op;
      const res = op ? await deps.exec(op, ["read", "--no-newline", source.ref], { timeoutMs: 120_000 }).catch(() => null) : null;
      if (!res) throw new SourceError("source_unavailable", "1Password CLI (op) is not available");
      if (res.code !== 0) {
        res.stdout.fill(0);
        throw new SourceError("source_failed", `1Password could not read the reference for ${name} (exit ${res.code})`);
      }
      return adoptNonEmpty(name, res.stdout);
    }
    case "keychain": {
      const value = await deps.keychain.get(source.service, source.account);
      if (!value || value.length === 0) {
        throw new SourceError("source_missing", `Keychain item ${source.service}/${source.account} not found`);
      }
      return value;
    }
    case "prompt": {
      const dialog = (await resolveMessages(deps.lang)).promptValue(name);
      const value = await deps.human.promptSecret(dialog.title, dialog.lines.join("\n"));
      if (!value) throw new SourceError("source_cancelled", `no value entered for ${name}`);
      return value;
    }
    case "clipboard":
      return deps.keepClipboard ? pasteClipboard(deps.exec) : readClipboard(deps.exec);
    case "generate":
      return generate(source, deps.randomBytes ?? nodeRandomBytes);
    case "public-key":
    case "template":
      throw new SourceError("source_invalid", `${name}: a ${source.kind} source is resolved with createResolver`);
    case "dotenv": {
      const file = await readProjectFile(source.path, `dotenv path for ${name}`, `dotenv file ${source.path}`, deps);
      const value = findDotenvValue(file.toString("utf8"), source.key ?? name);
      file.fill(0);
      if (value === null) throw new SourceError("source_missing", `key ${source.key ?? name} not found in ${source.path}`);
      return SecretBuffer.fromString(value);
    }
    case "db-credential": {
      // The URL is the secret; it goes to the targets and is never printed.
      const ca = source.ca ? await readCa(source.ca, name, deps) : undefined;
      return SecretBuffer.fromString((await resolveDBCredential(source, { keychain: deps.keychain, connect: deps.dbConnect, scope: name, ca, warn: (code, message) => deps.warn?.(name, code, message) })).url);
    }
  }
}

/**
 * Reads a file that must stay inside the project, symlinks resolved (a link to a file outside the
 * project is refused). Errors name the path, never the contents.
 */
async function readProjectFile(path: string, pathLabel: string, fileLabel: string, deps: Pick<SourceDeps, "cwd" | "readFile" | "realpath">): Promise<Buffer> {
  const fullPath = resolvePath(deps.cwd, path);
  const inside = relative(resolvePath(deps.cwd), fullPath);
  if (inside === "" || inside.startsWith("..") || isAbsolute(inside)) {
    throw new SourceError("source_invalid", `${pathLabel} must stay inside the project`);
  }
  const real = deps.realpath ?? nodeRealpath;
  const realOrSelf = (p: string) => real(p).catch(() => p);
  // A file that does not exist yet keeps its parent's real path, so a symlinked project directory (macOS /var) still compares equal.
  const realPath = await real(fullPath).catch(async () => {
    const missing: string[] = [];
    let ancestor = fullPath;
    for (;;) {
      missing.unshift(basename(ancestor));
      const parent = dirname(ancestor);
      if (parent === ancestor) return fullPath;
      const resolved = await real(parent).catch(() => null);
      if (resolved !== null) return resolvePath(resolved, ...missing);
      ancestor = parent;
    }
  });
  const realInside = relative(await realOrSelf(resolvePath(deps.cwd)), realPath);
  if (realInside === "" || realInside.startsWith("..") || isAbsolute(realInside)) {
    throw new SourceError("source_invalid", `${pathLabel} must stay inside the project`);
  }
  // Read the path that was checked, so a link swapped in between cannot redirect the read.
  // The CLI injects a plain reader that would block forever on a FIFO: check the type and size first.
  // A path that does not exist is left to the reader, which reports it as not readable.
  const info = await nodeStat(realPath).catch(() => null);
  if (info && !info.isFile()) throw new SourceError("source_invalid", `${fileLabel} is not a regular file`);
  if (info && info.size > PROJECT_FILE_MAX_BYTES) throw tooLarge(fileLabel);
  const file = await (deps.readFile ?? readRegularFile)(realPath, fileLabel).catch((error: unknown) => {
    if (error instanceof SourceError) throw error;
    return null;
  });
  if (!file) throw new SourceError("source_missing", `${fileLabel} not readable`);
  if (file.length > PROJECT_FILE_MAX_BYTES) throw tooLarge(fileLabel);
  return file;
}

/** Project files zks reads (a dotenv file, a CA bundle) are small; a larger one is refused, not loaded. */
export const PROJECT_FILE_MAX_BYTES = 1024 * 1024;
const tooLarge = (fileLabel: string) => new SourceError("source_invalid", `${fileLabel} is larger than 1 MiB`);

/**
 * Opens without blocking (a FIFO would otherwise hang the open and the read forever), and reads
 * only a regular file of bounded size.
 */
async function readRegularFile(path: string, fileLabel: string): Promise<Buffer> {
  const handle = await nodeOpen(path, fsConstants.O_RDONLY | fsConstants.O_NONBLOCK);
  try {
    const info = await handle.stat();
    if (!info.isFile()) throw new SourceError("source_invalid", `${fileLabel} is not a regular file`);
    if (info.size > PROJECT_FILE_MAX_BYTES) throw tooLarge(fileLabel);
    return await handle.readFile();
  } finally {
    await handle.close();
  }
}

/** The PEM CA bundle of a db-credential source; the errors never quote the file. */
export async function readCa(path: string, name: string, deps: Pick<SourceDeps, "cwd" | "readFile" | "realpath">): Promise<string> {
  const file = await readProjectFile(path, `db-credential ca path for ${name}`, `db-credential ca file ${path}`, deps);
  const pem = file.toString("utf8");
  if (!pem.includes("-----BEGIN CERTIFICATE-----")) {
    throw new SourceError("source_invalid", `db-credential ca file ${path} for ${name} holds no PEM certificate`);
  }
  return pem;
}

/** Resolves policy variables at most once each; derived values read their dependencies from the cache. */
export interface Resolver {
  /** The returned buffer belongs to the resolver: do not dispose it, call resolver.dispose(). */
  resolve(name: string): Promise<SecretBuffer>;
  /** Zeroes every value resolved so far. */
  dispose(): void;
}

/**
 * One resolver per apply, so a generated value is shared by the variables derived from it.
 * onResolved sees each value once, after it is resolved (the caller registers sensitive ones with the redactor).
 */
export function createResolver(
  variables: Record<string, VariableSpec>,
  deps: SourceDeps,
  onResolved: (name: string, spec: VariableSpec, value: SecretBuffer) => void = () => {},
): Resolver {
  const cache = new Map<string, Promise<SecretBuffer>>();
  const owned: SecretBuffer[] = [];

  const dependency = async (name: string, ref: string): Promise<SecretBuffer> => {
    try {
      return await resolve(ref);
    } catch (error) {
      const code = error instanceof SourceError ? error.code : "source_failed";
      const message = error instanceof Error ? error.message : String(error);
      throw new SourceError(code, `${name} uses ${ref}: ${message}`);
    }
  };

  const compute = async (name: string): Promise<SecretBuffer> => {
    const spec = Object.hasOwn(variables, name) ? variables[name] : undefined;
    if (!spec) throw new SourceError("source_invalid", `unknown variable ${name}`);
    const source = spec.source;
    if (source?.kind === "public-key") {
      const privateKey = await dependency(name, source.of);
      const pem = createPublicKey(privateKey.reveal()).export({ type: "spki", format: "pem" });
      return SecretBuffer.fromString(String(pem));
    }
    if (source?.kind === "template") {
      const chunks: Buffer[] = [];
      try {
        for (const part of parseTemplate(source.template)) {
          if ("literal" in part) {
            chunks.push(Buffer.from(part.literal, "utf8"));
            continue;
          }
          const value = (await dependency(name, part.ref)).reveal();
          chunks.push(Buffer.from(part.url ? encodeURIComponent(value) : value, "utf8"));
        }
        return SecretBuffer.adopt(Buffer.concat(chunks));
      } finally {
        for (const chunk of chunks) chunk.fill(0);
      }
    }
    return resolveValue(name, spec, deps);
  };

  const resolve = (name: string): Promise<SecretBuffer> => {
    let pending = cache.get(name);
    if (!pending) {
      pending = compute(name).then((value) => {
        owned.push(value);
        onResolved(name, variables[name] as VariableSpec, value);
        return value;
      });
      cache.set(name, pending);
    }
    return pending;
  };

  return {
    resolve,
    dispose() {
      for (const value of owned) value.dispose();
      owned.length = 0;
    },
  };
}

const LOWER = "abcdefghijklmnopqrstuvwxyz";
const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS = "0123456789";
/** Printable ASCII symbols without quotes, backslash, backtick or space, so values survive .env and shell quoting. */
const SYMBOLS = "!#$%&()*+,-./:;<=>?@[]^_{|}~";
/** A random source that keeps failing the rejection test is broken, not unlucky. */
const MAX_RANDOM_DRAWS = 100_000;

/** Uniform integers below n (n <= 256) by rejection sampling over random bytes. */
class UniformIndex {
  #random: (size: number) => Buffer;
  #pool: Buffer = Buffer.alloc(0);
  #pos = 0;
  #draws = 0;

  constructor(random: (size: number) => Buffer) {
    this.#random = random;
  }

  below(n: number): number {
    const limit = 256 - (256 % n);
    for (;;) {
      if (++this.#draws > MAX_RANDOM_DRAWS) throw new SourceError("source_failed", "the random source returned unusable bytes");
      if (this.#pos >= this.#pool.length) {
        this.#pool.fill(0);
        this.#pool = this.#random(64);
        this.#pos = 0;
      }
      const byte = this.#pool[this.#pos++] as number;
      if (byte < limit) return byte % n;
    }
  }

  dispose(): void {
    this.#pool.fill(0);
  }
}

/**
 * A password of `length` with at least one lowercase letter, uppercase letter, digit and character of
 * `symbols` (distinct characters; the default set when omitted), and nothing else. Used by
 * `zks capture fill --generate-password` for a site's own symbol rules.
 */
export function generatePassword(length: number, symbols: string | undefined, random: (size: number) => Buffer): SecretBuffer {
  return password({ kind: "generate", format: "password", length }, random, symbols ?? SYMBOLS);
}

function password(source: GenerateSource, random: (size: number) => Buffer, symbols: string = SYMBOLS): SecretBuffer {
  const length = source.length ?? PASSWORD_DEFAULT_LENGTH;
  const classes = [
    source.lower !== false ? LOWER : "",
    source.upper !== false ? UPPER : "",
    source.digits !== false ? DIGITS : "",
    source.symbols !== false ? symbols : "",
  ].filter(Boolean);
  const all = classes.join("");
  const index = new UniformIndex(random);
  const out = Buffer.alloc(length);
  try {
    // One character of each enabled class, the rest from all of them, then a Fisher-Yates shuffle.
    let k = 0;
    for (const cls of classes) out[k++] = cls.charCodeAt(index.below(cls.length));
    while (k < length) out[k++] = all.charCodeAt(index.below(all.length));
    for (let i = length - 1; i > 0; i--) {
      const j = index.below(i + 1);
      const tmp = out[i] as number;
      out[i] = out[j] as number;
      out[j] = tmp;
    }
  } catch (error) {
    out.fill(0);
    throw error;
  } finally {
    index.dispose();
  }
  return SecretBuffer.adopt(out);
}

function uuid(random: (size: number) => Buffer): SecretBuffer {
  const bytes = Buffer.from(random(16));
  bytes[6] = ((bytes[6] as number) & 0x0f) | 0x40;
  bytes[8] = ((bytes[8] as number) & 0x3f) | 0x80;
  const hex = bytes.toString("hex");
  bytes.fill(0);
  return SecretBuffer.fromString(`${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`);
}

function encodedRandom(random: (size: number) => Buffer, size: number, encoding: "base64url" | "hex"): SecretBuffer {
  const bytes = random(size);
  const encoded = Buffer.from(bytes.toString(encoding), "utf8");
  bytes.fill(0);
  return SecretBuffer.adopt(encoded);
}

const generateKeyPairAsync = promisify(generateKeyPair);

async function generate(source: GenerateSource, random: (size: number) => Buffer): Promise<SecretBuffer> {
  switch (source.format ?? "random") {
    case "random":
      return encodedRandom(random, source.bytes ?? 32, source.encoding ?? "base64url");
    case "uuid":
      return uuid(random);
    case "jwt-secret":
      return encodedRandom(random, 64, "base64url");
    case "password":
      return password(source, random);
    case "rsa-private-key": {
      const { privateKey } = await generateKeyPairAsync("rsa", { modulusLength: source.bits ?? RSA_DEFAULT_BITS });
      return SecretBuffer.fromString(String(privateKey.export({ type: "pkcs8", format: "pem" })));
    }
    case "ed25519-private-key": {
      const { privateKey } = await generateKeyPairAsync("ed25519");
      return SecretBuffer.fromString(String(privateKey.export({ type: "pkcs8", format: "pem" })));
    }
  }
}

export const PBPASTE = "/usr/bin/pbpaste";
export const PBCOPY = "/usr/bin/pbcopy";

/**
 * Reads the macOS clipboard, drops one trailing newline (a copy from a terminal adds it) and
 * clears the clipboard so the value does not linger, unless it changed since the read. An empty
 * clipboard is source_missing and is left as is. Clearing is best effort: the value is already read.
 */
export async function readClipboard(exec: Exec): Promise<SecretBuffer> {
  const value = await pasteClipboard(exec);
  await clearClipboard(exec, value);
  return value;
}

/** Length of the clipboard bytes without one trailing \n or \r\n (a lone \r is kept). */
function trimmedLength(bytes: Buffer): number {
  let end = bytes.length;
  if (end > 0 && bytes[end - 1] === 0x0a) {
    end--;
    if (end > 0 && bytes[end - 1] === 0x0d) end--;
  }
  return end;
}

/** Reads the clipboard without clearing it, with readClipboard's newline and error rules. */
export async function pasteClipboard(exec: Exec): Promise<SecretBuffer> {
  const res = await exec(PBPASTE, [], { timeoutMs: 10_000 }).catch(() => null);
  if (!res) throw new SourceError("source_unavailable", "the clipboard is not available (pbpaste)");
  if (res.code !== 0) {
    res.stdout.fill(0);
    throw new SourceError("source_failed", `pbpaste could not read the clipboard (exit ${res.code})`);
  }
  const copy = Buffer.from(res.stdout.subarray(0, trimmedLength(res.stdout)));
  res.stdout.fill(0);
  if (copy.length === 0) throw new SourceError("source_missing", "the clipboard is empty");
  return SecretBuffer.adopt(copy);
}

/**
 * Empties the clipboard only if it still holds `value` (the value zks read, same newline rule):
 * it is re-read and its raw bytes compared in constant time, so content the human copied since is left alone.
 * False when the clipboard changed, could not be re-read, or pbcopy failed.
 */
export async function clearClipboard(exec: Exec, value: SecretBuffer): Promise<boolean> {
  const res = await exec(PBPASTE, [], { timeoutMs: 10_000 }).catch(() => null);
  if (!res) return false;
  const current = res.stdout;
  try {
    // Raw bytes against raw bytes: a non-UTF-8 clipboard compares as it is.
    if (res.code !== 0 || value.disposed || !value.equals(current.subarray(0, trimmedLength(current)))) return false;
  } finally {
    current.fill(0);
  }
  const cleared = await exec(PBCOPY, [], { input: Buffer.alloc(0), timeoutMs: 10_000 }).catch(() => null);
  return cleared !== null && cleared.code === 0;
}

function adoptNonEmpty(name: string, bytes: Buffer): SecretBuffer {
  const copy = Buffer.from(bytes);
  bytes.fill(0);
  if (copy.length === 0) throw new SourceError("source_missing", `empty value for ${name}`);
  return SecretBuffer.adopt(copy);
}

/** Minimal dotenv reader: KEY=value, optional export, single or double quotes, # comments. */
export function findDotenvValue(text: string, key: string): string | null {
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.length === 0 || line.startsWith("#")) continue;
    const match = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(line);
    if (!match || match[1] !== key) continue;
    let value = match[2] ?? "";
    const quote = value[0];
    if ((quote === '"' || quote === "'") && value.endsWith(quote) && value.length >= 2) {
      value = value.slice(1, -1);
      // Double quotes decode the escapes the dotenv target writes: \\ \" \$ \n \r.
      if (quote === '"') value = value.replace(/\\([\\"$nr])/g, (_, c: string) => (c === "n" ? "\n" : c === "r" ? "\r" : c));
    } else {
      value = value.replace(/\s+#.*$/, "");
    }
    return value;
  }
  return null;
}
