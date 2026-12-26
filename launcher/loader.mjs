// The first code of zks under the protected launcher, which compiles it in and gives it to node with -e. It reads the
// app and the key of the vault from a pipe, closes it, and runs the app from memory: a file changed on disk after the
// launcher checked it is never used, neither to find a module nor to load it. launcher/main.swift writes the pipe:
// 1 byte of state, 32 of key, 4 of length, and the archive (4 bytes of length, a list, the files one after another).
import { closeSync, readSync, writeSync } from "node:fs";
import Module, { isBuiltin, registerHooks } from "node:module";
import { posix } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const TOO_OLD = "the vault needs macOS 14.4 or newer, which can refuse any other program in the place of zks";
/** N and V: this macOS cannot do that, so the launcher keeps the key; without a key the vault is simply not available. */
const STATES = { 1: ["on"], 0: ["off"], L: ["locked"], B: ["broken"], N: ["unsupported", TOO_OLD], V: ["broken", TOO_OLD] };
const pipe = Number(process.env.ZKS_ARCHIVE_FD);
delete process.env.ZKS_ARCHIVE_FD;

/** Exactly length bytes; throws when the pipe ends before. */
function take(length) {
  const bytes = Buffer.alloc(length);
  for (let at = 0, n; at < length; at += n) {
    n = readSync(pipe, bytes, at, length - at, null);
    if (n === 0) throw new Error("the pipe ended");
  }
  return bytes;
}

/** The files are not the installed ones; the launcher says so with an R. Any other end of the pipe says nothing about them. */
class Modified extends Error {}

let state, reason, key, archive;
try {
  try {
    const letter = take(1).toString("latin1");
    if (letter === "R") throw new Modified();
    const said = STATES[letter];
    if (said === undefined) throw new Error("not a state");
    [state, reason] = said;
    key = take(32);
    archive = take(take(4).readUInt32BE(0));
    if (readSync(pipe, Buffer.alloc(1), 0, 1, null) !== 0) throw new Error("the pipe goes on");
  } finally {
    closeSync(pipe);
  }
} catch (cause) {
  const error =
    cause instanceof Modified
      ? { code: "install_modified", message: "the files of zks are not the ones that were installed; nothing was run; run ./install.sh again" }
      : { code: "start_failed", message: "zks could not check its files in time; nothing was run; try again" };
  writeSync(1, `${JSON.stringify({ ok: false, error }, null, 2)}\n`);
  process.exit(1);
}

/** Every file of the app that can be loaded, by its path in the app. */
const files = new Map();
let at = 4 + archive.readUInt32BE(0);
const [root, ...list] = archive.toString("utf8", 4, at).split("\n");
for (const line of list) {
  const space = line.indexOf(" ");
  const end = at + Number(line.slice(0, space));
  files.set(line.slice(space + 1), archive.subarray(at, end));
  at = end;
}

const own = pathToFileURL(`${root}/`).href;
const nameOf = (url) => (url !== undefined && url.startsWith(own) ? fileURLToPath(url).slice(root.length + 1) : null);

const packages = new Map();
/** The package.json of a folder, or undefined. */
function packageIn(folder) {
  const name = posix.join(folder, "package.json");
  if (!packages.has(name)) packages.set(name, files.has(name) ? JSON.parse(files.get(name).toString("utf8")) : undefined);
  return packages.get(name);
}
/** The folder of the package a file belongs to. */
function packageOf(name) {
  for (let folder = posix.dirname(name); ; folder = posix.dirname(folder)) if (packageIn(folder) !== undefined || folder === ".") return folder;
}

/** What require() accepts for a path: a file, one with an extension left out, or a folder. */
function loosely(path) {
  const file = (base) => [base, `${base}.js`, `${base}.json`].find((name) => files.has(name));
  const main = packageIn(path)?.main;
  return file(path) ?? (typeof main === "string" ? (file(posix.join(path, main)) ?? file(posix.join(path, main, "index"))) : undefined) ?? file(posix.join(path, "index"));
}

/** The first target of "exports" or "imports" whose conditions hold; undefined when none does. */
function choose(target, conditions, star) {
  if (typeof target === "string") return target.replaceAll("*", star);
  if (Array.isArray(target)) return target.map((one) => choose(one, conditions, star)).find((one) => one !== undefined);
  for (const [condition, one] of Object.entries(target ?? {})) {
    const found = condition === "default" || conditions.has(condition) ? choose(one, conditions, star) : undefined;
    if (found !== undefined) return found;
  }
  return undefined;
}
function mapped(map, subpath, conditions) {
  if (Object.hasOwn(map, subpath) && !subpath.includes("*")) return choose(map[subpath], conditions, "");
  const fits = Object.keys(map)
    .map((pattern) => [pattern, ...pattern.split("*")])
    .filter(([, before, after]) => after !== undefined && subpath.length >= before.length + after.length && subpath.startsWith(before) && subpath.endsWith(after))
    .sort((a, b) => b[1].length - a[1].length || b[0].length - a[0].length);
  if (fits.length === 0) return undefined;
  const [pattern, before, after] = fits[0];
  return choose(map[pattern], conditions, subpath.slice(before.length, subpath.length - after.length));
}

function inPackage(folder, subpath, conditions) {
  const { exports } = packageIn(folder) ?? {};
  if (exports !== undefined && exports !== null) {
    const map = typeof exports === "object" && !Array.isArray(exports) && Object.keys(exports)[0]?.startsWith(".") ? exports : { ".": exports };
    const target = mapped(map, subpath, conditions);
    return target?.startsWith("./") ? posix.join(folder, target) : undefined;
  }
  const path = posix.join(folder, subpath);
  return subpath === "." || conditions.has("require") ? loosely(path) : path;
}

/** The path in the app a specifier means for the module `from`, by the rules of node but only among the files of the app. */
function find(specifier, from, conditions) {
  if (specifier.startsWith("file:")) return nameOf(specifier);
  if (from === null) return undefined;
  if (specifier.startsWith("/")) return specifier.startsWith(`${root}/`) ? loosely(posix.normalize(specifier.slice(root.length + 1))) : undefined;
  if (/^\.\.?(\/|$)/.test(specifier)) {
    const path = posix.join(posix.dirname(from), specifier);
    return conditions.has("require") ? loosely(path) : path;
  }
  if (specifier.startsWith("#")) {
    const folder = packageOf(from);
    const target = mapped(packageIn(folder)?.imports ?? {}, specifier, conditions);
    return target?.startsWith("./") ? posix.join(folder, target) : target === undefined ? undefined : find(target, from, conditions);
  }
  const [, name, rest] = /^((?:@[^/]+\/)?[^/]+)(.*)$/.exec(specifier) ?? [];
  if (name === undefined) return undefined;
  const self = packageOf(from);
  if (packageIn(self)?.name === name && packageIn(self).exports !== undefined) return inPackage(self, `.${rest}`, conditions);
  for (let folder = posix.dirname(from); ; folder = posix.dirname(folder)) {
    const candidate = posix.join(folder, "node_modules", name);
    if (posix.basename(folder) !== "node_modules" && packageIn(candidate) !== undefined) return inPackage(candidate, `.${rest}`, conditions);
    if (folder === ".") return undefined;
  }
}

const FORMATS = { ".mjs": "module", ".cjs": "commonjs", ".json": "json" };
const formatOf = (name) => FORMATS[posix.extname(name)] ?? (packageIn(packageOf(name))?.type === "module" ? "module" : "commonjs");

/** The path in the app of what a module asks for; throws as node does, because packages try optional ones that zks does not install. */
function resolved(specifier, from, conditions) {
  const name = find(specifier, from, conditions);
  if (name && files.has(name)) return name;
  throw Object.assign(new Error(`Cannot find module '${specifier}'`), { code: conditions.has("require") ? "MODULE_NOT_FOUND" : "ERR_MODULE_NOT_FOUND" });
}

registerHooks({
  resolve(specifier, context, next) {
    if (isBuiltin(specifier)) return next(specifier, context);
    const name = resolved(specifier, nameOf(context.parentURL), new Set(context.conditions));
    return { url: pathToFileURL(`${root}/${name}`).href, format: formatOf(name), importAttributes: context.importAttributes, shortCircuit: true };
  },
  load(url, context, next) {
    if (url.startsWith("node:")) return next(url, context);
    const name = nameOf(url);
    if (name === null || !files.has(name)) throw new Error("zks loads only the files it was installed with");
    return { format: formatOf(name), source: files.get(name), shortCircuit: true };
  },
});

// The require() of a CommonJS module that an ES module imported looks on disk through this function, not through the hooks.
const REQUIRE = new Set(["require", "node", "module-sync"]);
Module._resolveFilename = (specifier, parent) =>
  isBuiltin(specifier) ? specifier : `${root}/${resolved(specifier, parent?.filename ? nameOf(pathToFileURL(parent.filename).href) : null, REQUIRE)}`;

process.argv.splice(1, 0, `${root}/dist/cli.js`);
const { receive } = await import(`${own}dist/vault/handoff.js`);
receive({ state, reason, key: state === "on" ? Buffer.from(key) : null, file: (name) => files.get(name) });
key.fill(0);
await import(`${own}dist/cli.js`);
