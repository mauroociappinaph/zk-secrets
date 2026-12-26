import { realpathSync } from "node:fs";
import { basename, dirname, join } from "node:path";

/** The macOS tool that starts a command under a sandbox profile; every process it starts inherits it, also one that leaves the group. */
export const SANDBOX_EXEC = "/usr/bin/sandbox-exec";
/** Start of the name of every temporary folder of zks that a confined build must not reach: tokens and value sockets. */
export const HIDDEN_TEMP_PREFIX = "zks-deploy-";

export interface Confinement {
  /** Files and folders that cannot be read or written. */
  hidden: string[];
  /** The same for every path that starts with this one, also those made later. */
  hiddenPrefix: string;
  /** Files and folders that cannot be written. */
  readOnly: string[];
}

/** They read the Keychain, or make a process outside the sandbox start another one. */
const PROGRAMS = ["/usr/bin/security", "/usr/bin/osascript", "/bin/launchctl", "/usr/bin/open", "/usr/bin/at", "/usr/bin/atq", "/usr/bin/atrm", "/usr/bin/batch", "/usr/bin/crontab"];

const quote = (text: string): string => `"${text.replace(/[\\"]/g, "\\$&")}"`;
const literal = (path: string): string => `(literal ${quote(path)})`;
const subpath = (path: string): string => `(subpath ${quote(path)})`;

/** Where path really is; what does not exist yet is placed in its real folder. The sandbox compares real paths. */
function realPlace(path: string): string {
  try {
    return realpathSync(path);
  } catch {
    return path === dirname(path) ? path : join(realPlace(dirname(path)), basename(path));
  }
}

/** Every folder and link on the way to path. Moving or cloning one would show what is below under another name. */
function onTheWay(path: string): string[] {
  const found: string[] = [];
  for (let at = path; at !== dirname(at); at = dirname(at)) found.push(join(realPlace(dirname(at)), basename(at)));
  return found;
}

/**
 * A profile that allows everything except the places above, the programs that lead out of the sandbox and what
 * they use: the Keychain services, opening apps, Apple events, starting launchd jobs, and signals to or debugging
 * of processes outside (a signal opens the debugger of a Node process).
 */
export function sandboxProfile({ hidden, hiddenPrefix, readOnly }: Confinement): string {
  const places = [...hidden, ...readOnly, hiddenPrefix].flatMap((path) => [...onTheWay(path), ...onTheWay(realPlace(path))]);
  return [
    "(version 1)",
    "(allow default)",
    `(deny file-read* file-write* process-exec* network-outbound ${hidden.map((path) => subpath(realPlace(path))).join(" ")} (prefix ${quote(realPlace(hiddenPrefix))}))`,
    ...(readOnly.length > 0 ? [`(deny file-write* ${readOnly.map((path) => subpath(realPlace(path))).join(" ")})`] : []),
    `(deny file-write-unlink file-clone ${[...new Set(places)].map(literal).join(" ")})`,
    `(deny process-exec* ${PROGRAMS.map(literal).join(" ")})`,
    `(deny mach-lookup (global-name "com.apple.SecurityServer") (global-name-prefix "com.apple.securityd") (global-name "com.apple.xpc.smd"))`,
    "(deny lsopen appleevent-send job-creation)",
    "(deny signal mach-priv-task-port)",
    "(allow signal mach-priv-task-port (target same-sandbox))",
  ].join("\n");
}
