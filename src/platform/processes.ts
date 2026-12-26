import type { Exec } from "./exec.ts";

/** The entry of an installed version, or its own copy of node; paths may hold spaces, so this looks for them anywhere. */
const INSTALLED_FILE = /\/libexec\/zks\/([^/]+)\/(bin\/node|dist\/cli\.js)(?=\s|$)/;

/** The version of zks a command line runs; null for a program that only names one of its files. */
function runningVersion(command: string): string | null {
  const match = INSTALLED_FILE.exec(command);
  if (match === null) return null;
  // The first one counts: what follows is an argument. An entry is run by a node before it, whatever its options are.
  const byNode = match[2] === "bin/node" || /(?:^|\/)node\S*\s/.test(command.slice(0, match.index));
  return byNode ? match[1]! : null;
}

/**
 * Process ids of the running zks of any installed version but this one; null when they cannot be listed. A version
 * before the vault would take the text of a protected item for its value. The command lines never leave this function.
 */
export async function otherZksVersions(exec: Exec, version: string): Promise<number[] | null> {
  const res = await exec("/bin/ps", ["-axo", "pid=,command="]).catch(() => null);
  if (res === null || res.code !== 0) return null;
  const pids: number[] = [];
  for (const line of res.stdout.toString("utf8").split("\n")) {
    const [, pid, command] = /^\s*(\d+)\s+(.*)$/.exec(line) ?? [];
    const running = command === undefined ? null : runningVersion(command);
    if (running !== null && running !== version) pids.push(Number(pid));
  }
  return pids;
}
