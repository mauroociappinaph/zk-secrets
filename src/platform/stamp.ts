import { createHash } from "node:crypto";
import { constants, existsSync, lstatSync, readdirSync, readlinkSync, realpathSync } from "node:fs";
import { dirname, join } from "node:path";

export interface StampLimits {
  entries: number;
  ms: number;
}

/** Above either limit a folder has no stamp: it is never checked in part. */
export const STAMP_LIMITS: StampLimits = { entries: 300_000, ms: 10_000 };
/** For the walk that compares: a folder that was stamped once should not fail because the Mac is busier now. */
export const secondLimits = ({ entries, ms }: StampLimits = STAMP_LIMITS): StampLimits => ({ entries, ms: ms * 3 });

/**
 * Metadata of one path that changes whenever a program writes, replaces or relinks it: type, size, inode,
 * times in nanoseconds and link target. No program can set the ctime, so a file swapped and put back shows too.
 * Limit: macOS moves the times of a file written through a memory map only when the map is closed.
 */
export function stampEntry(path: string): string {
  const info = lstatSync(path, { bigint: true });
  const link = info.isSymbolicLink() ? readlinkSync(path) : null;
  return JSON.stringify([Number(info.mode) & constants.S_IFMT, ...[info.size, info.ino, info.mtimeNs, info.ctimeNs].map(String), link]);
}

/** One digest of every entry under root (root included, links not followed), or null when it is over a limit or cannot be read whole. */
export function stampTree(root: string, limits: StampLimits = STAMP_LIMITS, skip?: string): string | null {
  const hash = createHash("sha256");
  const deadline = performance.now() + limits.ms;
  // Relative to root; the list grows while it is walked.
  const paths = [""];
  try {
    for (let i = 0; i < paths.length; i++) {
      if (paths.length > limits.entries || performance.now() >= deadline) return null;
      const path = paths[i] as string;
      const stamp = stampEntry(join(root, path));
      hash.update(`${JSON.stringify(path)}${stamp}\n`);
      if (!stamp.startsWith(`[${constants.S_IFDIR},`)) continue;
      for (const name of readdirSync(join(root, path)).sort()) {
        const child = join(path, name);
        if (child !== skip) paths.push(child);
      }
    }
  } catch {
    return null;
  }
  return hash.digest("hex");
}

/** The root of the Git work tree cwd is in, or cwd without Git; a real path. */
export function workTreeRoot(cwd: string): string {
  const real = realpathSync(cwd);
  for (let dir = real; ; dir = dirname(dir)) {
    if (existsSync(join(dir, ".git"))) return dir;
    if (dir === dirname(dir)) return real;
  }
}
