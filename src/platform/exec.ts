import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { accessSync, constants, statSync } from "node:fs";
import { join, resolve as resolvePath } from "node:path";

export interface ExecResult {
  code: number;
  stdout: Buffer;
  stderr: Buffer;
}

export interface ExecOptions {
  /** Bytes written to the child's stdin; secrets travel here, never in argv. */
  input?: Buffer | string;
  /** Extra environment variables merged over childEnv (internal callers only). */
  env?: Record<string, string>;
  timeoutMs?: number;
  /** Folder the command runs in; zks's own by default. */
  cwd?: string;
  /** File mode mask of the command; zks's own (077) by default. */
  umask?: number;
  /**
   * Runs the command in its own process group. Aborting this signal, or running out of time, ends the whole
   * group (SIGTERM, then SIGKILL after 5 s) and the result is a failure whatever the command answers. What is
   * left of the group when the command ends is killed too. A process that left the group (setsid) is not reached
   * and keeps running.
   */
  stop?: AbortSignal;
}

export type Exec = (command: string, args: string[], options?: ExecOptions) => Promise<ExecResult>;

/** Fixed search path for child processes; the caller's PATH is never trusted. */
export const SAFE_PATH = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";

export interface ExecBase {
  home: string;
  user: string;
}

/** The whole environment of a child process: nothing is forwarded from the parent. */
export function childEnv(base: ExecBase): Record<string, string> {
  return { PATH: SAFE_PATH, HOME: base.home, USER: base.user, LOGNAME: base.user, LANG: "en_US.UTF-8" };
}

/** An existing regular file (symlinks followed) the current user may execute. */
export function isExecutableFile(path: string): boolean {
  try {
    accessSync(path, constants.X_OK);
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

/**
 * Absolute path of command: a name without "/" is looked up on searchPath (":"-separated, absolute
 * entries only), any other value is resolved against cwd. null when it is not an executable file.
 */
export function resolveExecutable(
  command: string,
  cwd: string,
  searchPath: string,
  isExecutable: (path: string) => boolean = isExecutableFile,
): string | null {
  if (command === "") return null;
  if (command.includes("/")) {
    const path = resolvePath(cwd, command);
    return isExecutable(path) ? path : null;
  }
  for (const dir of searchPath.split(":")) {
    if (!dir.startsWith("/")) continue;
    const path = join(dir, command);
    if (isExecutable(path)) return path;
  }
  return null;
}

export interface ChildExit {
  code: number | null;
  signal: NodeJS.Signals | null;
}

export interface SpawnedChild {
  /** null once the process started; the spawn error otherwise (then `exited` never settles). */
  spawned: Promise<Error | null>;
  exited: Promise<ChildExit>;
  kill(signal: NodeJS.Signals): void;
}

/**
 * Starts path with inherited stdio in cwd; noInput gives it an empty standard input instead. The environment is childEnv plus options.env, copied
 * by spawn() before this function returns, so the caller may zero its values right after.
 */
export type SpawnInherited = (path: string, args: string[], options: { cwd: string; env: Record<string, string>; noInput?: boolean }) => SpawnedChild;

export function createSpawnInherited(base: ExecBase): SpawnInherited {
  return (path, args, options) => {
    const child = spawn(path, args, { shell: false, stdio: [options.noInput ? "ignore" : "inherit", "inherit", "inherit"], cwd: options.cwd, env: { ...childEnv(base), ...options.env } });
    // While the child runs zks stays alive to return its exit code: SIGINT, SIGTERM and SIGHUP
    // sent to zks are forwarded to the child (Ctrl-C also reaches it through the terminal).
    const signals = ["SIGINT", "SIGTERM", "SIGHUP"] as const;
    const forward = (signal: NodeJS.Signals) => void child.kill(signal);
    for (const signal of signals) process.on(signal, forward);
    const release = () => {
      for (const signal of signals) process.off(signal, forward);
    };
    const spawned = new Promise<Error | null>((resolve) => {
      child.once("spawn", () => resolve(null));
      child.on("error", (error) => {
        release();
        resolve(error);
      });
    });
    const exited = new Promise<ChildExit>((resolve) => {
      child.once("exit", (code, signal) => {
        release();
        resolve({ code, signal });
      });
    });
    return { spawned, exited, kill: (signal) => void child.kill(signal) };
  };
}

const KILL_GRACE_MS = 5_000;

/** Ends the process group led by child when stop aborts, the time runs out or child ends (see ExecOptions.stop). */
function superviseGroup(child: ChildProcessWithoutNullStreams, stop: AbortSignal, timeoutMs: number) {
  const timers: NodeJS.Timeout[] = [];
  let stopped = false;
  const kill = (signal: NodeJS.Signals) => {
    try {
      if (child.pid !== undefined) process.kill(-child.pid, signal);
    } catch {
      // The group is already gone.
    }
  };
  const end = () => {
    if (stopped) return;
    stopped = true;
    kill("SIGTERM");
    timers.push(setTimeout(() => kill("SIGKILL"), KILL_GRACE_MS));
  };
  timers.push(setTimeout(end, timeoutMs));
  stop.addEventListener("abort", end, { once: true });
  if (stop.aborted) end();
  child.once("exit", () => {
    kill("SIGKILL");
    // A process that left the group may still hold the output open: do not wait for it.
    timers.push(setTimeout(() => (child.stdout.destroy(), child.stderr.destroy()), KILL_GRACE_MS));
  });
  return {
    stopped: () => stopped,
    release: () => {
      for (const timer of timers) clearTimeout(timer);
      stop.removeEventListener("abort", end);
    },
  };
}

/** Runs a binary without a shell, with a fixed environment and captured output. */
export function createExec(base: ExecBase): Exec {
  return (command, args, options = {}) =>
    new Promise((resolve, reject) => {
      const timeout = options.timeoutMs ?? 120_000;
      const ownMask = options.umask === undefined ? undefined : process.umask(options.umask);
      let child: ChildProcessWithoutNullStreams;
      try {
        child = spawn(command, args, {
          shell: false,
          stdio: ["pipe", "pipe", "pipe"],
          cwd: options.cwd,
          env: { ...childEnv(base), ...options.env },
          ...(options.stop ? { detached: true } : { timeout }),
        });
      } finally {
        if (ownMask !== undefined) process.umask(ownMask);
      }
      const group = options.stop ? superviseGroup(child, options.stop, timeout) : null;
      const stdout: Buffer[] = [];
      const stderr: Buffer[] = [];
      child.stdout.on("data", (chunk: Buffer) => stdout.push(chunk));
      child.stderr.on("data", (chunk: Buffer) => stderr.push(chunk));
      child.on("error", (error) => {
        group?.release();
        reject(error);
      });
      child.on("close", (code) => {
        group?.release();
        resolve({ code: group?.stopped() ? 1 : (code ?? 1), stdout: Buffer.concat(stdout), stderr: Buffer.concat(stderr) });
      });
      child.stdin.on("error", () => undefined);
      child.stdin.end(options.input ?? "");
    });
}
