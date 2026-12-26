import { randomBytes, timingSafeEqual } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { HIDDEN_TEMP_PREFIX } from "../platform/sandbox.ts";
import { SecretBuffer } from "../secret/secret-buffer.ts";
import { openBytes, sealBytes } from "./vault.ts";

/** What the browser script needs to use one socket; nothing in it is a stored value. */
export interface SocketAddress {
  path: string;
  /** Sent first, 64 hex characters: any other start closes the socket for good. */
  token: string;
  /** Encrypts the value on the way (never sent), so a program that takes the place of the socket gets nothing. */
  key: string;
}

export interface ValueSocket {
  address: SocketAddress;
  /** Resolves once nothing is being stored any more. */
  close(): Promise<void>;
}

const TOKEN_LENGTH = 64;
/** The longest frame zks accepts; a page value has at most 100,000 characters. */
const MAX_FRAME = 1024 * 1024;

const frame = (body: Buffer): Buffer => {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(body.length);
  return Buffer.concat([length, body]);
};

/**
 * A unix socket for one connection and one value, in a new private folder. `give` sends the value to the script;
 * `take` receives one from it and answers "ok" once it is stored. A frame is 4 bytes of length and the value
 * encrypted with address.key. It closes after one use, a wrong token or timeoutMs.
 */
export async function openValueSocket(use: { give: SecretBuffer } | { take: (value: SecretBuffer) => Promise<void> }, timeoutMs: number): Promise<ValueSocket> {
  const folder = mkdtempSync(join(tmpdir(), `${HIDDEN_TEMP_PREFIX}s-`));
  const path = join(folder, "s");
  const token = randomBytes(32).toString("hex");
  const key = randomBytes(32);
  const keyText = key.toString("hex");
  let client: Socket | null = null;
  let storing: Promise<void> = Promise.resolve();
  const server = createServer((socket) => {
    client = socket;
    // One connection: nothing listens from here on, whatever this one sends.
    server.close();
    let received = Buffer.alloc(0);
    let trusted = false;
    let done = false;
    socket.on("error", () => socket.destroy());
    socket.on("data", (chunk: Buffer) => {
      if (done) return;
      received = Buffer.concat([received, chunk]);
      chunk.fill(0);
      if (!trusted) {
        if (received.length < TOKEN_LENGTH) return;
        if (!timingSafeEqual(received.subarray(0, TOKEN_LENGTH), Buffer.from(token))) return void socket.destroy();
        trusted = true;
      }
      if ("give" in use) {
        done = true;
        const bytes = use.give.copyBytes();
        socket.end(frame(sealBytes(key, "give", bytes)));
        bytes.fill(0);
        return;
      }
      const body = received.subarray(TOKEN_LENGTH);
      if (body.length < 4) return;
      const length = body.readUInt32BE(0);
      if (length > MAX_FRAME) return void socket.destroy();
      if (body.length < 4 + length) return;
      done = true;
      const bytes = openBytes(key, "take", body.subarray(4, 4 + length));
      if (bytes === null) return void socket.destroy();
      const value = SecretBuffer.adopt(bytes);
      storing = use
        .take(value)
        .then(
          () => void socket.end("ok"),
          () => void socket.destroy(),
        )
        .finally(() => value.dispose());
    });
  });
  const close = (): Promise<void> => {
    clearTimeout(timer);
    client?.destroy();
    server.close();
    key.fill(0);
    rmSync(folder, { recursive: true, force: true });
    return storing;
  };
  const timer = setTimeout(() => void close(), timeoutMs);
  try {
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(path, resolve);
    });
  } catch (error) {
    await close();
    throw error;
  }
  return { address: { path, token, key: keyText }, close };
}
