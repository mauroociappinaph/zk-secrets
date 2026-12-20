import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, test } from "node:test";
import tls from "node:tls";
import { connectionUrl, defaultConnect, type DbConnectOptions } from "../src/sources/db-credential.ts";

/** Real TLS handshakes with the actual pg and mysql2 drivers against in-process fake servers. */

const hasOpenssl = spawnSync("openssl", ["version"], { encoding: "utf8" }).status === 0;
const SKIP = hasOpenssl ? false : "openssl CLI is not available, so no test certificates can be generated";
const TIMEOUT = 20_000;

interface Pki {
  dir: string;
  ca: string;
  good: { key: string; cert: string };
  wrong: { key: string; cert: string };
  /** SAN IP:127.0.0.1 only. */
  ip: { key: string; cert: string };
}

function openssl(dir: string, ...args: string[]): void {
  const res = spawnSync("openssl", args, { cwd: dir, encoding: "utf8" });
  if (res.status !== 0) throw new Error(`openssl ${args[0]} failed: ${res.stderr}`);
}

/** A throwaway CA and two leaf certificates (SAN localhost, SAN wrong.example), in a temp directory. */
function makePki(): Pki {
  const dir = mkdtempSync(join(tmpdir(), "zks-tls-"));
  openssl(dir, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=zks-test-ca",
    "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign");
  const leaf = (name: string, san: string, type = "DNS"): { key: string; cert: string } => {
    writeFileSync(join(dir, `${name}.ext`), `subjectAltName=${type}:${san}\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n`);
    openssl(dir, "req", "-newkey", "rsa:2048", "-nodes", "-keyout", `${name}.key`, "-out", `${name}.csr`, "-subj", `/CN=${san}`);
    openssl(dir, "x509", "-req", "-in", `${name}.csr`, "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", `${name}.pem`, "-days", "2", "-extfile", `${name}.ext`);
    return { key: readFileSync(join(dir, `${name}.key`), "utf8"), cert: readFileSync(join(dir, `${name}.pem`), "utf8") };
  };
  return { dir, ca: readFileSync(join(dir, "ca.pem"), "utf8"), good: leaf("good", "localhost"), wrong: leaf("wrong", "wrong.example"), ip: leaf("ip", "127.0.0.1", "IP") };
}

interface FakeServer {
  port: number;
  /** true when the TLS handshake completed on the server side, false when the client aborted it. */
  outcome: Promise<boolean>;
  close(): Promise<void>;
}

/** Listens on 127.0.0.1; `protocol` speaks the plain-text part, then calls `upgrade` to switch to TLS. */
async function fakeServer(creds: { key: string; cert: string }, protocol: (socket: net.Socket, upgrade: () => void) => void, afterSecure?: (secure: tls.TLSSocket) => void): Promise<FakeServer> {
  const sockets = new Set<net.Socket>();
  let settle!: (secure: boolean) => void;
  const outcome = new Promise<boolean>((resolve) => (settle = resolve));
  const server = net.createServer((socket) => {
    sockets.add(socket);
    socket.on("error", () => undefined);
    socket.on("close", () => sockets.delete(socket));
    protocol(socket, () => {
      const secure = new tls.TLSSocket(socket, { isServer: true, key: creds.key, cert: creds.cert });
      sockets.add(secure);
      secure.on("secure", () => {
        settle(true);
        // No protocol stage is implemented unless asked: end the connection once the handshake completed.
        if (afterSecure) afterSecure(secure);
        else setImmediate(() => secure.destroy());
      });
      secure.on("error", () => settle(false));
      secure.on("close", () => settle(false));
    });
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  return {
    port: (server.address() as net.AddressInfo).port,
    outcome,
    close: () =>
      new Promise<void>((resolve) => {
        for (const socket of sockets) socket.destroy();
        server.close(() => resolve());
      }),
  };
}

/** PostgreSQL: the 8-byte SSLRequest is answered with "S", then TLS. */
function postgresProtocol(socket: net.Socket, upgrade: () => void): void {
  socket.once("data", (chunk) => {
    // length 8, request code 80877103
    if (![0, 0, 0, 8, 4, 210, 22, 47].every((b, i) => chunk[i] === b)) return socket.destroy();
    socket.write("S", () => upgrade());
  });
}

/** A minimal Protocol::HandshakeV10 packet advertising CLIENT_SSL. */
function mysqlHandshake(): Buffer {
  const CLIENT_PROTOCOL_41 = 0x200;
  const CLIENT_SSL = 0x800;
  const CLIENT_SECURE_CONNECTION = 0x8000;
  const CLIENT_PLUGIN_AUTH = 0x80000;
  const caps = CLIENT_PROTOCOL_41 | CLIENT_SSL | CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH;
  const lower = Buffer.alloc(2);
  lower.writeUInt16LE(caps & 0xffff);
  const upper = Buffer.alloc(2);
  upper.writeUInt16LE(caps >>> 16);
  const threadId = Buffer.alloc(4);
  threadId.writeUInt32LE(1);
  const payload = Buffer.concat([
    Buffer.from([0x0a]),
    Buffer.from("8.0.0-zks-fake\0"),
    threadId,
    Buffer.from("abcdefgh"),
    Buffer.from([0]),
    lower,
    Buffer.from([0x2d]),
    Buffer.from([0x02, 0x00]),
    upper,
    Buffer.from([21]),
    Buffer.alloc(10),
    Buffer.from("ijklmnopqrst\0"),
    Buffer.from("mysql_native_password\0"),
  ]);
  const header = Buffer.alloc(4);
  header.writeUIntLE(payload.length, 0, 3);
  header[3] = 0;
  return Buffer.concat([header, payload]);
}

/** MySQL: handshake, then the client's SSLRequest packet (4-byte header + 32-byte payload), then TLS. */
function mysqlProtocol(socket: net.Socket, upgrade: () => void): void {
  socket.write(mysqlHandshake());
  let received = Buffer.alloc(0);
  const onData = (chunk: Buffer) => {
    received = Buffer.concat([received, chunk]);
    if (received.length < 36) return;
    socket.off("data", onData);
    socket.pause();
    // mysql2 sends the TLS ClientHello right behind the SSLRequest: hand the extra bytes back.
    if (received.length > 36) socket.unshift(received.subarray(36));
    upgrade();
  };
  socket.on("data", onData);
}

/** Accepts any login: an OK packet answers the client's handshake response (sequence 3). */
const mysqlAccept = (secure: tls.TLSSocket): void => {
  secure.once("data", () => secure.write(Buffer.from([7, 0, 0, 3, 0, 0, 0, 2, 0, 0, 0])));
};

const connectOptions = (engine: "postgres" | "mysql", port: number, ca?: string): DbConnectOptions => ({
  engine,
  host: "localhost",
  port,
  database: "app",
  user: "admin",
  password: "pw",
  tls: "require",
  ...(ca ? { ca } : {}),
});

const message = (error: unknown): string => `${(error as { code?: string })?.code ?? ""} ${(error as Error)?.message ?? ""}`;
const hostMismatch = (error: unknown): boolean => /ERR_TLS_CERT_ALTNAME_INVALID|Hostname\/IP does not match/i.test(message(error));
const untrustedIssuer = (error: unknown): boolean => /UNABLE_TO_VERIFY|SELF_SIGNED|self.signed|unable to verify/i.test(message(error));

/** What mysql2 does with a delivered URL, with the test CA added (the client's own trust config). */
async function connectWithUrl(url: string, ca: string): Promise<unknown> {
  const { ConnectionConfig } = createRequire(import.meta.url)("mysql2") as { ConnectionConfig: { parseUrl(url: string): { ssl?: Record<string, unknown> } } };
  const options = ConnectionConfig.parseUrl(url);
  const mysql = await import("mysql2/promise");
  return mysql.createConnection({ ...options, ssl: { ...options.ssl, ca }, connectTimeout: 10_000 } as never).then(
    (c) => c,
    (error: unknown) => error,
  );
}

describe("S3: TLS handshakes with the real drivers", { skip: SKIP }, () => {
  let pki: Pki;
  before(() => {
    pki = makePki();
  });
  after(() => {
    if (pki) rmSync(pki.dir, { recursive: true, force: true });
  });

  for (const engine of ["postgres", "mysql"] as const) {
    const protocol = engine === "postgres" ? postgresProtocol : mysqlProtocol;

    test(`${engine}: a certificate for another host name is refused`, { timeout: TIMEOUT }, async () => {
      const server = await fakeServer(pki.wrong, protocol);
      try {
        await assert.rejects(defaultConnect(connectOptions(engine, server.port, pki.ca)), (error: unknown) => {
          assert.ok(hostMismatch(error), `expected a host-name mismatch, got: ${message(error)}`);
          return true;
        });
        assert.equal(await server.outcome, false, "the server never completed a secure connection");
      } finally {
        await server.close();
      }
    });

    test(`${engine}: a certificate for the host name passes the TLS stage`, { timeout: TIMEOUT }, async () => {
      const server = await fakeServer(pki.good, protocol);
      try {
        const attempt = defaultConnect(connectOptions(engine, server.port, pki.ca)).then(
          () => undefined,
          (error: unknown) => error,
        );
        assert.equal(await server.outcome, true, "the server completed the secure handshake");
        const error = await attempt;
        // The fake server speaks no more protocol, so the connection ends, but not on TLS verification.
        assert.ok(error === undefined || (!hostMismatch(error) && !untrustedIssuer(error)), `unexpected TLS failure: ${message(error)}`);
      } finally {
        await server.close();
      }
    });

    test(`${engine}: without the CA the private issuer is refused`, { timeout: TIMEOUT }, async () => {
      const server = await fakeServer(pki.good, protocol);
      try {
        await assert.rejects(defaultConnect(connectOptions(engine, server.port)), (error: unknown) => {
          assert.ok(untrustedIssuer(error), `expected an untrusted-issuer error, got: ${message(error)}`);
          return true;
        });
        assert.equal(await server.outcome, false);
      } finally {
        await server.close();
      }
    });
  }

  test("mysql: an IP host is verified against the certificate's IP SAN", { timeout: TIMEOUT }, async () => {
    const accepted = await fakeServer(pki.ip, mysqlProtocol, mysqlAccept);
    try {
      const client = await defaultConnect({ ...connectOptions("mysql", accepted.port, pki.ca), host: "127.0.0.1" });
      await client.end();
      assert.equal(await accepted.outcome, true);
    } finally {
      await accepted.close();
    }
    // A certificate that names only DNS:localhost does not vouch for the address 127.0.0.1.
    const refused = await fakeServer(pki.good, mysqlProtocol, mysqlAccept);
    try {
      await assert.rejects(defaultConnect({ ...connectOptions("mysql", refused.port, pki.ca), host: "127.0.0.1" }), (error: unknown) => {
        assert.ok(hostMismatch(error), `expected a host-name mismatch, got: ${message(error)}`);
        assert.ok(!/BEGIN|MII/.test(message(error)), "no certificate contents");
        return true;
      });
    } finally {
      await refused.close();
    }
  });

  const recipe = { ssl: '{"rejectUnauthorized":true,"verifyIdentity":true}' };

  test("B2: the documented mysql2 URL refuses a certificate for another host name", { timeout: TIMEOUT }, async () => {
    const server = await fakeServer(pki.wrong, mysqlProtocol);
    try {
      const result = await connectWithUrl(connectionUrl("mysql", "localhost", server.port, "app", "u", "p", "require", recipe), pki.ca);
      assert.ok(result instanceof Error, "the connection is refused");
      assert.ok(hostMismatch(result), `expected a host-name mismatch, got: ${message(result)}`);
      assert.equal(await server.outcome, false);
    } finally {
      await server.close();
    }
  });

  test("B2: the documented mysql2 URL completes the handshake for the matching certificate", { timeout: TIMEOUT }, async () => {
    const server = await fakeServer(pki.good, mysqlProtocol);
    try {
      const result = await connectWithUrl(connectionUrl("mysql", "localhost", server.port, "app", "u", "p", "require", recipe), pki.ca);
      assert.equal(await server.outcome, true);
      assert.ok(result instanceof Error && !hostMismatch(result) && !untrustedIssuer(result), `unexpected: ${message(result)}`);
    } finally {
      await server.close();
    }
  });
});

test("S6: mysql2 parses the documented urlParams URL into TLS options", () => {
  const { ConnectionConfig } = createRequire(import.meta.url)("mysql2") as {
    ConnectionConfig: { new (options: unknown): { ssl: { rejectUnauthorized?: boolean } | false }; parseUrl(url: string): unknown };
  };
  const url = connectionUrl("mysql", "db.example.com", 3306, "app", "u", "p", "require", { ssl: '{"rejectUnauthorized":true,"verifyIdentity":true}' });
  assert.equal(url, "mysql://u:p@db.example.com:3306/app?ssl=%7B%22rejectUnauthorized%22%3Atrue%2C%22verifyIdentity%22%3Atrue%7D");
  const config = new ConnectionConfig(ConnectionConfig.parseUrl(url));
  assert.ok(config.ssl && typeof config.ssl === "object", "ssl is an options object");
  assert.equal(config.ssl.rejectUnauthorized, true);
  assert.equal((config.ssl as { verifyIdentity?: boolean }).verifyIdentity, true);
  // The default ssl-mode parameter is the one Node clients ignore.
  const ignored = new ConnectionConfig(ConnectionConfig.parseUrl(connectionUrl("mysql", "db.example.com", 3306, "app", "u", "p", "require")));
  assert.equal(ignored.ssl, false);
});
