import { posix } from "node:path";
import { ZKS_KEYCHAIN_SERVICE } from "../platform/keychain.ts";
import type { CpanelTarget } from "../policy/types.ts";
import { isCpanelOrigin, isCpanelUser } from "../policy/validate.ts";
import { dotenvLine, upsertDotenv } from "./dotenv.ts";
import { SinkError, type Sink } from "./types.ts";

/** Same timeout as the other HTTP sinks (src/sinks/http.ts). */
const REQUEST_TIMEOUT_MS = 30_000;
const CHARSET = "UTF-8";

/**
 * Keychain account (service "zks") of the API token for one cPanel account:
 * `cpanel_<user>_<host>` or `cpanel_<user>_<host>_<port>`. Injective because a validated user and
 * host never contain `_`, and only `[A-Za-z0-9_.-]` is used, as `keychainRef` requires.
 */
export function cpanelTokenAccount(origin: string, user: string): string {
  return `cpanel_${user}_${origin.slice("https://".length).replace(":", "_")}`;
}

/**
 * The `https://host[:port]` a cPanel token account encodes, or null when the account is not one
 * `cpanelTokenAccount` builds from a valid policy origin and user.
 */
export function cpanelTokenOrigin(account: string): string | null {
  const [prefix, user, host, port, ...rest] = account.split("_");
  if (prefix !== "cpanel" || user === undefined || host === undefined || rest.length > 0 || !isCpanelUser(user)) return null;
  const origin = `https://${host}${port === undefined ? "" : `:${port}`}`;
  return isCpanelOrigin(origin) && cpanelTokenAccount(origin, user) === account ? origin : null;
}

interface CpanelResponse {
  status: number;
  ok: boolean;
  /** Parsed JSON body; the raw bytes are zeroed before this returns. */
  body: unknown;
}

/** One UAPI request: redirects are refused and network errors carry no details. */
async function request(fetchFn: typeof fetch, url: string, init: RequestInit): Promise<CpanelResponse> {
  let response: Response;
  let raw: Buffer;
  try {
    response = await fetchFn(url, { ...init, redirect: "error", signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
    raw = Buffer.from(await response.arrayBuffer());
  } catch {
    throw new SinkError("cpanel_unreachable", "cPanel API request failed");
  }
  let body: unknown = null;
  try {
    body = raw.length > 0 ? JSON.parse(raw.toString("utf8")) : null;
  } catch {
    body = null;
  } finally {
    raw.fill(0);
  }
  return { status: response.status, ok: response.ok, body };
}

type UapiResult = { status?: unknown; data?: { content?: unknown } | null };

/**
 * The UAPI result of an answer. The API reference documents it inside `result`; HTTP clients of
 * `/execute` report it at the top level. An answer with a `result` key is read only there (a
 * `result` that is not an object is no result); one without it is read at the top level.
 */
function result(body: unknown): UapiResult | null {
  if (typeof body !== "object" || body === null) return null;
  if (!Object.hasOwn(body, "result")) return body as UapiResult;
  const wrapped = (body as { result: unknown }).result;
  return typeof wrapped === "object" && wrapped !== null ? (wrapped as UapiResult) : null;
}

/**
 * Upserts `NAME="value"` in an existing .env file of a cPanel account through UAPI Fileman: the
 * file is read, updated with the dotenv sink's rules and saved with a POST form body. A failed
 * read writes nothing; zks never creates the file.
 */
export const cpanelSink: Sink = {
  async apply(op, value, ctx) {
    const target = op.target as CpanelTarget;
    const account = cpanelTokenAccount(target.origin, target.user);
    const token = await ctx.keychain.get(ZKS_KEYCHAIN_SERVICE, account);
    if (!token || token.length === 0) {
      token?.dispose();
      throw new SinkError(
        "missing_token",
        `no cPanel token in the Keychain item zks/${account}; capture it with \`zks capture read ... --store zks/${account} --origin ${target.origin}\``,
      );
    }
    try {
      const headers = { authorization: `cpanel ${target.user}:${token.reveal()}`, "user-agent": "zks" };
      const location = { dir: posix.dirname(target.path), file: posix.basename(target.path) };

      const query = new URLSearchParams({ ...location, from_charset: CHARSET, to_charset: CHARSET });
      const read = await request(ctx.fetch, `${target.origin}/execute/Fileman/get_file_content?${query}`, { method: "GET", headers });
      const content = result(read.body)?.data?.content;
      if (!read.ok || result(read.body)?.status !== 1 || typeof content !== "string") {
        throw new SinkError(
          "cpanel_read_failed",
          `cannot read ${target.path} at ${target.origin}; create the file (empty) in cPanel File Manager and check the token, then apply again`,
          read.status,
        );
      }

      const form = new URLSearchParams({
        ...location,
        content: upsertDotenv(content, op.name, dotenvLine(op.name, value.reveal())),
        from_charset: CHARSET,
        to_charset: CHARSET,
        fallback: "0",
      });
      const written = await request(ctx.fetch, `${target.origin}/execute/Fileman/save_file_content`, {
        method: "POST",
        headers: { ...headers, "content-type": "application/x-www-form-urlencoded" },
        body: form.toString(),
      });
      if (!written.ok || result(written.body)?.status !== 1) throw new SinkError("cpanel_failed", `cPanel HTTP ${written.status}`, written.status);
    } finally {
      token.dispose();
    }
    return {};
  },
};
