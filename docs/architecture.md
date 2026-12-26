# zks architecture

zks splits the work between an **untrusted planner** (the AI agent, which only edits names, targets and sources, and drives the non-secret browser steps) and a **trusted executor** (the installed `zks` binary, which resolves values and writes them after a human approves the write or has trusted its destination, and runs its own ego-browser script for the secret step of a web capture). The agent's view is metadata only.

## Components

```text
 ┌──────────────────────────── agent context (untrusted) ─────────────────────────────┐
 │  AI agent ──edits──▶ zks.policy.json (names, targets, sources; no secret values)    │
 │      │                                                                             │
 │      └──runs── ~/.local/bin/zks <cmd> ──▶ JSON metadata on stdout (scrubbed)        │
 └──────┼─────────────────────────────────────────────────────────────────────────────┘
        ▼
 ┌──────────────────────── zks process (trusted, read-only install) ───────────────────┐
 │  launcher: ulimit -c 0, env -i (HOME USER LOGNAME LANG PATH=SAFE_PATH label)       │
 │  cli.ts ── empties process.env again, then loads main.ts                            │
 │  run.ts ── parseArgs (rejects --value/--secret/--token/--password, -x, extra args)  │
 │    ├─ policy/validate.ts   untrusted JSON → Policy, every issue listed               │
 │    ├─ gate/dialog.ts       osascript approval + hidden prompt (human only)           │
 │    ├─ policy/trust.ts      trusted destinations and commands, HMAC-signed trust.json │
 │    ├─ sources/resolve.ts   op │ keychain │ prompt │ generate │ dotenv │ literal       │
 │                            public-key │ template (derived, one resolver per apply)    │
 │    ├─ secret/*             SecretBuffer (never rendered) + Redactor (scrub output)   │
 │    ├─ sinks/*              vercel │ aws-ssm │ aws-sm │ github │ railway │ supabase   │
 │    ├─ services/deploy-service.ts  zks deploy (git, Vercel CLI, sinks/vercel-deploy.ts API)│
 │    ├─ audit/store.ts       SQLite append-only, SHA-256 hash chain                    │
 │    ├─ audit/mirror.ts      HMAC-signed push to Apps Script (optional)                │
 │    ├─ capture/script.ts    builds the ego-browser script, parses its one marker line │
 │    ├─ capture/run.ts       pipes the script to `ego-browser nodejs` (absolute path)  │
 │    ├─ vault/*              protected Keychain items: key handoff, AES-GCM, sockets   │
 │    └─ platform/*           exec (no shell, fixed env), keychain, integrity, paths,   │
 │                            tools (tools.json: ego-browser, gh, op paths + sha256)   │
 └──────┬──────────────┬───────────────┬──────────────────┬───────────────────────────┘
        ▼              ▼               ▼                  ▼
  1Password CLI   macOS Keychain   Provider APIs        ~/.local/state/zks/audit.db
  (op read)       (service "zks"   (GitHub REST with    └─▶ Google Sheet (mirror)
                   = tokens)        `gh auth token`),
                                    AWS SDK
```

Files on disk:

| Path | Content | Mode |
|---|---|---|
| `~/.local/libexec/zks/<version>/` | `dist/`, `bin/`, `package.json`, production `node_modules`, `tools.json` (paths and binary sha256 pins of `ego-browser`, `gh`, `op` resolved at install time, `null` when missing; covered by the integrity digest) | read-only (`a-w`) |
| `~/.local/bin/zks` | launcher: `ulimit -c 0`, then `/usr/bin/env -i HOME=… USER=… LOGNAME=… LANG=en_US.UTF-8 PATH=<SAFE_PATH> ZKS_AGENT_LABEL=… <node> <install>/dist/cli.js "$@"`; node's real path and your home are fixed at install time. With Apple's command line tools it is a signed program that does the same and checks the app first (see [Vault](#vault)) | `555` |
| `~/.config/zks/integrity.json` | `{version, root, digest, files}` of the install | `600` in `700` dir |
| `~/.config/zks/config.json` | Sheets webhook URL; `capture.profileId` (ego-browser profile for `capture --isolated`) | `600` |
| `~/.config/zks/trust.json` | trusted destination and remembered command keys with `addedAt`/`addedBy`, for a destination the approved `values` (name and SHA-256 digest of the specification, never of a secret), and, for a timed trust, `expiresAt`, HMAC-SHA256 `mac` | `600` in `700` dir |
| `~/.local/state/zks/audit.db` | audit log | owner only (umask `077`) |
| `~/.local/state/zks/deploy-<hash>.lock` | empty file whose SQLite lock allows one `zks deploy` per folder; the system releases it when the process ends | owner only (umask `077`) |
| Keychain service `zks` | `vercel`, `railway`, `supabase`, `sheets-hmac` tokens; one cPanel API token per cPanel account (`cpanel_<user>_<host>[_<port>]`) (stored by `zks capture` or `zks auth set`); `audit-head` anchor (`<count>:<hash>`); `trust-hmac` key that signs `trust.json`; `vault-key`, the key of the vault | Keychain ACL; `vault-key` only for the launcher that made it |
| Other Keychain services | items `zks capture` stored (`<service>/<account>`), for policies' `keychain` sources or local tools | Keychain ACL |

## Trust boundaries

| Boundary | Crosses it | Never crosses it |
|---|---|---|
| Agent ↔ zks | argv (commands, names, target keys, policy path), stdout JSON metadata | secret values, provider tokens |
| zks ↔ human | approval dialog text (name → real destination, secret/plain, source description with the absolute dotenv path, target key, `[NEW place]` or `[NEW value for this place]`; printable ASCII only) and its answer (Deny / Approve this time / Remember... with its list of times); hidden prompt input | values echoed back on screen |
| zks ↔ sources | `op read` stdout, `security` stdout, dotenv file bytes | argv carrying a value |
| zks ↔ providers | HTTPS body with the value (GitHub secrets as a libsodium sealed box; cPanel: the whole updated `.env` file in a POST form body, after reading the whole file into memory); token in an HTTP header; `gh auth token` stdout (the GitHub token) | values in URLs, argv or env |
| zks ↔ Vercel CLI (`zks deploy`) | `pull` and `deploy`: the token in the credentials file of a private `--global-config` folder, removed as soon as the command ends; `build`: the variables of `deploy.variables` in its environment and an empty folder | the token to `build` (it runs project code); the variables to `pull` or `deploy`; either in argv; the token in any environment |
| zks ↔ audit | metadata only | values or hashes of values |
| zks ↔ ego-browser | the capture script on stdin (space id, page label, selectors, origin, Keychain service/account, all JSON-encoded); one `ZKS_RESULT` line back with `ok`, `length` or an error code | values: the script moves them page → `security -i` (stdin, hex) or `security find-generic-password` stdout → one main-frame `page.evaluate` that sets a password input, inside the ego runtime. For a protected item zks serves or takes the value itself, encrypted, over a one-use unix socket |
| zks ↔ isolated ego profile (`--isolated`) | the same script, plus `{profileId, url, name}`; zks creates the space `zks-capture-<hex>` in the configured non-default profile and finishes it with `keep: []`, except a `capture login` left pending (2FA/captcha), which keeps its page open and reports the space name so the human can finish there | the agent's session: the agent never drives that space |
| agent ↔ ego-browser | the non-secret steps: navigation, forms, token names, expiry, scope, one-time e-mail verification codes (typed with normal ego actions) | pages while they show a secret or after a fill (the skill forbids snapshot, screenshot or evaluate then; zks clicks the reveal itself) |

The policy file is written by the agent and is **not trusted**: it is validated field by field, and the human approval dialog is the gate that decides whether anything is written.

## Apply data flow

0. The launcher starts node with an empty environment plus `HOME`, `USER`, `LOGNAME`, `LANG`, `PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin` and `ZKS_AGENT_LABEL`. `cli.ts` empties `process.env` again (keeping only those five keys, with `HOME` from `os.userInfo()`) before it loads the rest of zks or the AWS SDK. Child processes get exactly the same five keys.
1. `zks apply` parses argv; secret-carrying flags, short options, options `apply` does not use and extra arguments are rejected (exit 2, the argument is not echoed).
2. Reads `zks.policy.json`, validates it (exit 2 with every issue), expands variables × targets, filtered by `--only` and `--target`. More than 20 writes are refused with `too_many_operations` (exit 2) before any dialog or audit.
3. Loads `~/.config/zks/trust.json` and checks its HMAC with the Keychain key `zks`/`trust-hmac`; an unparsable or badly signed file counts as empty and the output says `trust: "invalid"`. Each write gets a destination key (`github:<owner>`, `vercel:team:<teamId>` or `vercel:personal`, `aws:<profile>:<role>:<region>`, `railway:<project>`, `supabase:<ref>`) and a digest of its value: the name, `sensitive`, literal or source of the variable and of every variable it derives from. The dialog text is built; a line over 420 characters or a text over 6000 is refused with `dialog_too_long` (exit 2) before any dialog or audit.
4. Opens the audit store.
5. Every write covered by an active entry with its destination key and its digest: no dialog, records get `approval: "trusted"`. Otherwise one macOS dialog lists every write: `- NAME -> <destination> [secret|plain; source] (target <key>)`, ending with `[NEW place]` when its key is not trusted and `[NEW value for this place]` when only its value is not, for example `aws-ssm us-east-1 /app/prod/NAME role arn:… kms alias/app`. Every character outside printable ASCII is shown as `?`. Buttons: **Deny** (default and cancel), **Approve this time**, **Remember...**; it times out after 180 s. "Remember..." opens a second list (15 minutes, 1 hour, 8 hours, always; also 180 s, anything but a choice denies) and adds one entry per place, with the new values, to `trust.json` (re-signed, with `expiresAt` unless always) before writing. Every change of `trust.json` (remember, remove, restore) reads it again under an exclusive lock (`~/.local/state/zks/trust.lock`, at most 5 s of waiting) and replaces it atomically. An entry past its `expiresAt` counts as not trusted.
6. Not approved (deny, timeout, no GUI): appends a `denied` record per operation, stores the audit anchor, syncs the mirror, exits 3. Nothing is resolved or written.
7. Approved or trusted: for each variable, resolves the value once into a `SecretBuffer`; sensitive values are registered with the `Redactor`. A dotenv file is read at the real path that was checked to be inside the project.
8. For each target of that variable, the sink writes the value in an HTTPS body using the provider credential (Keychain token, AWS credential chain with `endpoint_url` from `~/.aws/config` ignored, or the `gh auth token` of your GitHub login sent to `api.github.com` directly; GitHub secrets are sealed with the repository public key first). Each outcome is appended to the audit log as `applied` or `failed` with the provider version or error code. If the audit append fails after a successful write, zks stops and exits 1 with `audit_failed`; the write is not reported as failed.
9. The buffer is zeroed (`dispose`); provider tokens are zeroed after each request.
10. The audit head (`<count>:<hash>`) is stored in the Keychain item `zks`/`audit-head`; `zks audit verify` and `zks doctor` check the chain against it. The mirror pushes pending records to the Sheet (failures stay pending locally).
11. stdout gets JSON results (with `approval` and, after "Remember...", `trusted` and `trustedUntil`), passed through `Redactor.scrub`; exit 0 if every write applied, else 1.

`zks plan` adds a fixed `effect` text per operation (what the human must redeploy or restart; zks triggers nothing) and an `effects` summary. `zks rotate NAME` runs steps 2-11 on the operations of one `generate` variable and its derived variables, with two differences: the dialog always opens (trust never skips it) and records carry `action: "rotate"`; other variables are refused with `not_rotatable` before anything is resolved. `zks inventory` only reads the audit store (latest applied `set`/`rotate` per provider × target × variable) and the policy; it makes no network call. `--older-than <N>d` keeps only entries last written more than N days ago, plus entries with no known write. `zks doctor --fix` only changes the modes of `~/.config/zks`, `~/.local/state/zks` (700) and their `config.json`, `trust.json`, `audit.db*` (600), through `O_NOFOLLOW` descriptors; integrity, trust content, the audit chain and the Keychain stay as they are and are listed as `notFixable` with the command to run.

## Run data flow

1. `zks run` selects the variables, resolves the executable and computes a SHA-256 over the project, the executable, the arguments in order, the folder, the search path, the injected names, the source or fixed value of each (and of every variable it is built from) and the pinned files: `[path, real path, sha256]` of the executable, `package.json` of the folder, every argument (and what follows each `=` in it) that is a regular file, and every argument that names a tool on the search path. No value is part of it. A remembered command has a second digest: the stamps of those files and one of every entry of the Git work tree (`platform/stamp.ts`: path, type, size, inode, mtime and ctime in nanoseconds, link target; `.git` excluded; at most 300,000 entries and 10 seconds, else no stamp).
2. The key `run:<command sha256>:<folder sha256>:<executable>` in `trust.json`, signed and not expired, means no dialog and `approval: "trusted"`. The first digest is compared first: the folder is stamped only when a key with it exists, or after "Remember..." is chosen. A key with one digest (before 3.6.2) is listed and removable, and matches no run. Otherwise the dialog opens; "Remember..." stores that key with an `expiresAt` 15 minutes or 1 hour later. A selection that reads the clipboard, a named file that cannot be read, or a folder without a stamp, is never remembered. The MCP server ignores remembered commands.
3. The digest is computed again after the dialog, before any source is read, and once more right before the command starts (with the folder when the run is remembered, and then with three times the time; no stamp is `folder_unchecked`, not a change). A difference is `command_changed`: nothing runs and every variable is audited `failed`.

## Deploy data flow

1. `zks deploy` finds `git` and `vercel` on `SAFE_PATH` and takes the lock of the folder.
2. Before the dialog: `git status` is empty (untracked files included), `HEAD` is in `refs/remotes/origin/<branch>`, `.vercel` is a real folder or missing and is ignored, `vercel --version` equals `deploy.cli`. Then `GET /v9/projects/{id}?rollbackInfo=true` confirms project and team, no Rolling Releases and no promotion or rollback in progress (one asked more than 3 minutes ago counts as given up, as Vercel does); `GET /v9/projects/{id}/domains/{domain}` confirms a verified production domain; and `GET /v4/aliases/{domain}` gives the live deployment (`deploymentId`; 404 or `null`: none yet). No other field of the API decides what is live. Only the `zks/vercel` token is read. Before all of this, git says where the repository keeps its data and which submodules it has (nested ones included), and the sandbox profile (`platform/sandbox.ts`) is written and tried with `/usr/bin/true`: a failure is `sandbox_unavailable`. The profile makes read-only every `.git` entry git could use, present or not: of the folder, of each one up to the top level, and of each submodule. From then on every git command of zks runs under it too, because `git status` starts the filters the Git settings name.
3. The dialog (Deny / Approve). A denial is audited and nothing else runs.
4. The variables are resolved; a sensitive one under 8 characters is refused. Leftovers of an earlier deploy are removed and `vercel pull --yes --environment=production` runs with the token.
5. `HEAD` and cleanliness are checked, then `/usr/bin/sandbox-exec -p <profile> vercel build --prod` runs without the token, with umask 022 (function files must be readable by another user). CLI commands run in their own process group: a signal or the time limit ends the whole group, and so does the end of the command. A process that left the group (`setsid`) is not reached, but keeps the sandbox: it cannot read the token folder that exists later.
6. The output is stamped (as in the run data flow) and then searched in pieces that overlap, so a value cut in two by a read is found. `static` is public: it is also searched for source maps and for private variables that `vercel pull` wrote, and its links must stay inside it. The files outside the output that the CLI uploads with it (`filePathMap` of each `.vc-config.json`, `.vercel/routes.json`) are stamped and searched too, and must be in the project. The search stops on a signal and after 5 minutes. `HEAD` and cleanliness are checked again.
7. `vercel deploy --prebuilt --prod --skip-domain --yes` runs with the token, outside the sandbox, and prints the address. It asks git about the commit; first on its `PATH` is a `git` that zks writes in a private folder and that starts the real one under the profile of the build (the same for `vercel pull`). Every stamp must be the same as before the search, else `output_changed`, or `output_unchecked` when there is none after three times the time; `GET /v13/deployments/{host}` must confirm project, target and READY. Alias and project are read again: another live version, or another request for a promotion or rollback, is `production_changed`.
8. `POST /v10/projects/{id}/promote/{deployment}`; the alias of the domain is read until it points to the new id. The answer to the POST alone is never taken as proof. An alias that names another version is `promote_failed`.
9. The health check, without the token, also when the alias gives no answer (then a good result is still `promote_failed`, live unknown). On failure, unless `lastAliasRequest` is a request of someone else that is running or succeeded, one `POST /v1/projects/{id}/rollback/{previous}` (Vercel does not promote a deployment twice), confirmed the same way. If the alias already names another version, nothing is restored. The alias is read once more after a good health check, and only that answer makes the result a success. When the project cannot be read in 5 tries, the restore is asked anyway.
10. stderr gets one line when each step starts and one per minute. `.vercel/output` and the pulled variables are removed, then one audit record and one JSON result.

## Capture data flow

1. The agent opens the provider or site page in one ego-browser TaskSpace and does every non-secret step (log in with the user's session, fill the token name and expiry). It stops before the click that reveals a value.
2. `zks capture read|fill` validates every option (space id, page label, selectors as printable ASCII up to 300 characters, `SERVICE/ACCOUNT`, `--origin` as an https or loopback origin, mandatory for `fill`). Service `zks` (any case) is limited to `read` of `vercel`, `railway`, `supabase`, `netlify` and `sheets-hmac` from their pinned origin, and of a well-formed cPanel token account `cpanel_<user>_<host>[_<port>]` only from the `https://<host>[:<port>]` its name encodes (`cpanelTokenOrigin`, the inverse of `cpanelTokenAccount`, with the policy's origin and user rules). Errors exit 2 without echoing a value.
3. zks resolves `ego-browser` from `tools.json` (a development checkout looks on SAFE_PATH only); missing → `browser_failed`.
4. `read`, `fill --generate` and `fill --generate-password` over an existing Keychain item ask "Replace the Keychain item <service>/<account>?" with the origin; denial exits 3 and runs nothing. `fill --from` needs the item to exist (`not_found`); it runs without a dialog only when `--origin` equals the origin of the item's latest applied `capture-read` or `capture-generate` audit record (`AuditStore.lastCaptureOrigin`). Otherwise it asks "Fill <service>/<account> into <origin>? It was captured from <origin or unknown>."; denial exits 3, is audited `denied` and runs nothing.
5. `fill --generate`: zks generates base64url random bytes and stores them with `security -i` before the browser step. `fill --generate-password` does the same with a password from the policy `password` generator (`generatePassword` in `src/sources/resolve.ts`), with symbols only from the non-secret `--symbols` set.
6. zks builds the script (inputs only through `JSON.stringify`) and runs `ego-browser nodejs` with it on stdin, a fixed environment and a 60 s timeout. Inside ego, the script resumes the TaskSpace and page, checks `new URL(page.url()).origin` against `--origin`, then:
   - `read`: clicks `--click`, waits up to 15 s for `--selector` to match one element with a value, checks the origin again, takes the value and blanks the element in one `page.evaluate`, stores it with `security -i` (`add-generic-password -U … -X <hex>` on stdin) and navigates the page to `about:blank`. Once the click was attempted, `about:blank` runs in a `finally`, so every failure path leaves the page too;
   - `fill`: waits for `--selector`, reads the item with `security find-generic-password -w` (stdout kept in memory, zeroed), then runs one `page.evaluate` in the main frame with the value as its argument: it checks `document.location.origin === --origin` (else `origin_mismatch`), requires exactly one match that is an `HTMLInputElement` with `type === "password"` (else `not_password_field`), sets it with the native `HTMLInputElement.prototype` value setter and dispatches bubbling `input` and `change` events. It never calls `page.fill`, which could reach cross-origin iframes.
7. The script prints one line, `ZKS_RESULT {"ok":true,"length":N}` or `{"ok":false,"code":"origin_mismatch|not_found|not_password_field|keychain_failed|browser_failed"}`; any thrown error becomes `browser_failed` without its message. ego prints it on stderr; zks reads exactly one marker line from stdout and stderr, zeroes both and relays nothing else.
8. `--isolated` (instead of `--space`/`--page`, with mandatory `--url` on `--origin`): zks reads `capture.profileId` from `config.json` (unset or invalid → `isolated_profile_unset`, before any dialog or Keychain write) and embeds `isolated: {profileId, url, name: "zks-capture-<16 hex>"}` in the script. Inside ego the script calls `profiles()`: the id must be listed (`isolated_profile_missing`) with `isDefault === false` (`isolated_profile_not_isolated`); then `taskSpace(name, { profileId })`, `task.page("zks")`, `page.goto(url)`; a page that is not on `--origin` after landing is `login_required`. Then step 6 runs on that page, and `task.finish({ keep: [] })` runs in a `finally` (`keep: [page]` only for a pending `capture login`). A refused isolated `fill --generate` removes the item zks created for it in step 5. Output adds `isolated: true`.
9. zks appends an audit record (`provider: "keychain"`, `action: "capture"`, `target: "<service>/<account>"`, `environment: <origin>`, `sourceKind: capture-read|capture-generate|capture-from`), stores the audit anchor, pushes pending records to the Sheets mirror (best effort, like `apply`) and prints `{ok, command, mode, store, origin, length, auditId, mirror}`.

## Vault

`zks vault` keeps the Keychain items it protects unreadable for other programs of the same user. It is off until `zks vault on`.

**Value.** The item keeps its service and account. Its value is `zks1:` + base64(iv 12 | tag 16 | ciphertext), AES-256-GCM with `service/account` as additional data, so a value copied to another item does not open. `createVault` (`src/vault/vault.ts`) wraps the one `Keychain` of the process, so every reader and writer works unchanged: `get` opens a protected value, `set` keeps the state of the item, and with the vault on a new item is protected. `security` gets the encrypted text as an argument, because `security -i` cuts a line over 4,096 bytes; a plain value never travels there.

**Key.** 32 random bytes in `zks`/`vault-key`, made by the launcher with `SecItemAdd`. macOS gives them without a dialog only to that exact build. No other part of zks reads, writes or deletes the item.

**Start of a command.**

1. `launcher/main.swift` (hardened runtime, ad hoc signature, no core files) opens a pipe and starts a helper, the same program with a hidden action, through a child in between that ends at once, so no process is left for Node to collect. That child checks that what runs is this same build, in case the file was replaced.
2. The helper serves only the launcher that made it. The system gives each process a version that changes with every program it runs; the parent must be a launcher of this build **and** have had that same version when it made the helper. So a program that starts the helper itself, or starts it and then becomes the launcher, gets nothing.
3. Once the helper is ready, the launcher becomes Node with `posix_spawn` and `POSIX_SPAWN_SETEXEC`: same process, input, output, signals and exit code. It gives macOS a launch constraint with the code signature of that Node (what `Process.launchRequirement` sends, macOS 14.4), so **macOS itself ends any other program there before its first instruction**: `Killed: 9`, exit 137. Node is a copy inside the app signed again with the hardened runtime and only the JIT entitlements, so a debugger of the same user is refused; `--disable-sigusr1` keeps a signal from opening its inspector. It runs `launcher/loader.mjs`, compiled into the launcher, which waits on the pipe.
4. Meanwhile the helper reads every file of the app once, hashes those bytes and compares them with the digest compiled in (`digestTree` without `bin/node`), and reads the key with user interaction off. Then it waits until the process it serves runs another program. The first one must have the code signature of that Node, also compiled in, or the helper ends; macOS ends a process whose memory does not match its signature, so the file of Node needs no hash. Only then it writes the state, the key and the files to the pipe, and ends. A link, a new, missing or changed file, is `install_modified` (exit 1). A check that could not be made (over 30 s, no resources, a helper that ended) is `start_failed` (exit 1). In both nothing runs and no key is sent.
5. The loader reads the pipe to the end and closes it before any module of zks runs. It then finds and loads every module among those files, by its own rules and never on disk: a changed `package.json`, or the optional package `mysql2` asks for and Node would look for in every folder above, has no effect. It hands the state and the key to `src/vault/handoff.ts`. zks reads `tools.json` and `package.json` from there too; only `zks doctor` looks at the disk, to compare it.

`launcher/build.sh` proves the constraint at install time: a launcher built for another signature must be ended by macOS, or `install.sh` installs the shell launcher and says why. Over an install that already has the protected launcher it stops instead and leaves it working: the old app waits next to the new one until the new launcher is in place. If a macOS stops accepting the constraint later, zks still runs but gets no key: `broken`, or `unsupported` when there is no key yet, with the reason in `zks vault status`.

The states are `on`, `off` (no key), `locked` (macOS refuses it), `broken` (it could not be read for another reason) and `unsupported` (the shell launcher). Only `locked` is helped by `vault unlock`.

`vault on` and `vault unlock` start the launcher again with an internal action, because the item belongs to it. `unlock` is the only one that lets macOS ask.

**Captures.** For a protected item the browser script calls no `security`. zks opens a unix socket in a new `0700` folder, for one connection and one value, until the script timeout (`src/vault/socket.ts`). The script sends a random 32-byte token first; any other start closes it for good. The value is encrypted with a second random key that is only in the script, so a program that takes the place of the socket file gets nothing. A script with only plain items is byte for byte the one of 3.8.0.

**Writes.** While the vault is on, every write and every conversion holds one exclusive lock, `~/.local/state/zks/vault.lock` (the mechanism of `trust.lock`, at most 5 s, then `vault_busy`). A conversion also reads the item again right before writing it, and puts the old value back only when the item still holds what it wrote itself, so the value of a program that does not take the lock is kept (`item_changed`). A program that writes in the milliseconds between that second read and the write is still lost: the Keychain has no conditional write.

**Without the key.** Locked: plain items work, nothing is remembered, and the audit anchor is reported in `anchorError`; `audit verify` checks the chain and says that the anchor was not checked. Key deleted, or the shell launcher after the vault was on: the audit record of `vault on` (`zks`/`vault-key`) tells zks, which refuses new items (`vault_key_missing`) instead of storing them plain.

**Older versions.** Before 3.9.0 the text `zks1:...` is taken for the value. `vault on` and `vault protect` look in `ps` for a zks of another installed version and refuse while one runs (`src/platform/processes.ts`).

**Approvals.** Two records decide whether a dialog can be skipped, and both could be written by another program: `trust.json` and the audit log. With the vault on, `trust-hmac` and `audit-head` are believed only when they are protected; `vault on` protects both at once through a second zks that has the key. Protecting `trust-hmac` makes a new one; `audit-head` keeps its value. The audit record of a captured item that is protected adds to its modification time an HMAC of item, origin and time made with the key of the vault. `vault protect` and `unprotect` write a record with the origin of the last capture when the item had not changed since, so the dialogs do not say it did.

**What it does not stop.** A program that replaces the launcher of a per-user install for good (it does not get the key, but can pose as zks); the uses that ask nothing by design, `fill --from` into the recorded origin and what the human chose to remember, whose result a program that drives the browser on that website can read; an older zks run with protected items; what a human approves to send to a program or a page; deleting an item or replacing it with a plain value or an older encrypted one of the same item; someone with the login password. The build of `zks deploy` cannot start the launcher or reach the sockets: its sandbox hides both.

## Threat model

| Vector | Mitigation | Residual risk |
|---|---|---|
| argv (`ps`, shell history, agent transcript) | No flag accepts a value; `--value`/`--secret`/`--token`/`--password` are rejected; the only child process that receives a value gets it on stdin (`security -i`); `gh` is only run as `gh auth token` | `op read <ref>` puts the reference (not the value) in argv |
| Environment variables (`AWS_ENDPOINT_URL`, `HTTPS_PROXY`, `NODE_EXTRA_CA_CERTS`, `GH_HOST`, `XDG_*`, `OP_*`, `PATH`, `HOME`) | Launcher runs node through `env -i` with only `HOME`, `USER`, `LOGNAME`, `LANG`, `PATH=SAFE_PATH` (`/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin`) and the agent label, with node's path fixed at install; `cli.ts` empties `process.env` again; children get the same five keys; zks paths use `os.userInfo().homedir`; values are never put in env | A same-user agent can still edit what zks reads after that: `~/.aws/config` (`credential_process`; `endpoint_url` is ignored), the token in `~/.config/gh`, binaries in `/opt/homebrew/bin`. 1Password `OP_SESSION_*` is no longer forwarded (use the desktop app integration) |
| stdout / stderr | JSON metadata only; every output passes `Redactor.scrub` (raw, JSON-escaped, HTML-escaped, `\u00XX`, URL-encoded, base64, base64url, hex forms); child stderr is never forwarded | Values shorter than 4 characters are not scrubbed (they are not secrets worth the name) |
| Provider error echo | Errors are reduced to status codes and short identifiers (`safeCode`); messages are scrubbed and truncated to 300 chars | A provider could encode a value in an unknown form; still scrubbed for the known forms |
| cPanel `.env` destination | Only an existing `.env*` file at an absolute path (no `.`/`..` segment) of an `https://` origin is written; the value travels only in the POST form body, never in a URL (no GET fallback); both requests refuse redirects, so the token and the file never follow one; a failed or unexpected read writes nothing and zks never creates the file; errors carry the HTTP status only; response buffers are zeroed; the approval dialog shows file, origin and account | The file is plain text on a shared hosting disk with whatever mode cPanel gives it; the whole remote file passes through zks memory as JavaScript strings that cannot be zeroed; anyone holding the cPanel token can read the file; the POST form body for `save_file_content` is not in the cPanel documentation and was not run against a live server |
| Temp files | zks writes no value to a temp file. `zks deploy` writes the Vercel token to one (600 in a 700 folder) because its CLI reads it only from there, an argument or the environment; it exists only while `vercel pull` or `vercel deploy` run and is removed on every way out, signals included | After `kill -9` or a power loss it stays in `/tmp` until a restart. A same-user process can read it meanwhile, as it can read the Keychain; a process the build left behind cannot (sandbox) |
| `zks deploy` build | It runs project code, so it never gets the token, or the user's own CLI login; it gets only `deploy.variables`; the commit is approved, pushed and checked again before the build and before the upload; the output is refused with a source map or the value of a sensitive variable; it runs in a sandbox, inherited by every descendant, that hides the zks folders, the Keychain (files and services), the token folders and the logins of the Vercel CLI, AWS, GitHub, SSH, netrc, git, Docker, Kubernetes, Google Cloud, Azure and 1Password, stops the ways to start, signal or debug a process outside, and keeps read-only the Git data and `.git` entries, the CLI and the Node that runs zks; git runs in the same sandbox afterwards | The sandbox allows everything else: reading `~/.npmrc` (builds need it), writing other files of the user that run later, and asking running services (Docker, `tmux`, SSH, an open debugger). The build can read, print or send its variables and those `vercel pull` wrote; ignored files (`node_modules`) are not checked; a compressed, encrypted or split value is not found; a process that leaves the process group outlives the build and can change an output file through a memory map unseen |
| `zks deploy` publication | Always a dialog; the upload is not public until it is confirmed; `production_changed`; the live version is read back; restore on a failed health check | Between the last read and the promotion someone else can publish. Vercel's API is the only witness of what is live, and only `deploy.domain` is read. The authors ran the flow with the real CLI and a simulated API, never against real Vercel |
| Core dumps | Launcher runs `ulimit -c 0` | A privileged debugger can still attach |
| Swap / memory | Buffers are zeroed after use; values live for one apply | OS paging and immutable JavaScript strings during the HTTPS request cannot be zeroed |
| Prompt injection (policy text, repo files, provider output) | The agent never receives values to leak; the approval dialog shows exactly what will be written: every write, its real destination ids, secret/plain and source, never truncated (max 20 writes), printable ASCII only; skill and `~/AGENTS.md` rule forbid reading secrets | A tricked agent can still propose a bad policy; the human must read the dialog |
| Binary tampering | Install is read-only; `zks doctor` compares a SHA-256 tree digest with `integrity.json`; the signed launcher compares it with the digest compiled into it before every command (`install_modified`) and runs the bytes it checked, not the files | Tamper-evident, not tamper-proof: a same-user process can `chmod` and rewrite the files, the manifest and the launcher. Another launcher does not get the key of the vault, so protected items stay closed to it |
| Policy tampering | Policy is untrusted input: strict validation (own keys only, strict id patterns), literal values only for `sensitive: false`, every `source` except `public-key` forced to `sensitive: true`, `template` references checked for unknown names and cycles, Keychain service `zks` reserved, dotenv paths limited to relative `.env*` files inside the project (symlinks resolved; the checked real path is the one read), `op://` refs limited to printable ASCII, identifiers length-capped so the dialog is never truncated; the approval dialog is the gate | Human approves a list they did not read |
| Trust store tampering | `trust.json` is HMAC-SHA256 signed with a Keychain key; unparsable, unsigned or mismatched files trust nothing and are reported `trust: "invalid"`; `zks trust remove` only reduces trust | A same-user process can read a plain `trust-hmac` and forge the file (with the vault on, only a protected one is believed); "Remember..." on one GitHub repo trusts the approved values for its whole owner |
| Remembered `zks run` command | At most 1 hour, one exact command (see [Run data flow](#run-data-flow)); any change to it, or to an entry of its project folder, asks again, also a file swapped and put back; the digest is checked again right before the start, so a file swapped while the dialog is open never runs; a run without a dialog gets an empty standard input | Files the command uses from outside the project folder without naming them, and `.git`, are not covered: during that time an agent can change them and run it with no dialog. Zks checks everything before the start, but the command opens its files afterwards: a program running as you that swaps one at that exact moment, or while the command runs, is not seen. Putting the file back does not hide it: the next run asks, so a remembered command gives it one attempt, not unlimited ones. The exception is a program that already holds a file open through a memory map: macOS does not move the time of the file until the map is closed. Such a program can read the Keychain directly anyway. The command holds the values |
| Audit tampering | `BEFORE UPDATE/DELETE` triggers, SHA-256 hash chain (`zks audit verify`), Keychain anchor `zks`/`audit-head` that detects a deleted tail, off-machine Sheet mirror with a `chainOk` column, provider audit logs; `zks config set/unset sheets-webhook` needs approval | Tamper-evident, not impossible: a same-user process can rewrite the SQLite file and the anchor; the mirror and provider logs reveal it |
| Actor identity | `actorHuman` comes from the OS user database | `actorAgent` is a self-declared label (`--agent`, `ZKS_AGENT_LABEL` from `PI_SESSION_ID`/`AI_AGENT`); zks cannot authenticate it |
| Capture script integrity | zks builds the whole script itself from a fixed body; every input is validated and enters only through `JSON.stringify` (a selector with quotes, backticks or `${}` stays a string); `ego-browser` runs from the real path recorded at install, never a `PATH` lookup; only the one `ZKS_RESULT` line is parsed, strictly (`ok` + integer `length`, or `ok` + a known code); errors inside the script are reported as codes, never messages | A same-user process can replace the ego-browser app or its runtime, which then sees every value the script handles; `tools.json` is tamper-evident through `zks doctor`, not tamper-proof |
| ego runtime memory | The value lives only inside the ego `nodejs` process for one script: read from the page, sent to `security` on stdin as hex (buffer zeroed), or to a one-use socket of zks for a protected item, or read from `security` stdout (zeroed) and passed as the argument of one `page.evaluate` that sets a password input | JavaScript strings in the ego runtime and the page's own memory cannot be zeroed; the browser profile may keep form data per its own settings |
| Revealed page | zks performs the reveal click itself, takes and blanks the element in one `page.evaluate` (`value = ""`, `textContent = "[captured by zks]"`) and navigates the page to `about:blank`, in a `finally` once the reveal click was attempted, so a failure never leaves the token on screen | The agent's own ego session can still read a revealed page or a filled password field if it ignores the skill (same-user limit); a site may keep the token elsewhere in its DOM, history or clipboard buttons |
| Agent session sees the revealed token | `--isolated` runs the secret step in a space zks creates in a separate, non-default ego-browser profile (checked with `profiles()` inside the script), lands on `--url` only if it stays on `--origin`, and always finishes the space with `keep: []`; the agent never gets the space id | Same-user limit: while the capture runs, an agent can still list and claim the space by id through ego-browser, or edit `config.json` to name another non-default profile; without `--isolated` the step runs in the agent's own TaskSpace |
| Phishing or redirected page | `--origin` is checked before the click and again before the read; `fill` requires `--origin` and re-checks `document.location.origin` in the same `page.evaluate` that sets the value, only into one main-frame password input; `fill --from` into any origin other than the one the item was captured or generated from needs approval; `zks/<provider>` tokens can only be captured with their pinned origin (`https://vercel.com`, `https://railway.com`, `https://supabase.com`, `https://app.netlify.com`, `https://script.google.com`), and a `zks/cpanel_<user>_<host>[_<port>]` token only with the origin its name encodes, the one the `cpanel` sink sends it to; `fill` never uses service `zks`; replacing an existing item needs approval | Without `--origin`, any page can be read (the agent is told to always pass it); an origin is not a path, so a malicious page on the same origin is not detected, and page JavaScript on the allowed origin can read the filled field; the "same origin, no dialog" decision reads the local audit log, which a same-user process can rewrite (for a protected item the record needs a proof made with the key of the vault) |
| Stored secret typed into a page (`fill`) | The value never enters page JavaScript: a secret-free `evaluate` focuses the one main-frame password input of the expected origin; the origin is checked again before the Keychain read and before typing; a second secret-free check confirms focus is still on that input right before `keyboard.insertText`; afterwards a third check confirms origin, focus and length, and on any failure zks clears the active element (input, textarea or contenteditable) and the target input and navigates to `about:blank`; `fill --from` stays silent only while the item's Keychain modification time equals the one recorded by its capture | Focus can still move in the few milliseconds between the last check and typing: text typed into a focus-stealing cross-origin iframe reaches that frame's JavaScript before cleanup (needs a hostile frame on the allowed origin); the Keychain time has one-second resolution, so a same-user replacement within the capture's second stays silent; cleanup clears the active element itself, so text typed inside a shadow root or a same-origin iframe is not cleared (the page still goes to `about:blank`); in real runs with this code 1 of 7 fills ended `browser_failed` and was cleaned up (fail closed) |
| First `zks/*` capture | Only the pinned provider origin can be captured into `zks/vercel`, `zks/railway`, `zks/supabase`, `zks/netlify` and `zks/sheets-hmac`; a cPanel token account only from the origin its name encodes, so a token captured from one server is only ever sent to that server; replacing an existing token needs approval | The first capture into an empty `zks/*` item needs no approval: a same-user agent could create and store a token of its choosing from the provider site the human is logged into (same-user limit, documented). For cPanel the agent chooses the account name, so the origin pin does not restrict which server it captures from, only binds the token to that server |
| Token theft | Tokens in Keychain (service `zks`), read only for one request and zeroed; a policy cannot use service `zks` as a source; AWS uses short-lived SSO/role credentials with a session policy; scoped, expiring tokens recommended below; protected items are encrypted (see [Vault](#vault)) | Any process of the same user can read plain Keychain items with `/usr/bin/security find-generic-password -w`; for a hard boundary run the agent as a dedicated macOS user |

## Least-privilege recipes

### AWS: write-only role `zks-secret-writer`

Attach this policy to a role your SSO identity can assume, and set `roleArn` on the `aws-ssm`/`aws-sm` targets. Replace the account, region and prefixes.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "WriteParameters",
      "Effect": "Allow",
      "Action": ["ssm:PutParameter", "ssm:AddTagsToResource"],
      "Resource": "arn:aws:ssm:us-east-1:123456789012:parameter/acme-shop/*"
    },
    {
      "Sid": "WriteSecrets",
      "Effect": "Allow",
      "Action": ["secretsmanager:PutSecretValue", "secretsmanager:CreateSecret", "secretsmanager:DescribeSecret"],
      "Resource": "arn:aws:secretsmanager:us-east-1:123456789012:secret:acme-shop/*"
    },
    {
      "Sid": "EncryptOnly",
      "Effect": "Allow",
      "Action": ["kms:Encrypt", "kms:GenerateDataKey"],
      "Resource": "arn:aws:kms:us-east-1:123456789012:key/REPLACE_ME"
    },
    {
      "Sid": "NeverRead",
      "Effect": "Deny",
      "Action": [
        "ssm:GetParameter*",
        "secretsmanager:GetSecretValue",
        "secretsmanager:BatchGetSecretValue",
        "kms:Decrypt"
      ],
      "Resource": "*"
    }
  ]
}
```

zks assumes the role for 900 seconds with this **session policy** (`sessionPolicyFor` in `src/sinks/aws-clients.ts`). The effective permissions are the intersection of the role policy and the session policy, so each session can only write under the target's prefix:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["ssm:PutParameter", "ssm:AddTagsToResource"],
      "Resource": "arn:aws:ssm:<region>:*:parameter<prefix>*"
    },
    { "Effect": "Allow", "Action": ["kms:Encrypt", "kms:GenerateDataKey"], "Resource": "*" }
  ]
}
```

For `aws-sm` the first statement is `secretsmanager:PutSecretValue`, `secretsmanager:CreateSecret`, `secretsmanager:DescribeSecret` on `arn:aws:secretsmanager:<region>:*:secret:<prefix>*`.

### Vercel

Create a token with an **expiration** and scope it to the team that owns the project (Account Settings → Tokens). The agent creates it at `vercel.com/account/settings/tokens` and stores it with `zks capture read --store zks/vercel --origin https://vercel.com` (or, by hand, `zks auth set vercel`). zks writes sensitive variables as type `sensitive`, which Vercel never returns after creation.

### GitHub

zks reads your `gh auth login` token with `gh auth token --hostname github.com` and calls `https://api.github.com` itself: secrets are sealed with the repository (or environment) public key (libsodium `crypto_box_seal`) and sent with `PUT …/secrets/<NAME>`; variables use `PATCH …/variables/<NAME>`, or `POST …/variables` when the variable does not exist yet. Prefer a login limited to the target repositories with *Secrets* and *Variables* write permission.

### Railway

Prefer a **project token** (Project Settings → Tokens) scoped to one environment, with `"tokenType": "project"` on the target. The agent captures it into `zks/railway` with `--origin https://railway.com` (or, by hand, `zks auth set railway`).

### Supabase

Create a personal access token (Account → Access Tokens), captured into `zks/supabase` with `--origin https://supabase.com` (or `zks auth set supabase`), and revoke it when no longer needed. It can manage every project you can access, so keep it in the Keychain only.

### cPanel

Create an API token with an **expiry date** (Security → Manage API Tokens), one per cPanel account. The agent logs in with `zks capture login --recipe cpanel --origin <origin>` and captures it into `zks/cpanel_<user>_<host>[_<port>]` with `--origin https://<host>[:<port>]` (or, by hand, `zks auth set cpanel_<user>_<host>[_<port>]`). A cPanel API token runs any UAPI and cPanel API 2 function of that account, not only `Fileman`; the hosting provider can disable the feature, and team users cannot create tokens. The token screen selectors were not verified against a live server.

## Data model

### Policy (`zks.policy.json`)

```text
Policy
  version: 1
  project: string               ^[A-Za-z0-9._-]{1,64}$
  targets: { <key>: Target }    key ^[a-z0-9][a-z0-9-]{0,62}$
  deploy?: Deploy               at most one
  variables: { <NAME>: Variable }  NAME ^[A-Za-z_][A-Za-z0-9_]{0,127}$, not __proto__/constructor/prototype (any case)

Target (by provider)
  vercel    projectId, environments[production|preview|development], teamId?, gitBranch?
            projectId/teamId ^[A-Za-z0-9_.-]{1,100}$; gitBranch ^[A-Za-z0-9_./-]{1,250}$ without ".."
  aws-ssm   region, prefix "/a/b/" (at most 200 characters), profile?, roleArn?, kmsKeyId?
  aws-sm    region, prefix "a/b/" (at most 200 characters),  profile?, roleArn?, kmsKeyId?
            profile ^[A-Za-z0-9_.-]{1,64}$; kmsKeyId alias/<name>, a key UUID or a KMS key/alias ARN
  github    repo "owner/name" (at most 100 characters), environment? ^[A-Za-z0-9_.-]{1,255}$
  railway   projectId, environmentId, serviceId? (each ^[A-Za-z0-9-]{1,64}$), tokenType? account|project, skipDeploys?
  supabase  projectRef [a-z0-9]{20}
  cpanel    origin https://<lower-case host>[:port] (at most 96 characters), user ^[a-z][a-z0-9]{0,31}$,
            path absolute .env* file, printable ASCII, at most 200 characters, no "." or ".." segment

Deploy                          unknown fields are refused
  provider "vercel", teamId ^team_..., projectId ^prj_..., branch (as gitBranch),
  domain bare lower-case host name, cli exact x.y.z,
  variables: [<NAME>, ...]      own names, not repeated; no clipboard or generated value, direct or derived
  commitVariable? NAME that is not a variable; healthUrl? https:// without user or password, at most 198 characters

Variable
  sensitive: boolean            must be true when a source other than public-key is used
  description?: string
  source?: op{ref ^op://[printable ASCII]$, at most 200 characters}
         | keychain{service,account ^[A-Za-z0-9_.-]{1,128}$; service "zks" reserved in any case}
         | prompt
         | generate{format? random (default): bytes 16..512, encoding base64url|hex
                    | uuid | jwt-secret (64 bytes base64url)
                    | password: length 12..128 (32), lower|upper|digits|symbols booleans (true), >= 1 enabled
                    | rsa-private-key: bits 2048|3072|4096 (3072), PKCS8 PEM | ed25519-private-key: PKCS8 PEM}
                    options of another format are invalid
         | dotenv{path: relative .env* file inside the project, at most 200 characters, key?}
         | public-key{of: variable with a generate rsa-/ed25519-private-key source}  SPKI PEM; may be sensitive: false
         | template{template: 1..2000 characters, ${NAME} raw, ${NAME:url} percent-encoded, $${ literal ${;
                    >= 1 reference; no unknown, self or cyclic reference}
  value?: string                only when sensitive is false; exactly one of source or value
  targets: [<target key>, ...]  non-empty; own keys of targets only
```

### Audit record

| Field | Meaning |
|---|---|
| `auditId` | ULID-style id (time + random) |
| `ts` | ISO timestamp |
| `actorHuman` | macOS user name |
| `actorAgent` | self-declared: `--agent`, else `ZKS_AGENT_LABEL` (the launcher sets `pi:<PI_SESSION_ID>` or `AI_AGENT`), else `human` |
| `project` | policy project; for a capture the Keychain service |
| `provider`, `target`, `environment` | where the write went; for a capture `keychain`, `<service>/<account>` and the page origin (`""` without `--origin`) |
| `variableName` | name only; for a capture the Keychain account |
| `action` | `set` (apply), `rotate` (rotate), `capture`, `protect` or `unprotect` (`zks vault`; `environment` is the origin carried forward and `sourceKind` then `capture-read`) or `deploy` (`providerVersion` is `commit=<sha> deployment=<id> live=<id or unknown>`) |
| `sensitive` | boolean |
| `sourceKind` | `op`, `keychain`, `prompt`, `generate`, `dotenv`, `public-key`, `template` or `literal`; for a capture `capture-read`, `capture-generate` or `capture-from` |
| `result` | `applied`, `denied` or `failed` |
| `providerVersion` | version id returned by the provider, if any |
| `errorCode` | short code, e.g. `not_approved`, `missing_token` |
| `approval` | `dialog` or `trusted` (`""` for records written before approval modes existed) |
| `prevHash`, `hash` | SHA-256 chain: `hash = sha256(prevHash + "\n" + canonicalJson(record))`; an empty `approval` is left out, so older records keep their hashes |
| `mirroredAt` | when the Sheet accepted it (the only updatable column) |

## 📏 Tamaño de Archivos y Decisiones de Diseño

Este proyecto acepta intencionalmente algunos archivos de mayor tamaño cuando el papel del módulo lo justifica. Estos no son "technical debt invisible": están documentados con su razón y su plan de refactorización.

| Archivo | Líneas | Rol | Justificación | Plan |
|---|---|---|---|---|
| `src/run.ts` | 2252 | Orchestrator principal | Despacho de comandos, apply/rotate/run, audit; los comandos `capture` viven en `src/services/capture-service.ts` | **Sprint 3**: Extraer el resto de la lógica a `src/services/` |
| `src/services/capture-service.ts` | 1058 | Comandos `zks capture` | Única copia de `capture read/fill/login/clipboard/file` (antes duplicada en `run.ts`) | Sin plan: una sola copia |
| `src/core/types.ts`, `src/core/output.ts` | 86, 17 | Módulo hoja | `Deps`, `RunOutput`, `ZksConfig`, códigos de salida, constantes del diálogo, `UsageError`, `json`, `saveAnchor`; no importa `run.ts`, `mcp/` ni `services/`, así que rompe los ciclos (`run.ts` los re-exporta) | Sin plan |
| `src/policy/validate.ts` | 628 | Validador central | Validación compleja de structure, targets, environments y variables | **Sprint 3**: Extraer `rules.ts` y `errors.ts` |
| `src/capture/script.ts` | 583 | Lógica de captura | Construcción y parseo de scripts de ego-browser | **Sprint 2**: Evaluar división por tipos de captura |

### ¿Cuándo es válido un archivo grande?

- Es el **validador o executor central** del proyecto
- Tiene responsabilidades **claras y unificadas** (no mezcla conceptos sin sentido)
- Tiene **cobertura de tests** documentada y probada
- Tiene **documentación** que explica por qué es grande

### Cómo refactorizar cuando llegue el momento

```bash
# Paso 1: Identificar responsabilidades
# Paso 2: Crear módulos separados en src/services/ o src/policy/
# Paso 3: Mover código existente (no reescribir)
# Paso 4: Actualizar imports gradualmente
# Paso 5: Ejecutar tests después de cada cambio (npm test)
# Paso 6: Verificar cobertura no baja
# Paso 7: Commit con mensaje claro
```

### Checklist antes de refactorizar

- [ ] `npm run typecheck` pasa sin errores
- [ ] `npm test` pasa (o los fallos son pre-existing y documentados)
- [ ] Entender qué hace cada sección del archivo
- [ ] No hay dependencias circulares nuevas (`npx madge --circular --extensions ts src/` debe informar 0; `zks mcp` se inyecta desde `main.ts` con `Deps.mcpStdio`, `run.ts` no importa `mcp/`)
- [ ] Commit con mensaje claro y scoped

### Motivo para no refactorizar inmediatamente

Dividir archivos grandes durante un commit bloqueado introduce riesgo innecesario. La estrategia correcta es:

1. Documentar el tamaño actual (esta sección)
2. Planificar en sprint planning
3. Refactorizar en cambios pequeños y verificables
4. Nunca romper commits solo por tamaño de archivo si la arquitectura lo justifica
