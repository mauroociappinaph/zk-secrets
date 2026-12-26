# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [3.9.0] - 2026-12-26

### Added
- **`zks vault`: Keychain items that other programs of your user cannot read.** `vault on` makes a key that macOS gives only to the zks launcher; `vault protect SERVICE/ACCOUNT...` or `--all [--except ...]` encrypts items with it, `vault unprotect` puts them back (always asks), `vault status` lists them and `vault unlock` is needed once after each upgrade. zks opens protected items by itself and shows no new prompt. It refuses while an older zks runs (`old_zks_running`), because that one would take encrypted text for a value. New errors: `vault_locked`, `vault_damaged`, `vault_key_missing`, `vault_busy`, `item_changed`. It is off until you turn it on.
- `--plain` in `zks capture read`, `fill`, `clipboard` and `file`: with the vault on, leave a new item readable by a tool that uses the Keychain by itself. With the vault on, the output of a capture says `protected`.

### Changed
- With Apple's command line tools and the Node of nodejs.org, `./install.sh` builds a small signed launcher and runs zks with its own copy of Node, which other programs cannot debug. Before each command the launcher reads the installed files once, refuses with `install_modified` when one changed (`start_failed` when it could not check them), and runs exactly the bytes it checked, from memory (about 0.07 s): a file changed afterwards, or a module outside the install, is never used. macOS ends any other program in the place of that Node; this needs macOS 14.4. Otherwise the shell launcher of always is installed, except over a protected one: then the install stops and leaves the old one working.

### Security
- With the vault on, zks believes only a protected `zks/trust-hmac` and `zks/audit-head`. `vault on` protects both and forgets the remembered approvals, which ask once more. For protected items, the audit record that lets `fill --from` skip the dialog carries a proof that other programs cannot make.
- The build of `zks deploy` cannot start the launcher or reach the sockets of a capture.

### Fixed
- A plain value too long for `security` (about 2,000 bytes) is refused before the Keychain is touched. Before, zks reported the failure but a cut value could stay in a new item.

## [3.8.0] - 2026-12-25

### Added
- **Verification code in `zks capture login`**: `--totp-from SERVICE/ACCOUNT --code-selector CSS [--code-submit-selector SELECTOR]`, or `totpFrom`, `codeSelector` and `codeSubmitSelector` in a login of the policy. After the password, zks makes the 6-digit code from the base32 secret in the Keychain and types it, with the same approval and without showing it to the agent. Before, each code took its own `zks run` dialog and the agent saw it. The dialog, the output (`codeFrom`) and the audit name the item; Remember... also covers it and asks again when it changes. A secret that is not base32 is `totp_invalid`. Logins without these options, and the ones already remembered, work as before.

## [3.7.0] - 2026-12-25

### Added
- **"Remember..." for `zks capture login`**: 15 minutes or 1 hour, never always. It covers one exact login: website, page, user name, selectors, Keychain item, the password in it and the browser profile; any change asks again. The output says `approval: "trusted"` or `trustedUntil`, and `zks trust list` and `zks trust remove` show and end it.
- **Logins by name**: `"logins"` in `zks.policy.json` and `zks capture login --name NAME [--with NAME,NAME]`. One dialog lists every account and Remember... covers them all, so going back and forth between two test users takes one approval instead of one per login. Approving only this time covers just the login being started.

### Changed
- The login dialog has three buttons: Deny, Approve this time and Remember.... Before it had Deny and Approve. It still asks every time when zks cannot tell whether the password changed.

## [3.6.2] - 2026-12-22

### Changed
- **"Remember..." of `zks run` now covers the whole project folder.** Any new, removed or changed entry of the Git work tree (`node_modules` included, `.git` excluded) asks again, also one the command itself writes and a file swapped and put back. A folder over 300,000 entries or 10 seconds is not remembered. Commands remembered before this version ask once more. A run approved only this time is as fast as before. When the folder cannot be checked again right before the start, nothing runs: `folder_unchecked`.

### Security
- **The build of `zks deploy` runs in a macOS sandbox**, inherited by every program it starts, also one that outlives the build. It cannot reach the zks folders, the Keychain, the Vercel token or your logins of the Vercel CLI, AWS, GitHub, SSH, netrc, git, Docker, Kubernetes, Google Cloud, Azure and 1Password; start, signal or debug programs outside; or write LaunchAgents, the Git data, the Vercel CLI and the Node that runs zks. `~/.npmrc` stays readable. The `.git` entries of worktrees, submodules and the folders up to the top of the repository are protected too, and git runs in the same sandbox after the build. Without the sandbox nothing is built (`sandbox_unavailable`). A build that needs one of those logins, starts its own macOS sandbox, or writes to `.git`, `/opt/homebrew` or `/usr/local`, fails.
- `zks deploy` needs git 2.31 or newer.
- `zks deploy` publishes only what it checked: an output that changes before the upload ends is `output_changed`, one that cannot be read again is `output_unchecked`, and one that is a link is refused.
- `zks deploy` also checks the files the Vercel CLI uploads from outside `.vercel/output` (`filePathMap`, `.vercel/routes.json`), and refuses one outside the project. Before, a build could make the CLI upload any file of the user.
- `zks deploy` accepts only the Vercel CLI 48.12.1 in `deploy.cli`. Newer versions run code of the project (`vercel.ts`) outside the sandbox while the token is on disk; each one needs the same check before zks accepts it.
- `zks deploy` was run with the real Vercel CLI 48.12.1, a static project and a Next.js 15 one, against a simulated API; still never against a real Vercel project.

## [3.6.1] - 2026-12-22

### Security
- **A remembered place now covers only the values you approved there.** Before, "Remember..." skipped the dialog for any variable sent to that place, so an agent that edited the policy could send another Keychain or 1Password item to a remembered file, repository or project without asking. Now a new variable, another source for the same name, a changed fixed value, a changed `sensitive` or a change in a variable it is built from asks again, marked `[NEW value for this place]`.
- A `zks trust remove` is no longer undone by another zks process that remembers something at the same moment, and `zks audit restore` refuses when the remembered places changed after you approved it. `trust.json` is changed under a lock and replaced whole, so an interrupted write leaves the old file.

### Changed
- Places remembered before this version ask once more: they do not say which values were approved. Choose "Remember..." again to replace them. Remembered `zks run` commands are not affected.
- `zks trust list` shows in `values` the names each entry covers. A place may have several entries, each with its own end; `zks trust remove` drops them all.
- The note about "Remember..." takes two lines, so it names more places before it falls back to their kinds. Approving another source for a name at a place ends the approval of the old one.
- A `trust.json` that is a symlink is refused when zks has to change it.

## [3.6.0] - 2026-12-22

### Added
- **`zks deploy`: publish a commit in production on Vercel with one approval.** A `deploy` object in the policy names the team, project, branch, production domain, exact Vercel CLI version, the variables the build receives and an optional health address. zks builds, checks the output, uploads without publishing, promotes, confirms which version the domain serves and restores the previous one when the health check fails. It has only been run against a simulated Vercel: use it first on a throwaway project.

### Fixed
- `zks capture login` no longer reports `pending: "2fa"` or `"captcha"` for something that was already on the login page when its time runs out right after the last check.

### Security
- `zks deploy` always asks. The build never gets the Vercel token, and the upload never gets the variables. Source maps, the value of a sensitive variable in the output, or a private production variable in the public files stop it before the upload. The token is in a private temporary file only while `vercel pull` and `vercel deploy` run. Limit: a process of the build that leaves its process group survives it and could read that file, or the Keychain, like any program of the same user.
- Values are now also removed from every zks output when they are HTML-escaped or written with `\u00XX`.

## [3.5.0] - 2026-12-22

### Added
- **Approve one exact `zks run` command for a limited time.** The `run` dialog (and `zks dev`, which uses it) now offers "Remember..." ("Recordar..."): 15 minutes (preselected) or 1 hour, never 8 hours or Always. While it lasts, the same command runs with no dialog and is audited `approval: "trusted"`.
- `zks trust list` shows remembered commands (the executable, never the arguments) and `zks trust remove <key>` ends one.

### Changed
- The `run` dialog has three buttons, "Deny", "Approve this time" and "Remember...", and says what "Remember..." covers. A command that reads the clipboard, or names a folder, a pipe or a file zks cannot read, still has only "Deny" and "Approve" and asks every time.
- The `audit restore` dialog lists a remembered command by its executable.

### Fixed
- A `zks trust remove` made while an apply dialog is open is no longer undone when that dialog is answered with "Remember...".

### Security
- A remembered command asks again when anything it is made of changes: project, executable, arguments, folder, search path, variables, their sources, `package.json` of the folder, or the content of a file or tool given as an argument, including the `.js` or `.json` Node.js loads for a name without extension and the interpreter in a script's `#!` line.
- Every run checks this again after the dialog and right before the command starts. If something changed, nothing runs: `command_changed`, exit 1, audited `failed`.
- A run without a dialog gets an empty standard input, so a remembered interpreter cannot be fed another program.
- Limits: files the command uses without naming them as arguments are not checked, and the command holds the values. The MCP server never runs a remembered command.

## [3.4.0] - 2026-12-22

### Added
- **Approve a place for a limited time.** The third button of the apply dialog is now "Remember..." ("Recordar..."). It opens a list: 15 minutes (preselected), 1 hour, 8 hours or Always. When the time ends, zks asks again.
- `apply` reports `trustedUntil`, and `zks trust list` shows `expiresAt` and `expired` for timed entries.

### Changed
- "Always approve here" is now "Remember..." > "Always": one more click. Places already trusted stay trusted.
- When no place is new (a rotation or a clipboard read to remembered places), the dialog offers only Deny and Approve: there is nothing to remember.
- The `audit restore` dialog says "remembered places", since they may be timed.

### Security
- The end time is inside the HMAC-signed trust entry: changing, removing or corrupting it makes zks trust nothing. Rotations, `zks run` and clipboard reads still ask every time.

## [3.3.0] - 2026-12-20

### Changed
- **Plain-language approval dialogs, in the language of your Mac.** Spanish when macOS prefers Spanish, otherwise English. Every approval, confirmation and hidden-value prompt now says in plain words what zks wants to do, where, with which secret name (never its value), what is risky, and what to press.
- **New button names:**
  - English: Deny / Approve / Approve this time / Always approve here.
  - Spanish: Rechazar / Aprobar / Aprobar solo esta vez / Aprobar siempre aquí.
- **"Always approve here"** names exactly what becomes trusted for each kind of place. It also says that rotations and clipboard reads still ask, and how to undo it (`zks trust list`, then `zks trust remove <key>`).
- **Compact write lines.** Each write is one line that keeps the service, the place, the environment, the role (`name@account`) and the full KMS key identity. The per-line cap is now 420 characters (was 300), and the 25-line cap is derived from 20 writes plus 5 lines of header and notes.
- **A dialog over the caps** reports `dialog_too_long`; it used to be a silent denial. An apply whose destinations are all already trusted shows no dialog, so the caps do not apply to it.
- **Characters shown in dialogs.** The accented letters of Spanish, French, German and Portuguese, `¿` and `¡` are now kept. Control, direction and zero-width characters, look-alike letters and letters outside Latin-1 still show as `?`, as look-alike protection.
- **README:** a new section, "What the approval dialogs say", with English and Spanish examples and what to choose.

### Security
- osascript dialogs return fixed ASCII tokens instead of the clicked label, so no label text in any language can be mistaken for an approval. 32 hostile payloads compile in both languages with only their string literals changing.
- The macOS language is read only when a dialog is about to be shown, with no shell (`/usr/bin/defaults`). Any failure falls back to English.

## [3.2.1] - 2026-12-20

The 3.2.1 rows of the Release plan in RELEASE_POLICY.md.

### Fixed
- The audit log is opened with `busy_timeout` set before the switch to WAL. zks processes that started at the same time could fail with "database is locked". This was found while chasing a flaky test and reproduced in 15 out of 15 rounds with 8 processes.
- `zks audit restore` runs every O(n) check before taking the write lock; inside it only O(1) head checks and the writes remain. After the commit, the restored log is verified outside the lock, and a failure exits 1 with `restore_unverified` instead of passing silently.

### Added
- `db-credential` gets `client: "prisma"` for PostgreSQL. Prisma's Rust engine (the Prisma 6 app, and the Prisma CLI) treats `sslmode=verify-full` as `prefer` and checks nothing. With `client: "prisma"`, the delivered URL uses `sslmode=require&sslaccept=strict`, the only form Prisma verifies, and `verify-full` is refused for that source. Without it, `sslmode=require` stays refused, because libpq clients do not verify with it. The README explains the Prisma 7 path: keep `verify-full` for the app and rewrite the URL for the CLI in `prisma.config.ts`.
- CI, `npm run check` and the pre-commit hook fail on any import cycle (`npm run cycles`, madge 8.0.0 pinned as a dev dependency).

### Notes
- A MySQL `db-credential` with an IP-literal host and TLS is still refused. mysql2 3.27.0, the latest release, cannot verify an IP before login (upstream PR sidorares/node-mysql2#2295 is still open).

## [3.2.0] - 2026-12-20

The 3.2.0 rows of the Release plan in RELEASE_POLICY.md.

### Fixed
- `zks audit restore` no longer swaps the audit.db file. Before this release, another zks process holding audit.db open wrote to the unlinked file or lost its WAL, so its audit records vanished silently.
  - The restore rewrites the live database in one SQLite transaction: it removes the rows, re-appends the verified backup chain, re-creates the append-only triggers and checks the head. It then writes the Keychain anchor and trust.json, and commits last.
  - Any failure rolls everything back. A failed restore never leaves the backup's trusted destinations behind, and never re-anchors a head that does not extend the old anchor.
  - If the log changed after you approved, nothing is changed and you run restore again.
  - Concurrent zks processes wait up to the 5 s busy timeout. If the restore holds the lock longer (for example a Keychain prompt), their audit append fails loudly ("database is locked") instead of being lost.

### Changed
- The capture commands exist once, in `src/services/capture-service.ts`. 2.3.0 had copied them there without removing the live versions in `src/run.ts`. CLI behavior is unchanged: the kept code is identical to the live code, and an 80-case differential matched.
- Shared types and constants live in `src/core/`, and `zks mcp` receives its server through dependency injection. `madge` reports no circular dependencies (it reported 3).

## [3.1.1] - 2026-12-20

Follow-ups deferred from the 3.1.0 reviews (Release plan in RELEASE_POLICY.md).

### Security
- MySQL credentials: the expiry event drops the user, then ends its open sessions. A failed KILL no longer stops the loop. Sweeps also end the sessions of zks users whose account is gone, and they read the process list before the user list, so a valid session is never killed.
- `db-credential` TLS:
  - A new `ca` field names a PEM CA bundle inside the project. The admin connection (apply, rotate, sweep) trusts it instead of Node's default store and still verifies the host name.
  - A new `urlParams` field shapes the delivered URL. It accepts only a closed per-engine list of keys, and every TLS key present must verify. Recipes for libpq, node-postgres, Prisma and mysql2 are in the README.
- `zks db-credential sweep` writes metadata-only audit records:
  - one record per dropped or failed user, naming the user;
  - one denied record when the `--all` dialog is refused;
  - never a password or URL.

### Changed (may need a policy edit)
- A MySQL `db-credential` with an IP-literal `host` and TLS is now a validation error. mysql2 checks an IP host against "localhost" and cannot verify it before login. In 3.1.0 a real certificate failed for such a host and a `DNS:localhost` certificate was accepted. Use the DNS name in the server certificate.
- Files read for `ca` and `dotenv` sources must be regular files of at most 1 MiB. A FIFO used to hang zks forever. A `dotenv` path that is a directory now reports `source_invalid` instead of `source_missing`.

### Added
- `apply` reports housekeeping-sweep failures in an additive `warnings` array, and `zks run` reports them as one `zks: {"warnings":[...]}` line on stderr. Credential issuance is never blocked by them.
- A git pre-commit hook in `.githooks/`: `npm run hooks:install` enables it. It runs the typecheck and the tests. The inert Husky files are removed.

### Fixed
- Docs:
  - The CHANGELOG and README no longer claim `validatePolicy(input, earlyExit)` or cached regexes; neither ever existed.
  - The 7 broken README anchors are fixed.
- `@types/pg` is a dev dependency.

## [3.1.0] - 2026-12-20

Fixes from the 2026-12-20 audit of 3.0.0. Upgrade from 3.0.0 is required: 3.0.0 printed generated database passwords.

### Security
- `db-credential` no longer prints its SQL. 3.0.0 wrote `CREATE ROLE ... PASSWORD '<generated password>'` to stdout on every PostgreSQL credential.
- `db-credential` reads the admin password only from the Keychain item named by `"admin": { "service", "account" }`. The policy `password` field and the `DB_ADMIN_USER`/`DB_ADMIN_PASSWORD` fallback are removed.
- MySQL credentials now expire: a one-shot event, scheduled on the server clock, drops the user at the TTL. zks refuses to create the user when `event_scheduler` is off.
- TLS is on by default for `db-credential`, with certificate and host-name verification (`verifyIdentity` on mysql2). `tls: "disable"` is allowed only for localhost.
- The MySQL `GRANT` escapes `_` and `%`. In 3.0.0's model, a grant on `app_x` also matched `appyx`.
- Expired PostgreSQL roles are removed with `DROP OWNED` and their objects are never reassigned to the admin, so a short-lived role cannot plant a `SECURITY DEFINER` function that later runs as the admin.
- Sweeps are scoped to the exact database and policy variable: revoking one variable never drops another variable's live users.
- `zks audit import` refuses files that are not a valid hash chain continuing the local head, asks the human first, and audits the import. 3.0.0 re-chained any records it was given, so fabricated history verified.
- `zks audit restore` checks two things before touching anything:
  - the backup's chain against its anchor;
  - `trust.json` against this machine's Keychain key.

  It then rebuilds the log with the canonical schema and warns when the backup's history diverges. It asks first and rolls back each store separately on failure. 3.0.0 copied `audit.db` and `trust.json` after only `PRAGMA integrity_check`.
- `zks audit backup` stages the anchor in a private temp dir instead of the fixed `/tmp/zks-audit-anchor.json`. It refuses when the database and the anchor disagree.

### Changed (breaking for `db-credential` sources)
- `username` and `admin` are required. `password` is a validation error that names the replacement.
- The delivered value is a connection URL (`postgresql://…?sslmode=verify-full`, `mysql://…?ssl-mode=VERIFY_IDENTITY`). 3.0.0 delivered a password for a generated user name nobody received.
- User names are `zks_<8 chars of the database><6-hex tag of the database and variable>_<12 hex>`. Through Supabase's pooler (`*.pooler.supabase.com`) the URL carries the admin user's `.<ref>` suffix.
- Validation matches the type: integer port 1-65535, `engine`, `grants`, `tls`, `admin`, Supabase pooler users (`postgres.<ref>`), unknown fields rejected.

### Added
- `zks db-credential sweep NAME [--all]`: drops expired zks users of a variable's database and ends their sessions; `--all` revokes every one after a dialog. Failed drops are listed and exit 1.
- `grants: "read" | "write"`, the same privileges on PostgreSQL and MySQL.
- Opt-in integration tests against throwaway containers (`ZKS_TEST_PG_URL`, `ZKS_TEST_MYSQL_URL`).

### Fixed
- CI fails whenever a step fails: pipes no longer hide exit codes. A job named `check` reports the status the `main`/`develop` rulesets require. 3.0.0 shipped with a green CI and 2 failing tests; 2.3.0 and 2.4.0 shipped with a red CI.
- The CI release job is removed. It created tags named `v<commit sha>` with a hardcoded body. Releases are cut by hand (RELEASE_POLICY.md).
- The `CLI: apply/rotate accepts --env` tests wrote into a directory that does not exist.

### Notes
- Roles and users created by 3.0.0 (`zks_<database>_<12 hex>`) are not matched by `sweep`. PostgreSQL ones cannot log in after their `VALID UNTIL`. Drop them by hand: `SELECT rolname FROM pg_roles WHERE rolname LIKE 'zks\_%'`, then `DROP OWNED BY <role>; DROP ROLE <role>;`. On MySQL, 3.0.0 never managed to grant anything; drop any `zks_%` accounts with `DROP USER`.
- The `v3.0.0` tag was deleted and recreated on 2a8ea28 on 2026-12-18. A clone that fetched it earlier may hold the old target: run `git fetch --tags --force`.
- The stale `v3.0.1` tag (bd56e19, an incomplete commit, never a release) is deleted.

## [3.0.0] - 2026-12-17

### Added
- `src/sources/db-credential.ts`: new module for on-demand database credential generation
  - `resolveDBCredential()`: creates a temporary PostgreSQL role with `VALID UNTIL <ttl>`
  - `parseTTL()`: parses TTL strings like `1h`, `30m`, `1d`, `90s` into milliseconds
  - `generateDbUser()`: generates a prefixed random database username
  - `generateDbPassword()`: generates a random password
- `src/policy/validate.ts`: `db-credential` source kind validation (database, host, port, username, ttl)
- `src/policy/types.ts`: `SourceSpec` includes `db-credential` type
- `src/sources/resolve.ts`: `resolveSource` handles `db-credential` via `resolveDBCredential`
- `src/mcp/server.ts`: `SERVER_VERSION` updated to `3.0.0`
- Constants: `DATABASE_NAME`, `HOST_PATTERN`, `PORT_PATTERN`

### Changed
- `package.json`: version bumped to `3.0.0`
- `src/mcp/server.ts`: `SERVER_VERSION` set to `3.0.0`

### Breaking
- Major version bump due to new credential generation architecture (dynamic credential lifecycle)

## [2.4.0] - 2026-12-17

### Added
- `src/policy/validate.ts`: new `db-credential` source kind for on-demand database credential generation
- `src/policy/types.ts`: `SourceSpec` now includes `db-credential` with `database`, `host`, `port`, `username`, `ttl` fields
- `src/sources/resolve.ts`: `resolveSource` handles `db-credential` source kind (throws `source_unavailable` until backend is implemented)
- `validate.ts`: `validateSource` validates `db-credential` fields: `database`, `host`, `port`, `username`, `ttl`
- `validate.ts`: `describeSource` renders `db-credential` source as `db-credential <db>@<host>:<port> user=<user> ttl=<ttl>`
- `CONSTANTS`: `DATABASE_NAME`, `HOST_PATTERN`, `PORT_PATTERN` regex patterns for db-credential validation

## [2.3.0] - 2026-12-17

### Added
- `src/services/capture-service.ts`: new service module extracting capture read/fill/login/clipboard/file operations from `src/run.ts` (~400 lines moved)
- `src/mcp/types.ts`: shared types for MCP module to break circular dependency between `run.ts` and `mcp/deps.ts`
- `.husky/pre-commit`: pre-commit hook running typecheck, tests, and large-file detection (>400 lines)
- `.husky/post-commit`: post-commit hook confirming successful commit
- `RELEASE_POLICY.md`: release policy documentation with branch strategy and release checklist

### Changed
- `src/run.ts`: refactored to import capture operations from `src/services/capture-service.ts` instead of defining them inline
- `docs/architecture.md`: added file size decisions section documenting large files (run.ts 2867, validate.ts 628, script.ts 583) and refactoring plan
- `.github/workflows/ci.yml`: improved CI with validate/full-check/release jobs and SBOM generation

### Performance
- ~~Policy validation: added `earlyExit` parameter to `validatePolicy()`~~ and ~~cached regex patterns~~: correction (3.2.0) — neither was ever implemented; `validatePolicy()` has no `earlyExit` parameter and validation was not changed in 2.3.0.

## [2.2.0] - 2026-12-11

### Added

- `zks capture fill --generate-password LENGTH [--symbols CHARS]`: generates the filled password with the policy `password` generator (12–128 characters, at least one uppercase, lowercase, digit and symbol) instead of base64url bytes, with symbols only from `--symbols` (1–32 distinct printable ASCII punctuation characters; the generator's default set without it). For sites with password rules, such as Hostinger's VPS root password (`--symbols "-().&@?'#,/;+"`). `--generate`, `--generate-password` and `--from` exclude each other.
- `hostinger` login recipe for hPanel (`https://auth.hostinger.com/login`, `verified: false`). A successful login lands on `https://hpanel.hostinger.com` and is reported as `login_redirected`: recipes cannot declare a landing origin yet.

### Changed

- The `capture fill` usage text and the refusal `capture fill takes --store with --generate or --generate-password, or --from alone` name the new option.
- Package and MCP `serverInfo.version`: `2.2.0`.

## [2.1.0] - 2026-12-11

### Added

- `cpanel` target `{origin, user, path}`: `zks apply` upserts `NAME="value"` in an existing `.env*` file of a cPanel hosting account (HostGator included) through the cPanel UAPI (`Fileman::get_file_content`, then `Fileman::save_file_content`), with the same rules as the `dotenv` sink. The value travels only in the POST form body, never in a URL; both requests refuse redirects; a failed read writes nothing (`cpanel_read_failed`) and zks never creates the file; errors are `cpanel_failed` (HTTP status only), `cpanel_unreachable` and `missing_token`. Same approval dialog, trust (`cpanel:<user>@<origin>:<path>`) and audit as any other destination.
- cPanel API token capture: the token lives in the Keychain item `zks/cpanel_<user>_<host>` or `zks/cpanel_<user>_<host>_<port>`, one per cPanel account. `zks capture read --store zks/<that account>` is accepted only with `--origin https://<host>[:<port>]` as the name encodes it; a malformed `zks/cpanel_...` account is refused. `zks auth set` and `zks auth delete` take the account too; `zks auth status` and `zks doctor` keep their fixed list. The skill's Flow A has the cPanel steps (log in with the `cpanel` recipe, Security » Manage API Tokens, selectors found by snapshot).

### Changed

- The refusals of `zks capture read --store zks/...` and `zks auth set|delete` now also name cPanel token accounts. `capture fill`, `capture login`, `--from` and policy Keychain sources still refuse the service `zks`.
- Package and MCP `serverInfo.version`: `2.1.0`.

### Limits

- The `.env` file stays as plain text on a shared hosting disk; its mode is whatever cPanel gives it (zks cannot set `600` through UAPI); the read brings the whole remote file into zks memory (never printed).
- Nothing was run against a live cPanel server: the POST form body for `save_file_content` is not in the cPanel documentation, and the Manage API Tokens screen and its selectors were not verified. The hosting provider can disable API tokens, and team users cannot create them.
- A cPanel token account names its own server, so the origin pin ties the token to the server the sink sends it to; it does not limit which server an agent captures from.

## [2.0.1] - 2026-12-11

### Fixed

- `hostgator` login recipe: `https://portal.hostgator.com/login` now redirects to `https://www.hostgator.com/my-account/login`, so the recipe ended in `login_redirected` and its selectors matched nothing. Origin, URL and selectors (`#userLoginName`, `#password`, `button[type=submit]`) now match the live form. Still `verified: false`: the form was checked, a real login was not run.
- `zks help` listed 2 of the 8 login recipes.
- `package.json` still said `1.0.0` after the 2.0.0 changes, so `zks --version`, `zks doctor` and the install path reported `1.0.0`. The package and the MCP `serverInfo.version` are now `2.0.1`.

## [2.0.0] - 2026-11-15

### Added

- `zks mcp`: a stdio MCP server (protocol version `2024-11-05`) exposing zks as tools (`zks_version`, `zks_init`, `zks_validate`, `zks_plan`, `zks_inventory`, `zks_where`, `zks_auth_status`, `zks_audit_list`, `zks_audit_verify`, `zks_doctor`, `zks_capture_recipes`). Read-only tools work normally; `zks_apply`, `zks_rotate` and `zks capture login/read/fill` return a structured `not_approved` (exit code 3) because the server has no GUI dialog. Uses the same keychain, audit store, tool pins and trust store as the CLI.

## [1.0.0] - 2026-11-15

### Added

- Rate limiting: token bucket per provider with configurable policies (provider-api 60/min, apply 100/min, capture 20/min). Prevents abuse and provider rate limit exhaustion. Throws `rate_limited` (exit 1) when exceeded. Applied to every `apply` write through `checkRateLimit`.
- Audit log compression: gzip compression of text fields (target, environment, variable name, actor, project, provider version) in the SQLite audit store. Transparent on read; hash chain verification still works. Reduces audit log size by ~30-50%.
- `zks init --detect`: reads `.env.example`, `vercel.json`, `railway.toml`, `netlify.toml`, `docker-compose.yml` and drafts a `zks.policy.json` with targets and variables already wired to detected targets.
- Capture recipes: 8 recipes (`hostgator`, `cpanel`, `github`, `vercel`, `railway`, `supabase`, `netlify`, `cloudflare`) for `zks capture login --recipe NAME`, listed by `zks capture recipes`.
- Shell completions: `zks completions <bash|zsh|fish>` prints a completion script to source in your shell.

## [0.8.0] - 2026-11-14

### Changed

- A Vercel 401 or 403 now fails with `vercel_forbidden` instead of `vercel_failed`, and the message names the project and the team (or personal account) the `zks/vercel` token cannot reach, so the agent can capture a token with that scope. Other Vercel errors keep `vercel_failed`.

## [0.7.0] - 2026-11-13

### Added

- `zks where NAME [--policy FILE]`: finds every file in the project that names a variable (GitHub workflows, Compose, Dockerfiles, Railway, Vercel, Netlify, dotenv files, other CI configs, scripts, code) and splits them into `managed` (a policy target of NAME covers it), `unmanaged` (a destination zks does not know) and `consumers` (code and scripts that read it). Path and line only, never the line text or a value.
- `zks rotate NAME --check`: asks each destination of NAME and its derived variables for its last-modified time (metadata only) and compares it with the latest applied write in the audit: `current`, `stale`, `missing` or `unknown` (with a reason). No dialog, no write, no audit record; exit 0 only when every check is current. Works for non-generated variables too. Timestamps come from Vercel, GitHub, AWS SSM, AWS Secrets Manager, Netlify (when present), dotenv and Compose files; Railway, Supabase and Docker Swarm report `unknown`.

### Changed

- Options a command does not take now always say `option --X is not valid for <command>`.

## [0.6.0] - 2026-11-13

### Added

- `zks inventory`: every entry of a policy variable carries `renew`, how to replace its value, metadata only. `how: "rotate"` with the `zks rotate` command (for a derived value, the generated variable it comes from, plus `also`); `how: "source"` with the step for its source (Keychain item, 1Password reference, dotenv key, dialog, clipboard) and `then: "zks apply --only NAME"`; `how: "edit"` for literal values. zks never revokes the old value: `revoke` reminds you to delete it at the provider.

## [0.5.0] - 2026-11-13

### Added

- `zks capture file --store SERVICE/ACCOUNT PATH`: stores a downloaded key file (Google `.json`, Apple `.p8`) in a Keychain item exactly as read, then deletes the file. The file must be a regular, non-symlink UTF-8 text file of 1-65536 bytes inside `~/Downloads` or a current directory strictly below your home, never through a hidden directory (`.ssh`, `.aws`, `.git`), even when run from inside one, and never a file with other hard links. It always asks first (path, size, store); a denial or any failure keeps the file; a failed write restores the old item. Reports `length` and `fileDeleted`; audited as `capture-file` without the path. Errors `file_invalid`, `file_not_found`; the `zks` service is refused.
- `zks inventory --older-than <N>d` (N 1-3650): only entries last written more than N days ago, plus entries with no known write; adds `olderThanDays`.

### Changed

- The clipboard compare-before-clear compares raw bytes, so an unchanged non-UTF-8 clipboard is cleared too. `plan` describes the clipboard source as "the clipboard (cleared once used, if unchanged)".

## [0.4.0] - 2026-11-13

### Added

- `clipboard` source (`{"kind":"clipboard"}`): reads the macOS clipboard with `/usr/bin/pbpaste` at apply or run time, drops one trailing newline, and clears the clipboard with `/usr/bin/pbcopy` only if it still holds the value read (re-read and compared in constant time; something copied in between is left alone): `apply` clears it only once every write succeeded and reports `clipboardCleared` (kept after a failed write so a retry finds it); `run` clears it on read. Works with every destination, GitHub Actions included (sealed with the repository public key). Must be `sensitive: true`; only one variable per policy may use it; an empty clipboard is `source_missing`. An apply or rotate that uses a clipboard value, directly or through a `template`/`public-key`, always asks, even when every destination is trusted, and the dialog names it (`Reads the clipboard: <names>`).
- `zks capture clipboard --store SERVICE/ACCOUNT`: stores the clipboard in a Keychain item and then clears it if unchanged. Always asks before reading the clipboard (`zks: store the clipboard` for a new item, the replace dialog for an existing one); a denial reads nothing (exit 3, audited `denied`); a failed write restores the old value. Reports `length` and `clipboardCleared`; errors `clipboard_empty`, `clipboard_unavailable`. Audited as `capture-clipboard`; the `zks` service is refused.

## [0.3.0] - 2026-11-12

### Added

- `zks run [--policy FILE] [--only A,B] [--agent LABEL] -- <command> [args...]`: runs one command with the selected variables as environment variables of that child process only. The dialog opens on every run (Deny / Approve, never Always allow) and shows the executable, its full arguments, the working directory and each variable name with its source. Generated variables are skipped unless named, and naming one is a usage error. zks exits with the command's own exit code and forwards `SIGINT`, `SIGTERM` and `SIGHUP`. Each run is audited per variable (`action: "run"`), never with values or arguments.
- `zks capture login`: logs an ego-browser session into a website with a Keychain password the agent never sees (username as a plain `--user` flag; the password is read and typed inside the ego script like `fill --from`). The dialog opens on every login. Reports `loggedIn`, or `pending: 2fa|captcha|unknown` (exit 0) for the human to finish; leaving the origin is `login_redirected` with the final origin only. Audited as `provider: "capture"`, `sourceKind: "capture-login"`, target the origin, without the username.
- `zks capture recipes` and `--recipe NAME`: login recipes for `hostgator` and `cpanel` (`verified: false`: selectors from public documentation, confirmed on the first real run).
- Repository: Apache-2.0 license, `SECURITY.md`, `CONTRIBUTING.md`, Code of Conduct, CODEOWNERS and issue/PR templates; `main` and `develop` are protected (pull request, review and CI required).

## [0.2.0] - 2026-11-12

### Added

- Security hardening:
  - `sudo ./install.sh --system`: a root-owned, read-only install under `/usr/local/libexec/zks`, with an ownership check in `zks doctor`.
  - `gh`, `op`, `docker` and ego-browser are pinned by path and binary sha256 in `tools.json`. A changed binary is refused.
  - Both `npm ci` runs of `install.sh` are isolated from the user's npm config, cache and logs.
  - CycloneDX SBOM (`npm run sbom`, `sbom.cdx.json` in the install), `npm run deps:check` (exact versions, lockfile in sync, `npm audit`) and `npm audit signatures` in CI.
- `zks capture --isolated`: the secret step runs in a space zks opens in a separate ego-browser profile (`zks config set capture-profile`), without the agent's session, and closes afterwards.
- Sources:
  - `generate` formats `uuid`, `jwt-secret`, `password`, `rsa-private-key` and `ed25519-private-key`.
  - `template` (`${NAME}`, `${NAME:url}`) and `public-key`, both derived in memory in the same apply.
- `zks rotate NAME`: writes a new value of a generated variable and its derived variables to their targets. It always asks first and does not revoke the old value.
- `zks inventory`: shows which variable is in which destination and how old it is (audit metadata only).
- `plan` effects per provider (`effect` per operation and an `effects` summary).
- `zks doctor --fix`: repairs the modes of the zks config and state files and lists what it cannot fix.
- New destinations: `netlify`, `docker-swarm` (unix socket only), `compose` secret files and `dotenv` (`.env*` files, mode 600).

### Changed

- The `dotenv` **source** now decodes `\\`, `\"`, `\$`, `\n` and `\r` inside double-quoted values, the same escapes the `dotenv` destination writes. A double-quoted value that held one of these sequences literally now resolves to a different value.

## [0.1.0] - 2026-11-04

### Added

- The `zks` CLI with `init`, `validate`, `plan`, `apply`, `auth`, `audit`, `config` and `doctor`. The agent edits a policy of names, targets and sources; zks resolves values itself and never prints, logs or accepts them on the command line or in the policy.
- Sources: 1Password (`op`), macOS Keychain, a hidden prompt dialog, a local CSPRNG generator (`generate`) and dotenv files. Literal values are allowed only for non-sensitive variables.
- Native macOS approval dialog listing every write with its real destination. Denial, timeout or no GUI writes nothing and is audited as `denied`.
- Destinations: Vercel, AWS SSM Parameter Store, AWS Secrets Manager, GitHub Actions secrets and variables (REST API, sealed-box encryption), Railway and Supabase.
- Trusted destinations (Deny / Approve once / Always allow) in an HMAC-signed trust store, with `zks trust list|remove`.
- `zks capture read|fill`: zks's own ego-browser script reads web-issued tokens into the Keychain or fills a generated or stored password into one password input. zks provider tokens are captured only from pinned provider origins.
- Metadata-only audit log: append-only SQLite with a SHA-256 hash chain, a Keychain anchor, `zks audit list|verify|sync` and an optional HMAC-signed Google Sheets mirror.
- Hardening: zks ignores the caller's environment (`env -i`), ignores AWS `endpoint_url` and `gh` host config, rejects prototype keys and bounds the dialog size.
- `install.sh` and `uninstall.sh`, a global agent skill (`skill/SKILL.md`), a `~/AGENTS.md` rule, architecture and agent-flow docs, and CI.

[Unreleased]: https://github.com/mauroociappinaph/zk-secrets/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/mauroociappinaph/zk-secrets/compare/v0.9.0...v1.0.0
[0.9.0]: https://github.com/mauroociappinaph/zk-secrets/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/mauroociappinaph/zk-secrets/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/mauroociappinaph/zk-secrets/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/mauroociappinaph/zk-secrets/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/mauroociappinaph/zk-secrets/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/mauroociappinaph/zk-secrets/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/mauroociappinaph/zk-secrets/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/mauroociappinaph/zk-secrets/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/mauroociappinaph/zk-secrets/releases/tag/v0.1.0
