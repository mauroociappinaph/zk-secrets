# zks — secrets for AI agents that never see them

[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE) [![Release](https://img.shields.io/github/v/release/mauroociappinaph/zk-secrets)](https://github.com/mauroociappinaph/zk-secrets/releases/latest) [![CI](https://github.com/mauroociappinaph/zk-secrets/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/mauroociappinaph/zk-secrets/actions/workflows/ci.yml)

`zks` is a macOS CLI that writes secrets and env vars to Vercel, AWS SSM Parameter Store, AWS Secrets Manager, GitHub Actions, Railway, Supabase, Netlify, Docker Swarm, Compose secret files, local `.env` files and `.env` files of a cPanel hosting account **without the agent ever seeing a value**. The agent edits a policy file with names, targets and *sources* (1Password, Keychain, hidden dialog, generator, dotenv file). zks resolves each value itself, shows you one native approval dialog (or none, for a place you already chose to remember, for a while or always), writes straight to the provider, and records metadata only in a hash-chained audit log. With `zks capture`, the agent also obtains web-issued tokens and API keys itself in ego-browser without seeing them: zks's own browser script moves the value between the page and the Keychain. `zks run` hands secrets to one command and nothing else, and `zks deploy` publishes a Vercel project with one approval.

**In short**

| You want to | Use |
| --- | --- |
| Write secrets to your providers | `zks plan`, then `zks apply` |
| Stop approving the same thing | **Remember...** in the dialog: [places](#trusted-destinations) and [commands](#run) |
| Give a command its secrets | [`zks run`](#run) |
| Publish a Vercel project | [`zks deploy`](#deploy) (new: try it first on a throwaway project) |
| Take a token from a web page without seeing it | [`zks capture`](#web-token-capture) |
| Replace a generated secret everywhere | [`zks rotate`](#rotate) |
| Know where a key is used, or what was written | [`zks where`](#where), [`zks inventory`](#inventory), [`zks audit`](#audit) |

Free software under the [Apache License 2.0](#license): you may use, change and share it, also commercially, keeping the notices.

## What is guaranteed, and what is not

**Guaranteed by design**

- Secret values never appear in zks argv, environment, stdout, stderr, temp files or the audit log. Output is JSON metadata; any echoed secret is scrubbed. The one exception is `zks deploy`: the Vercel CLI only reads its token from a file, so the token is in a private temporary file while two of its commands run (see [Deploy](#deploy)). File destinations (`compose`, `dotenv`) are written through a mode-600 file in the destination directory that is renamed into place: that file is the destination, and it is removed if the write fails.
- zks rejects secret values on the command line (`--value`, `--secret`, `--token`, `--password`) and in the policy (`value` is only allowed when `sensitive: false`). Any `source` requires `sensitive: true`, so a resolved value can never go out as a readable plain variable.
- Nothing is written to a new destination until you click **Approve this time** or **Remember...** in a macOS dialog, written in plain words in the language of your Mac (see [What the approval dialogs say](#what-the-approval-dialogs-say)). The dialog lists every write with its real destination (Vercel project/team, AWS region/name/role/profile/encryption key, GitHub repo/environment, Railway ids, Supabase project, Netlify account/site/context, docker host and secret name, the absolute path of a Compose secret file, the absolute path of a dotenv file, the cPanel file path, server and account), marks what no remembered approval covers with `[NEW place]` or `[NEW value for this place]`, and is never truncated: at most 20 writes, 420 characters per line and 6000 in total per apply (`too_many_operations` / `dialog_too_long` otherwise). Denial, timeout or no GUI writes nothing and is audited as `denied`. See [Trusted destinations](#trusted-destinations).
- zks ignores the caller's environment: the launcher runs node through `env -i` with only `HOME`, `USER`, `LOGNAME`, `LANG`, a fixed `PATH` and the agent label, and zks empties `process.env` again before loading anything else. Variables such as `AWS_ENDPOINT_URL`, `HTTPS_PROXY`, `NODE_EXTRA_CA_CERTS`, `GH_HOST` or `XDG_CONFIG_HOME` cannot redirect a write, and `endpoint_url` in `~/.aws/config` is ignored.
- GitHub writes go from zks straight to `https://api.github.com` (secrets sealed with the repository's libsodium public key). The `gh` CLI is only asked for your login token (`gh auth token --hostname github.com`), so its config (hosts, `http_unix_socket`) cannot redirect a write.
- Provider tokens live in the macOS Keychain; AWS uses your existing SSO or profile credentials. With the vault on, the items you protect are encrypted and other programs of your user get only encrypted text from the Keychain (see [Vault](#vault) and its limits).
- `zks capture` reads a token from a web page (or fills a password into one) inside a script zks builds and pipes to `ego-browser nodejs`; the value goes straight between the page and `/usr/bin/security`, and zks prints only its length. zks provider tokens (`zks/vercel`, `zks/railway`, `zks/supabase`, `zks/netlify`, `zks/sheets-hmac`) are only captured from their pinned provider origin, and a cPanel API token (`zks/cpanel_<user>_<host>[_<port>]`) only from the `https://<host>[:<port>]` its name encodes. See [Web token capture](#web-token-capture).
- zks never looks `ego-browser`, `gh`, `op` or `docker` up on `PATH`: `install.sh` records `docker` only when it finds it on the fixed system path (`/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin`) and records their real paths and the sha256 of each binary in the read-only install (`tools.json`, covered by the integrity digest). zks runs a tool only while its binary still has that hash; a changed binary is refused with a stderr warning (`zks: gh changed since install (sha256 mismatch); rerun ./install.sh to pin the new binary`), the command reports the tool unavailable, and `zks doctor` shows `tools.pins.<tool>: "changed"`.

**Honest limits**

- Values transit the zks process memory briefly: read, send, zero. zks zeroes its buffers and disables core dumps, but it cannot stop the OS from paging memory to swap, and the short-lived JavaScript strings sent to provider APIs cannot be zeroed.
- An agent running as the **same macOS user** has the same file and Keychain access as you:
  - with the default user install, the install integrity check (`zks doctor`) is **tamper-evident, not tamper-proof**: it detects a modified install, it cannot prevent one. `sudo ./install.sh --system` makes the app, its node, the launcher and the manifest root-owned and read-only, so the user cannot modify them (see [System install](#system-install)); a same-user agent can still put another `zks` earlier on `PATH`, so agents should call `/usr/local/libexec/zks/bin/zks`;
  - Keychain items (provider tokens, the audit anchor) can be read with `/usr/bin/security find-generic-password -w` by any process of the same user, unless they are protected with [`zks vault`](#vault). The skill and `~/AGENTS.md` rule forbid this; they cannot enforce it. For a hard boundary, run the agent as a dedicated macOS user;
  - it can edit the files zks trusts after `env -i`: `~/.aws/config` (`credential_process`), `~/.config/gh` (the login token zks reads) and the Homebrew binaries on the fixed `PATH` (`/opt/homebrew/bin/gh`, `op`);
  - it can read the `trust-hmac` Keychain item and forge `~/.config/zks/trust.json`, so trusted destinations stop a confused or prompt-injected agent, not a same-user agent that attacks zks itself. With the vault on, zks believes only a protected `trust-hmac`, which no other program can read or make.
- The agent field of the audit log (`actorAgent`) is a **self-declared label** (`--agent`, `PI_SESSION_ID`, `AI_AGENT`); zks cannot authenticate who asked.
- The local hash chain, the Keychain anchor (`audit-head`) and the Sheet mirror make tampering with the audit log **evident, not impossible**.
- After the write, the provider's own access rules apply. Vercel `sensitive` variables and GitHub secrets cannot be read back; SSM SecureString and Secrets Manager values can be read by any principal with decrypt/read permission; Railway variables stay readable by every member of the Railway project.
- `zks capture` trusts the same-user agent to follow the skill: while a page shows a revealed token, or after a fill while the password field holds the value, the agent's own ego-browser session could read it. zks shrinks that window (it clicks the reveal itself, blanks the element, leaves the page on `about:blank` after every reveal click, and fills only password inputs), it cannot close it. The ego-browser runtime holds the value in memory while the script runs.
- The first capture into a `zks/*` token (`zks/vercel`, `zks/railway`, `zks/supabase`, `zks/netlify`, `zks/sheets-hmac`, `zks/cpanel_<user>_<host>[_<port>]`) needs no approval: only replacing an existing one does. The pinned origin limits it to the provider's own site, so an agent can only store a token that site issued to your logged-in session; a same-user agent could still store a token of its choosing there (same-user limit). A cPanel token account names its own server, so the pin does not pick the server: it only ties the token to the server the `cpanel` sink later sends it to (captured from `https://<host>[:<port>]`, sent only to that origin).
- File destinations (`compose`, `dotenv`) are plaintext files the same-user agent can read once written. Prefer **Approve this time** over **Remember...** for them: the agent can read the approved values back from that file. A remembered approval covers only the exact values you approved there (3.6.1); any other secret asks.
- `fill --from` decides "same origin, no dialog" from the local audit log, which a same-user process can rewrite (tamper-evident through `zks audit verify`, not tamper-proof). For a protected item the record also carries a proof made with the key of the vault, so an invented one asks.
- `tools.json` pins each tool by path and sha256: after upgrading `gh`, `op`, `docker` or ego-browser, rerun `./install.sh`, or zks refuses the changed binary and reports the tool unavailable (`zks doctor`: `"changed"`). The hash is checked once per zks process before the first run of each tool; a binary swapped between that check and the run is not caught (same-user limit).
- `zks run` hands the values to the command it starts: that process and everything it spawns can read, print or send them. See [Run](#run). `zks deploy` does the same with the build of your project. See [Deploy](#deploy).
- The Google Sheets audit is a **mirror**. The source of truth is the local log (`zks audit verify`) and the providers' own audit logs.

## Quick start

```sh
./install.sh                     # macOS, node >= 22.18; builds, tests and installs ~/.local/bin/zks
# Tokens: your agent creates them on the provider site and runs `zks capture` (no copy-paste).
# Without an agent: zks auth set vercel|railway|supabase (hidden dialog).
aws sso login                    # AWS uses your SSO/profile credentials
gh auth login                    # GitHub: zks reads this session's token and calls the API itself
cd my-app && zks init --project my-app
$EDITOR zks.policy.json          # names, targets, sources — never values
zks validate && zks plan
zks apply --only STRIPE_SECRET_KEY --target vercel-prod
```

A policy using every provider lives in [`zks.policy.example.json`](./zks.policy.example.json).

## What zks can do

Newest first; the full history is in [CHANGELOG.md](./CHANGELOG.md).

| Feature (version) | What it does | Where to read |
| --- | --- | --- |
| Verification code of a login (Unreleased) | `zks capture login` also types the 6-digit code of a site with two-step login, with the same approval; the agent never sees it | [Login](#login-capture-login) |
| Remember logins (3.7.0) | **Remember...** for one exact `zks capture login`, 15 minutes or 1 hour, and logins by name in the policy, so several accounts are approved in one dialog | [Login](#login-capture-login) |
| Confined build and folder checks (3.6.2) | The build of `zks deploy` runs in a macOS sandbox with no access to the Keychain, the zks folders, the Vercel token or your other logins; a remembered command also covers its whole project folder | [Deploy](#deploy), [Run](#run) |
| Remember exact values (3.6.1) | A remembered place covers only the values you approved there; any other secret, or another source for the same name, asks | [Trusted destinations](#trusted-destinations) |
| `zks deploy` (3.6.0) | Publish a commit on Vercel with one dialog: checks the output for secrets and source maps, publishes only when ready, and puts the previous version back when the health check fails. Not yet run against a real Vercel project | [Deploy](#deploy) |
| Remember a command (3.5.0) | One exact `zks run` command for 15 minutes or 1 hour | [Run](#run) |
| Remember for a time (3.4.0) | **Remember...** in the dialog: 15 minutes, 1 hour, 8 hours or always | [Trusted destinations](#trusted-destinations) |
| Dialogs in your language (3.3.0) | Plain words, in English or Spanish, following the language of the Mac | [What the approval dialogs say](#what-the-approval-dialogs-say) |
| Audit restore without lost records (3.2.0, 3.2.1) | `zks audit restore` replaces the log in one transaction, so other zks processes keep their records | [Audit](#audit) |
| `db-credential` source kind (3.0.0, hardened in 3.1.0) | Short-lived PostgreSQL/MySQL users with a TTL; admin password from the Keychain; `zks db-credential sweep` | [Sources](#sources) |
| Release policy (2.3.0) | `RELEASE_POLICY.md` with branch strategy and release checklist | [Release policy](./RELEASE_POLICY.md) |
| Git pre-commit hook (3.1.1; replaces the inert 2.3.0 Husky files) | `npm run hooks:install` enables `.githooks/pre-commit`, which runs the typecheck and the tests | [CONTRIBUTING](./CONTRIBUTING.md#development-setup) |
| hostinger login recipe (2.2.0) | hPanel login at `https://auth.hostinger.com/login`; reports `login_redirected` on success | [Capture recipes](#login-capture-login) |
| `cpanel` target (2.1.0) | Upsert `NAME="value"` in `.env*` files of cPanel hosting via UAPI Fileman; value travels in POST body, never in URL; token in Keychain `zks/cpanel_<user>_<host>[_<port>]` | [Targets / Providers](#providers) |
| `zks mcp` (2.0.0) | A stdio MCP server exposing zks as tools (`zks_version`, `zks_init`, `zks_validate`, `zks_plan`, `zks_inventory`, `zks_where`, `zks_auth_status`, `zks_audit_list`, `zks_audit_verify`, `zks_doctor`, `zks_capture_recipes`); `zks_apply`, `zks_rotate` and `zks capture` return `not_approved` because the server has no GUI dialog | [MCP](#mcp) |
| Site password rules (2.2.0) | `zks capture fill --generate-password LENGTH [--symbols CHARS]`: a password with an upper, a lower, a digit and a symbol, symbols only from the set the site accepts (Hostinger's hPanel root password) | [Web token capture](#web-token-capture) |
| Shell completions (1.0.0) | `zks completions bash`, `zsh` or `fish` prints a completion script to source in your shell | [Commands](#commands) |
| Capture recipes (1.0.0) | 9 recipes (`hostgator`, `cpanel`, `github`, `vercel`, `railway`, `supabase`, `netlify`, `cloudflare`, `hostinger`) for `zks capture login --recipe NAME` | [Login](#login-capture-login) |
| `init --detect` (1.0.0) | reads `.env.example`, `vercel.json`, `railway.toml`, `netlify.toml`, `docker-compose.yml` and drafts a `zks.policy.json` with targets and variables already wired | [Quick start](#quick-start) |
| Audit log compression (1.0.0) | gzip compression of text fields (target, environment, variable name, actor, project, provider version) in the SQLite audit store; transparent on read; hash chain verification still works; reduces audit log size by ~30-50% | [Audit](#audit) |
| Rate limiting (1.0.0) | token bucket per provider with configurable policies (provider-api 60/min, apply 100/min, capture 20/min); throws `rate_limited` when exceeded; applied to every `apply` write | [Apply](#commands) |
| Vercel scope errors (0.8.0) | a Vercel 401/403 is `vercel_forbidden` and names the project and the team (or personal account) the `zks/vercel` token cannot access, so the agent captures a token with that scope instead of stopping | [Providers](#providers) |
| Rotate check (0.7.0) | `zks rotate NAME --check`: asks each destination when it last changed (metadata only) and marks it `current`, `stale`, `missing` or `unknown` against the last audited write | [Rotate --check](#rotate---check) |
| Where (0.7.0) | `zks where NAME`: every project file that names a key (workflows, Compose, Dockerfile, Railway, Vercel, Netlify, dotenv files, other CI, scripts, code), split into places zks manages, places it does not know and consumers; paths and line numbers only, never a line | [Where](#where) |
| File (0.5.0) | `zks capture file --store SERVICE/ACCOUNT PATH`: a downloaded key file (Google `.json`, Apple `.p8`) from `~/Downloads` or the project into the Keychain, then the file is deleted; always asks; never deleted on failure | [File capture](#file-capture) |
| Clipboard (0.4.0) | `{"kind":"clipboard"}` source (to any destination, GitHub Actions included) and `zks capture clipboard --store SERVICE/ACCOUNT`; always asks, even for trusted destinations; the clipboard is cleared after reading only if unchanged | [Sources](#sources), [Clipboard capture](#clipboard-capture) |
| Login (0.3.0) | `zks capture login` with recipes (`hostgator`, `cpanel`): the agent's browser logs in with a Keychain password it never sees | [Login](#login-capture-login) |
| Run (0.3.0) | `zks run -- <command>`: the selected secrets exist only in that child process; a dialog, unless you remembered that exact command for 15 minutes or 1 hour (3.5.0) | [Run](#run) |
| Destinations | `netlify`, `docker-swarm` (unix socket only), `compose` secret files, `dotenv` (`.env*` files, mode 600) | [Providers](#providers) |
| Lifecycle | `zks rotate NAME`, `zks inventory`, `plan` effects per provider, `zks doctor --fix` | [Rotate](#rotate), [Inventory](#inventory), [Plan effects](#plan-effects), [Doctor --fix](#doctor---fix) |
| Sources | `generate` formats (`uuid`, `jwt-secret`, `password`, `rsa-private-key`, `ed25519-private-key`), `template` (`${NAME}`, `${NAME:url}`) and `public-key` derived in memory | [Sources](#sources) |
| Capture | `--isolated`: the browser script runs in a separate ego-browser profile without the agent's session | [Isolated capture](#isolated-capture---isolated) |
| Hardening | `sudo ./install.sh --system` root-owned install; `gh`, `op`, `docker`, ego-browser pinned by sha256; both `npm ci` runs isolated from your npm config; SBOM and `npm audit` on every install and in CI | [System install](#system-install), [Supply chain](#supply-chain) |

What comes next, and in which order, is the queue at the end of [RELEASE_POLICY.md](./RELEASE_POLICY.md). Older ideas are in [`odd/tasks/zks-v2.md`](./odd/tasks/zks-v2.md).

## Commands

```text
zks init [--policy FILE] [--project NAME] [--detect]   Create a zks.policy.json template; --detect reads .env.example,
                                            vercel.json, railway.toml, netlify.toml, docker-compose.yml and drafts
                                            targets and variables automatically
zks validate [--policy FILE]                Check the policy
zks plan [--policy FILE] [--only A,B] [--target t1,t2]
                                            List the writes apply would make (no network)
zks apply [--policy FILE] [--only A,B] [--target t1,t2] [--agent LABEL]
                                            Ask for approval, then write values to providers
zks rotate NAME [--target t1,t2] [--policy FILE]
                                            Write a NEW value of a generated variable to its targets
                                            and its derived variables; always asks (no revocation)
zks rotate NAME --check [--target t1,t2] [--policy FILE]
                                            When each destination of NAME (and its derived variables)
                                            last changed vs the last audited write: current, stale,
                                            missing or unknown; read-only, exit 0 only if all current
zks run [--policy FILE] [--only A,B] [--agent LABEL] -- <command> [args...]
                                            Run one command with the variables as its env vars only;
                                            asks (shows command, args, dir, names) unless you chose
                                            "Remember..." for this exact command (15 minutes or 1 hour);
                                            exits with the command's code and prints nothing of its own
zks deploy [--policy FILE] [--agent LABEL]  Publish the current commit in production on Vercel ("deploy" in
                                            the policy); always asks; builds without the token, checks the
                                            output, uploads, promotes, checks and restores if it fails
zks inventory [--project P] [--policy FILE] [--older-than <N>d]
                                            Which variable is in which destination and how old
                                            (audit log metadata, no network); --older-than keeps
                                            writes older than N days (1-3650) and never-written ones
zks where NAME [--policy FILE]              Every project file that names NAME: managed, unmanaged
                                            and consumers (paths and line numbers, never a line)
zks auth status                             Show which provider tokens are in the Keychain
zks auth set <vercel|railway|supabase|netlify|sheets-hmac|cpanel_<user>_<host>[_<port>]>
                                            Store a token through a hidden dialog
zks auth delete <vercel|railway|supabase|netlify|sheets-hmac|cpanel_<user>_<host>[_<port>]>
zks capture read --space ID --page LABEL --selector CSS --store SERVICE/ACCOUNT [--click SELECTOR] [--origin ORIGIN]
                                            In an ego-browser page: click, read the token element
                                            into the Keychain, blank it (value never shown)
zks capture fill --space ID --page LABEL --selector CSS (--store SERVICE/ACCOUNT (--generate BYTES
                 | --generate-password LENGTH [--symbols CHARS]) | --from SERVICE/ACCOUNT) --origin ORIGIN
                                            Fill a new random (16-128 bytes), a new password (12-128
                                            characters, symbols only from --symbols) or a stored
                                            password into one password input of an ego-browser page;
                                            --from into another origin than the item came from asks first
zks capture read --isolated --url URL --selector CSS --store SERVICE/ACCOUNT [--click SELECTOR] --origin ORIGIN
zks capture fill --isolated --url URL --selector CSS (--store SERVICE/ACCOUNT (--generate BYTES
                 | --generate-password LENGTH [--symbols CHARS]) | --from SERVICE/ACCOUNT) --origin ORIGIN
                                            Same, in a space zks opens itself in the capture-profile
                                            (not the agent's session) at URL, closed afterwards
zks capture login --origin ORIGIN --url URL --user USERNAME --user-selector CSS --password-selector CSS
                  --submit-selector SELECTOR --from SERVICE/ACCOUNT [--success-selector CSS] [--recipe NAME]
                  [--agent LABEL] (--isolated | --space ID --page LABEL)
                  [--totp-from SERVICE/ACCOUNT --code-selector CSS [--code-submit-selector SELECTOR]]
                                            Log the browser into a site with a stored password
                                            (never shown); asks first, unless you remembered that login;
                                            --totp-from: also makes and types its verification code
zks capture login --name NAME [--with NAME,NAME] [--policy FILE] [--agent LABEL] (--isolated | --space ID --page LABEL)
                                            Same, for logins declared in the policy; one dialog can
                                            cover several accounts
zks capture clipboard --store SERVICE/ACCOUNT
                                            Store the macOS clipboard in a Keychain item, then clear it
                                            if unchanged; always asks first
zks capture file --store SERVICE/ACCOUNT PATH
                                            Store a downloaded key file (~/Downloads or the project)
                                            in a Keychain item, then delete it; always asks first
zks capture recipes                         List login recipes (hostgator, cpanel, github, vercel,
                                            railway, supabase, netlify, cloudflare, hostinger)
zks audit list [--limit N] [--project P]    Show audit records (metadata only)
zks audit verify                            Check the audit hash chain
zks audit sync                              Push pending audit records to Google Sheets
zks audit import --input FILE               Append exported records that continue the local hash chain (asks first)
zks audit backup --output FILE              Tarball of audit.db, trust.json and the Keychain anchor
zks audit restore --input FILE              Restore a backup after verifying its chain and trust.json (asks first); verifies the backup first, then replaces the rows in one SQLite transaction on the live audit.db, committed after the anchor and trust.json are written. The full-chain verifications (the backup, the live log against the Keychain anchor) run before the write lock is taken, so the lock covers only O(1) head checks, the row writes, the Keychain anchor and trust.json writes, and COMMIT; a restore of a very large log does not stall a concurrent zks process on verification (3.2.1). A concurrent zks process waits up to 5 s (busy timeout); if the restore holds the lock longer (e.g. a Keychain prompt) its audit append fails loudly (`database is locked`) and is never written to a lost file. After the COMMIT the committed log is fully verified outside the lock; if it does not verify, restore exits 1 with `error.code` `restore_unverified` (`restored: true`) and writes nothing more. If the log changed after you approved, nothing is changed. If a later step fails, the log and trust.json are put back and the Keychain anchor returns to its old value (it moves up to the log's head only when the log verified against that anchor and had records after it; a log that already disagreed with its anchor stays flagged by `zks audit verify`)
zks vault status                            Say which Keychain items other programs can read (names only)
zks vault on                                Make the key of the vault; new items, the trust key and the audit
                                            anchor of zks are protected from then on
zks vault protect SERVICE/ACCOUNT... | --all [--except SERVICE/ACCOUNT,...]
                                            Encrypt items so that only zks can read them
zks vault unprotect SERVICE/ACCOUNT...      Make them readable by every program again (always asks)
zks vault unlock                            After an upgrade: macOS asks once for your login password
zks trust list                              Show trusted destinations, the values each one covers, and remembered commands
zks trust remove <key>                      Stop trusting a destination (every value) or command (no dialog needed)
zks db-credential sweep NAME [--all]        Drop expired zks database users of NAME; --all revokes all (asks)
zks config show
zks config set sheets-webhook <url>         Apps Script /exec URL for the audit mirror
zks config unset sheets-webhook
zks config set capture-profile <profileId>  Separate ego-browser profile for capture --isolated
zks config unset capture-profile
zks doctor [--fix]                          Check tools, tokens, audit and install integrity;
                                            --fix creates/chmods ~/.config/zks, ~/.local/state/zks
                                            (700) and their files (600) and lists what it cannot fix
zks completions <bash|zsh|fish>             Print a shell completion script to source in your shell
zks mcp                                      Start a stdio MCP server exposing zks as tools
                                            (init, validate, plan, inventory, where, auth_status,
                                             audit_list, audit_verify, doctor, capture_recipes,
                                             version; apply and capture require a terminal dialog)
zks --version | zks help
```

## Providers

| `provider` | Writes | Credentials | Required fields | Optional fields |
|---|---|---|---|---|
| `vercel` | project env var, type `sensitive` or `plain` | `zks/vercel` (`zks capture` or `zks auth set vercel`) | `projectId`, `environments` | `teamId`, `gitBranch` |
| `aws-ssm` | parameter `<prefix><NAME>`, `SecureString` or `String` | AWS SSO / profile, optional `roleArn` | `region`, `prefix` (`/a/b/`, at most 200 characters) | `profile`, `roleArn`, `kmsKeyId` |
| `aws-sm` | secret `<prefix><NAME>` (new version or create) | AWS SSO / profile, optional `roleArn` | `region`, `prefix` (`a/b/`, at most 200 characters) | `profile`, `roleArn`, `kmsKeyId` |
| `github` | Actions secret (sensitive, sealed-box encrypted) or variable (plain), through `api.github.com` | `gh auth login` (zks reads the token with `gh auth token`) | `repo` (at most 100 characters) | `environment` |
| `railway` | service or shared variable | `zks/railway` (`zks capture` or `zks auth set railway`) | `projectId`, `environmentId` | `serviceId`, `tokenType`, `skipDeploys` |
| `supabase` | Edge Functions secret | `zks/supabase` (`zks capture` or `zks auth set supabase`) | `projectRef` (20 lowercase alphanumerics) | — |
| `netlify` | account (or site) env var for one deploy context, `is_secret` when sensitive | `zks/netlify` (`zks capture` or `zks auth set netlify`) | `accountId`, `context` (`all`, `production`, `deploy-preview`, `branch-deploy`, `dev`) | `siteId` |
| `docker-swarm` | Swarm secret `NAME` (`docker secret create NAME -`, value on stdin) | the docker CLI pinned in `tools.json`, talking only to `host` | — | `host` (`unix:///path` to a real socket, passed as `docker --host`; no `ssh://`; docker contexts and `~/.docker/config.json` are ignored), `replace` |
| `compose` | file `<dir>/<NAME>` (mode `600`, `dir` `700`) for Compose `secrets: <name>: file:` | — | `dir` (relative to the current directory, or absolute) | — |
| `dotenv` | `NAME="value"` in a local `.env*` file (mode `600`), other lines kept | — | `path` (relative to the current directory, or absolute; file name `.env*`) | — |
| `cpanel` | `NAME="value"` in an existing `.env*` file of a cPanel account, through the cPanel UAPI (`Fileman`), other lines kept | `zks/cpanel_<user>_<host>` or `zks/cpanel_<user>_<host>_<port>` (a cPanel API token; `zks capture read` with `--origin https://<host>[:<port>]`, or `zks auth set cpanel_<user>_<host>[_<port>]`) | `origin` (`https://<host>[:port]`, lower-case host, no path, at most 96 characters), `user` (cPanel account name: lower-case letters and digits, starting with a letter), `path` (absolute, file name `.env*`, no `.` or `..` segment, at most 200 characters) | — |

Rules: Vercel sensitive variables cannot target `development`; a Vercel 401 or 403 fails with `vercel_forbidden`, naming the project and the team (or personal account) the `zks/vercel` token cannot reach: capture a token whose scope includes it (other Vercel errors are `vercel_failed`); Supabase rejects names starting with `SUPABASE_`. Netlify: a missing variable is created; an existing one gets the value for `context`; a sensitive value is refused (`netlify_not_secret`, nothing written) when the existing variable is not secret. Docker Swarm secrets are immutable: an existing one fails with `secret_exists` unless the target sets `replace: true`, which runs `docker secret rm` then `create` (a secret still used by a service cannot be removed: `docker_failed`); without docker in `tools.json` the write fails with `docker_unavailable`. A `unix://` host must point to a real socket, not a symlink: zks lstats the path before running docker and refuses a symlink, a missing path or a non-socket with `docker_host_invalid` (nothing runs); on Docker Desktop `/var/run/docker.sock` is a symlink, so use the real socket path, e.g. the one `docker context inspect` shows under your home (`unix:///Users/you/.docker/run/docker.sock`). `ssh://` hosts are not accepted because docker resolves them through your ssh client config, which a same-user agent can edit; `tcp://` hosts are not accepted because the sink has no TLS certificates and the value would travel as plain HTTP. Limit: a socket under your home is still replaceable by a same-user agent (same-user limit as the `node` and `npm` files noted in [System install](#system-install)). Docker secret names must start and end with a letter or digit. `compose` refuses a `dir` or file that is a symlink (`symlink_refused`) and an existing `dir` others can access (`insecure_dir`, run `chmod 700`); it never changes an existing directory's mode. `dotenv` replaces the first definition of `NAME` in place (keeping `export`, and a quoted value spanning several lines as a whole), drops later definitions, appends it when missing, and rewrites the file atomically (mode-600 file in the same directory, renamed into place); it escapes `\`, `"`, newline, carriage return and `$` (`\\`, `\"`, `\n`, `\r`, `\$`, as shells, python-dotenv, Compose and dotenv-expand read them; the zks `dotenv` source decodes the same five escapes inside double quotes), keeps every other line byte for byte with its own line ending, refuses a symlinked file (`symlink_refused`), refuses a file that is not UTF-8 text (`file_not_utf8`, nothing written) and does not create missing directories (`file_write_failed`). It is a different thing from the `dotenv` source, which keeps its relative-only rule. `cpanel` reads the file with `GET <origin>/execute/Fileman/get_file_content` (only `dir`, `file` and the two charset names in the URL), updates it with the same rules as `dotenv`, and saves it with `POST <origin>/execute/Fileman/save_file_content`: the value travels only in the form body, never in a URL, and there is no fallback to a query string; the token goes in the `Authorization: cpanel <user>:<token>` header. The file must already exist: when the read fails nothing is written (`cpanel_read_failed`: create the file, empty, in cPanel File Manager and check the token); zks never creates it. Both requests refuse redirects; a write that does not succeed is `cpanel_failed` with the HTTP status only (never the server's error text), a network failure is `cpanel_unreachable`, and without the token the write fails with `missing_token` naming the Keychain item. Limits: the `.env` file stays as plain text on a shared hosting disk; its mode is whatever cPanel gives it (zks cannot set `600` through UAPI); the read brings the whole remote file into zks memory (never printed); the cPanel documentation lists `save_file_content` only as GET with query parameters, so the POST form body is unverified, and nothing was run against a live cPanel server; the hosting provider can disable API tokens. Variable names `__proto__`, `constructor` and `prototype` (any case) are reserved.

## Sources

| `source.kind` | Where the value comes from | Use when |
|---|---|---|
| `op` | `op read <ref>` (1Password CLI) | the value is in 1Password; the `op://` reference is not secret |
| `keychain` | macOS Keychain item `service`/`account` | the value is already in the Keychain |
| `prompt` | hidden macOS dialog | the human types or pastes it |
| `clipboard` | macOS clipboard (`/usr/bin/pbpaste`), one trailing newline dropped, then cleared with `/usr/bin/pbcopy` if unchanged | the human already copied the value; one variable per policy; always asks |
| `generate` | local CSPRNG; `format` (below), default `random` with `bytes` 16–512, `base64url` or `hex` | a new key, password or keypair; **rotates on every apply** |
| `dotenv` | a dotenv file read by zks (`path`, optional `key`) | migrating an existing `.env` file |
| `public-key` | SPKI PEM public key of another variable's generated private key (`of`) | publishing the verifying half of a keypair |
| `template` | built in memory from other variables (`template`) | `DATABASE_URL` from user, password and host |
| `db-credential` | a short-lived PostgreSQL or MySQL user created on demand; the value is its connection URL | temporary database access with a TTL; a new user on every `apply` |
| *(none)* `value` | literal in the policy | only `sensitive: false` env vars |

`generate` formats:

| `format` | Value | Options |
|---|---|---|
| `random` (default) | `bytes` random bytes in `encoding` | `bytes` 16–512 (32), `encoding` `base64url`\|`hex` |
| `uuid` | UUID v4 | — |
| `jwt-secret` | 64 random bytes, base64url (an HS256/HS512 key) | — |
| `password` | at least one character of each enabled class, characters chosen uniformly (rejection sampling) | `length` 12–128 (32); `lower`, `upper`, `digits`, `symbols` booleans (all `true`), at least one enabled; symbols are `!#$%&()*+,-./:;<=>?@[]^_{\|}~` |
| `rsa-private-key` | PKCS#8 PEM | `bits` 2048\|3072\|4096 (3072) |
| `ed25519-private-key` | PKCS#8 PEM | — |

`db-credential` format (3.1.0; the 3.0.0 `password` field and `DB_ADMIN_*` variables were removed):

| Field | Required | Description |
|---|---|---|
| `engine` | no | `"postgres"` (default) or `"mysql"` |
| `database` | yes | database name |
| `host` | yes | database host |
| `port` | no | integer, default 5432 (postgres) or 3306 (mysql) |
| `username` | yes | admin user zks connects as, e.g. `postgres` or the Supabase pooler user `postgres.<ref>` |
| `admin` | yes | `{ "service", "account" }` of the Keychain item holding the admin password; the policy never holds it |
| `ttl` | no | `90s`, `30m`, `1h`, `1d` (default `1h`) |
| `grants` | no | `"read"` (default): `SELECT`; `"write"`: `SELECT, INSERT, UPDATE, DELETE`, the same on both engines |
| `tls` | no | `"require"` (default): TLS with certificate and host name verification; `"disable"`: only for `localhost` or `127.0.0.1` |
| `ca` | no | relative path to a PEM CA bundle inside the project (same containment rules as `dotenv` paths, symlinks resolved); the admin connection (apply, rotate and `sweep`) trusts it **instead of** Node's default CA store for that connection, and still verifies the host name. Only valid with `tls: "require"`. A file that is missing, not a regular file, or larger than 1 MiB is refused |
| `urlParams` | no | object of string → string: the query parameters of the delivered URL, replacing the default TLS ones. Keys match `^[A-Za-z][A-Za-z0-9_.-]{0,63}$`; values are printable ASCII without `&`, `#` or spaces, at most 256 characters, and are percent-encoded. The key list is closed and exact (case-sensitive); any other key is a policy error that names the allowed ones (a case variant suggests the exact key). PostgreSQL: `sslmode`, `sslrootcert`, `sslaccept`, `application_name`, `connect_timeout`, `pgbouncer`, `connection_limit`, `pool_timeout`, `schema`, `statement_cache_size`, `sslcert`. MySQL: `ssl-mode`, `sslaccept`, `ssl`, `connection_limit`, `pool_timeout`, `connectTimeout`, `charset`, `timezone`, `sslcert`, `connect_timeout`, `socket_timeout`. It is closed on purpose: clients interpret unknown keys in ways zks cannot vet (mysql2 copies every key into its options, e.g. `socketPath`; Prisma has `socket`; libpq has `host` and `options`); to use another key, open an issue so it can be reviewed and added. With `tls: "require"` every TLS key present must verify and one must be present: PostgreSQL needs `sslmode=verify-full` (and `sslaccept=strict` if given), or, with `"client": "prisma"`, Prisma's form `sslmode=require` with `sslaccept=strict`; MySQL needs each of `ssl-mode`, `sslaccept` and `ssl` that appears to be `VERIFY_IDENTITY`, `strict` and JSON with `rejectUnauthorized` and `verifyIdentity` both `true`, and at least one of them. Anything else (including `{}`) is a policy error |
| `client` | no | `"prisma"`: the URL is used by Prisma's Rust engine (the Prisma 6 app, or the Prisma CLI), which treats `verify-full` as `prefer` and checks nothing. zks then delivers `sslmode=require&sslaccept=strict` by default, the only form that engine verifies, and `urlParams` must keep that form. PostgreSQL with `tls: "require"` only. Without it, `sslmode=require` is refused, because libpq clients do not verify with `require` |

On every `apply` zks reads the admin password from the Keychain, drops the zks users of that database whose TTL passed, creates a new user `zks_<database>_<12 hex>` and writes its **connection URL** to the targets (`postgresql://…?sslmode=verify-full` or `mysql://…?ssl-mode=VERIFY_IDENTITY`). Neither the SQL nor any password is printed.

- **PostgreSQL** enforces the TTL with `VALID UNTIL`: the role cannot log in after it. Sessions already open stay open until the next sweep ends them.
- **MySQL** has no time-based account expiry, so zks first schedules a one-shot event (on the server's clock) that drops the user and ends its open sessions at the TTL, then creates the user (`DROP USER` alone would leave a pooled connection working). It needs `event_scheduler=ON`; when it is off zks refuses to create the user (`db_expiry_unavailable`) instead of leaving a credential that never expires. `GRANT` escapes `_` and `%`, so `app_x` never grants `appyx`.
- `zks db-credential sweep NAME` drops the expired users of variable `NAME` now and ends their open sessions (on MySQL also the sessions of this variable's users whose account the expiry event already dropped; best effort, needs `CONNECTION_ADMIN`); `--all` revokes every one, expired or not, after a dialog. Users that could not be dropped are listed in `failed` and the command exits 1. Every sweep is audited (3.2.0): one `revoke` record per dropped user (`applied`) and per failed user (`failed`, with the driver's error code), and a `denied` record when the `--all` dialog is refused; `target` is `<engine>:<database>@<host>`, `environment` is `all` or `expired`, `providerVersion` names the user (`user=zks_…`, a generated name, not a secret) except on the `denied` record, and no record holds a password or URL. The housekeeping sweep inside `apply` is not audited: it is not a human action.
- Housekeeping failures never block the credential, but they are reported (3.1.1). When the admin cannot list the expired users, or a user cannot be dropped, `apply` still exits 0 and writes the credential, and its output gains a top-level `warnings` array of `{ "variable", "code", "message" }`: `db_sweep_failed` (listing failed, with the driver's error code) and `db_drop_failed` (one per user, naming the user and the code). The field is present only when non-empty; every other field and exit code is unchanged, and a message never holds a password, URL or driver text. `zks run` does not print JSON (the child owns stdout), so it writes the same object as one line on stderr, prefixed `zks: `, e.g. `zks: {"warnings":[...]}`. Run `zks db-credential sweep NAME` to see and retry the failure.
- User names are `zks_<first 8 letters of the database><6-hex tag of the exact database name and the variable>_<12 hex>`, so a sweep only ever matches the users of that variable on that exact database. Through Supabase's pooler (`*.pooler.supabase.com`) the URL carries the `.<ref>` suffix of the admin user, which the pooler needs to route the login.
- TLS verifies the certificate against Node's CA store and the host name (`verifyIdentity` on MySQL). A database behind a provider-private CA (Supabase direct connections, RDS, Cloud SQL) needs `ca`: its PEM file **replaces** Node's default CA store for zks's own admin connection (include every root that server needs), and a certificate for another host name is still refused. A missing, unreadable or outside-the-project file is an error that never prints its contents.
- `urlParams` only shapes the **delivered URL**, for the client that will use it. It does not change how zks itself connects (that is `tls` and `ca`). Without it the URL carries `sslmode=verify-full` (PostgreSQL) or `ssl-mode=VERIFY_IDENTITY` (MySQL), which Node MySQL clients ignore. Recipes:

| Client | `urlParams` |
|---|---|
| libpq ≥ 16 (`psql`, `psycopg`, most non-Node drivers) with a public or system-trusted CA | `{ "sslmode": "verify-full", "sslrootcert": "system" }` |
| node-postgres (`pg`) | none needed: the default `sslmode=verify-full` is right (a private CA still goes in Node's `NODE_EXTRA_CA_CERTS` or the client's `ssl.ca`) |
| Prisma (PostgreSQL) | Prisma 7 (driver adapter, node-postgres underneath): keep the default URL (`sslmode=verify-full`) for the app; for the CLI (`migrate`, `db push`), which treats `verify-full` as `prefer` and checks nothing, rewrite the URL in `prisma.config.ts` to `sslmode=require&sslaccept=strict`. Prisma 6 and earlier (Rust engine for the app too): set `"client": "prisma"` and leave `urlParams` out (or keep `{ "sslmode": "require", "sslaccept": "strict" }`). That pair verifies the certificate and the host name only in Prisma; libpq clients (`psql`, `psycopg`) would just encrypt, which is why zks refuses `sslmode=require` without `"client": "prisma"`. A private CA goes in `SSL_CERT_FILE` on the Prisma command, or in `sslcert` (Prisma reads only the first certificate in that file; node-postgres would take `sslcert` as a client certificate) |
| Prisma (MySQL) | `{ "sslaccept": "strict" }` |
| mysql2 | `{ "ssl": "{\"rejectUnauthorized\":true,\"verifyIdentity\":true}" }` (mysql2 parses the value as JSON into its TLS options; without `verifyIdentity` it does **not** check the host name) |

MySQL with `tls: "require"` needs a DNS `host`, not an IP literal: mysql2 cannot verify an IP address before login (it compares it with `localhost`). In 3.1.0 such a policy was checked the same way, so a real certificate failed and a `DNS:localhost` certificate was accepted; the policy is now refused with "use the DNS name in the server certificate".



```json
"DATABASE_URL": { "sensitive": true, "source": { "kind": "db-credential", "engine": "postgres", "database": "myapp", "host": "db.internal", "username": "postgres", "admin": { "service": "myapp-db", "account": "postgres" }, "ttl": "1h" }, "targets": ["vercel-prod", "aws-ssm-prod"] }
```

An option another format does not use is an `invalid_policy` issue (`variables.X.source.length: is not valid for format "uuid"`).

```json
"SESSION_SECRET": { "sensitive": true, "source": { "kind": "generate", "format": "jwt-secret" }, "targets": ["vercel-prod"] },
"DB_PASSWORD":    { "sensitive": true, "source": { "kind": "generate", "format": "password", "length": 40, "symbols": false }, "targets": ["railway-prod"] },
"SIGNING_KEY":     { "sensitive": true,  "source": { "kind": "generate", "format": "ed25519-private-key" }, "targets": ["ssm-prod"] },
"SIGNING_KEY_PUB": { "sensitive": false, "source": { "kind": "public-key", "of": "SIGNING_KEY" }, "targets": ["vercel-prod"] },
"DATABASE_URL": {
  "sensitive": true,
  "source": { "kind": "template", "template": "postgres://${DB_USER}:${DB_PASSWORD:url}@${DB_HOST}/app" },
  "targets": ["vercel-prod"]
}
```

`clipboard` is read at `apply` (or `run`) time, after the approval dialog and never at `plan`; an empty clipboard is `source_missing` (`the clipboard is empty`) and nothing is written. An `apply` or `rotate` whose writes use a clipboard value, directly or through a `template` or `public-key`, always opens the approval dialog, even when every destination is trusted ("Remember..." never skips it); the dialog adds `This reads the clipboard: <names>.` The clipboard is cleared only if it still holds the value zks read: zks reads it again, compares in constant time and calls pbcopy only when it is unchanged, so something you copied in between is left alone. `apply` clears it only once every write succeeded and reports `clipboardCleared` (`false` after a failed write, so a retry still finds the value, or when the clipboard changed: clear it yourself if you give up); `run` clears it as soon as it is read. It works with every destination; for GitHub Actions the value is sealed with the repository public key like any other source:

```json
"targets":   { "gh": { "provider": "github", "repo": "acme/web" } },
"variables": { "API_KEY": { "sensitive": true, "source": { "kind": "clipboard" }, "targets": ["gh"] } }
```

Derived values (`public-key`, `template`) are computed in memory during the same `apply` as the values they use: every variable is resolved once, dependencies first, so `DB_PASSWORD` above is generated once and the same bytes reach both its own target and `DATABASE_URL`. `plan` and the dialog show `generate password(40)`, `public-key of SIGNING_KEY` and `template(DB_USER, DB_PASSWORD, DB_HOST)`, never values.

Source rules:

- Every `source` needs `"sensitive": true`, except `public-key`, which may be `"sensitive": false`. Only a literal `value` or a `public-key` can be non-sensitive.
- `public-key`: `of` names a variable whose source is `generate` with format `rsa-private-key` or `ed25519-private-key`.
- `template`: 1–2000 characters; `${NAME}` inserts NAME's value as is, `${NAME:url}` percent-encodes it (`encodeURIComponent`), `$${` is a literal `${`. It must reference at least one variable; an unknown variable, a reference to itself or a cycle (`A -> B -> A`) is an `invalid_policy` issue.
- A selection (`--only`, `--target`) that writes a derived variable must also write every generated variable it is derived from, otherwise zks would write a value derived from a key or password stored nowhere (`selection: DATABASE_URL uses DB_PASSWORD, a generated value this selection does not write; select it too`, exit 2). Non-generated dependencies (Keychain, 1Password, literals) are read even when not selected.
- `keychain`: `service` and `account` match `^[A-Za-z0-9_.-]{1,128}$`; the service `zks` (in any case) is reserved for zks's own tokens.
- `dotenv`: `path` is a relative `.env*` file inside the project (for example `.env.production` or `apps/web/.env.local`): ASCII, no `..`, no absolute path, at most 200 characters. `plan` and the dialog show it resolved to an absolute path; zks reads the resolved real path it checked.
- `op`: `ref` is `op://` followed by printable ASCII without spaces, at most 200 characters.

Each command refuses options it does not use (`option --X is not valid for <command>`, exit 2).

## What the approval dialogs say

Every dialog zks opens is written for someone who is not a developer. It says **what will happen**, **where** (which service, project, site or file), **with which secret name** (never a value), **what is risky**, and **what each button does**. The words follow the language of your Mac: Spanish when macOS prefers Spanish (System Settings > General > Language & Region), plain English otherwise. zks reads that preference once per run; if it cannot, it uses English.

| English | Español | What it does |
| --- | --- | --- |
| **Deny** | **Rechazar** | Nothing happens. This is also what a timeout (3 minutes), the Esc key or a closed dialog mean. |
| **Approve** | **Aprobar** | Do exactly what the dialog lists, this one time (runs, deploys, config changes, captures, audit import/restore, token deletion). |
| **Approve this time** | **Aprobar solo esta vez** | Save the listed values now. The next write to the same place asks again. |
| **Remember...** | **Recordar...** | Opens a list: **15 minutes** (preselected), **1 hour**, **8 hours** or **Always** (**15 minutos**, **1 hora**, **8 horas**, **Siempre**). Saves now, and stops asking for that time for the values marked NEW: `[NEW place]` / `[LUGAR NUEVO]`, or `[NEW value for this place]` / `[VALOR NUEVO para este lugar]` when the place is remembered but this value is not. Another value, or another source for the same name, asks again; closing the list, **Deny** or no answer in 3 minutes saves nothing. The dialog names the places where those values are trusted, per kind of place: a Vercel team or personal account (all its projects), a GitHub owner (all its repositories), an AWS profile + role + region, a Railway or Supabase project, a Netlify account, a Docker Swarm host, the Compose folder, the `.env` file or the cPanel file. It applies in every project; rotations and clipboard reads still ask. Undo it with `zks trust list`, then `zks trust remove <key>`. In the `zks run` dialog it remembers that exact command instead, for 15 minutes or 1 hour only (see [Run](#run)). |

The hidden boxes (`zks auth set`, a `prompt` source) have **Cancel** / **Cancelar** and **Save** / **Guardar**: the value you type is hidden and the agent never sees it.

What to choose: press **Approve** only if you asked for what the dialog says, and the places, names and sites are the ones you expect. If anything looks unfamiliar, press **Deny**; nothing is lost, the agent just reports `not_approved`. Prefer **Approve this time** for local files (`.env`, Compose secrets): the agent can read a plain-text file, so remembering lets later requests write the same values there without asking.

Saving secrets (`zks apply`), in English:

```text
zks: approve saving secrets

zks wants to save 2 values for project "my-app". Values are never shown here. Approve only if you asked for this.

- API_KEY (secret) -> Vercel project prj_abc (production); value: from the Keychain my-app/api [NEW place]
- API_KEY (secret) -> GitHub acme/web, as secret; value: from the Keychain my-app/api [NEW place]

"Remember..." saves now and stops asking, for a time you choose, in every project, for the values marked NEW, at: Vercel team my-team (all its projects); GitHub owner acme (all its repositories).
Another value, or another source for the same name, asks again. Rotations and clipboard reads still ask. Undo: zks trust list, then zks trust remove <key>.
```

The same dialog in Spanish:

```text
zks: aprobar el guardado de secretos

zks quiere guardar 2 valores del proyecto "my-app". Aquí nunca se muestran los valores. Aprobar solo si fue usted quien lo pidió.

- API_KEY (secreto) -> Vercel, proyecto prj_abc (production); valor: del Llavero my-app/api [LUGAR NUEVO]
- API_KEY (secreto) -> GitHub acme/web, como secreto; valor: del Llavero my-app/api [LUGAR NUEVO]

"Recordar..." guarda y deja de preguntar, por un tiempo, en todo proyecto, por los valores marcados NUEVO, en: el equipo my-team de Vercel (todos sus proyectos); el dueño acme de GitHub (todos sus repositorios).
Otro valor, u otra fuente del mismo nombre, vuelve a preguntar. Las rotaciones y las lecturas del portapapeles siguen preguntando. Deshacer: zks trust list y zks trust remove <clave>.
```

Running a command (`zks run`):

```text
zks: approve running a command with secrets

zks wants to run a command with 1 value from project "my-app".
Command: /Users/me/my-app/node_modules/.bin/prisma
Arguments:
migrate deploy
Folder: /Users/me/my-app
Values it will receive:
- DATABASE_URL (secret): read from the Keychain (saved as my-app/db)

Risk: the command, and every program it starts, can read these values. "Remember..." stops asking, for the time you choose, only while the command, its values and every file of its project folder stay the same. Files it uses from other folders can change without asking. Approve only if you recognize the command; otherwise choose "Deny".
```

Here **Remember...** offers only **15 minutes** (preselected) and **1 hour**. A command that reads the clipboard, or names a folder, a pipe or a file zks cannot read, has only **Deny** and **Approve**, and the text says `zks asks every time.` instead.

Other dialogs, in the same style (the text is the same in both languages, translated):

| Command | What the dialog says (English) |
| --- | --- |
| `zks rotate NAME` | `zks wants to rotate NAME in project "my-app": a NEW value replaces the current one in 3 places.` The old value is not cancelled at the services. Always asks. |
| `zks deploy` | `zks wants to build project "my-app" and publish it at www.example.com, in production on Vercel (project prj_..., team team_...).` with the commit, folder, values, the version that is live and what happens if the health check fails. Always asks. |
| `zks db-credential sweep NAME --all` | `zks wants to delete every temporary database login it created for NAME (...), even the ones that have not expired.` Apps that still use one lose access right now. |
| `zks capture clipboard`, `capture file` | `zks wants to save what is on the clipboard in the Keychain as SERVICE/ACCOUNT.` (or the file and its size). With an existing item: `zks wants to REPLACE the secret saved ...`. |
| `zks capture read`/`fill` over an existing item | `zks wants to REPLACE the secret saved in the Keychain as SERVICE/ACCOUNT.` and where the new value comes from. |
| `zks capture fill --from` | `zks wants to type the secret saved as SERVICE/ACCOUNT into the website https://....`, where it was saved from. |
| `zks capture login` | `zks wants to log in to https://....` with the page, user name, where the password comes from and the browser. **Remember...** offers 15 minutes or 1 hour, and with `--with` it also covers the other logins the dialog lists. |
| `zks auth set`/`delete` | `Paste the vercel token. It is saved in the macOS Keychain and never shown again.` / `zks wants to delete the saved vercel token from the Keychain.` |
| `zks audit import` / `restore` | `zks wants to add N records from a file to its audit log` / `zks wants to REPLACE its audit log, its list of remembered places and its tamper check with the ones in a backup.` with WARNING lines first when the backup is older or differs. |
| `zks config set`/`unset` | `zks wants to send a copy of its audit log (names, places and times, never values) to this Google Sheets address: ...`, or to use/stop using a separate browser profile for captures. |

A dialog is never cut: at most 26 lines (20 writes plus 6 lines of header and notes), 420 characters per line and 6000 in total (`too_many_operations` / `dialog_too_long` otherwise). Control, direction and zero-width characters in names or paths are shown as `?`; the accented letters of Spanish, French, German and Portuguese (`á ñ ü ç ã œ`...), `¿` and `¡` are kept; look-alike letters from other alphabets (Cyrillic, Greek, `ǀ ı ſ`...) are also shown as `?`, and so are letters outside Latin-1 (for example Polish, Czech, Hungarian or Romanian `ł ő ș ž`): this is on purpose, as protection against look-alike characters. The language is looked up when the first dialog is about to be shown, never for commands that do not ask. An apply whose writes are all covered by a remembered approval shows no dialog, so these size limits do not apply to it.

## Trusted destinations

The first write to a destination opens the dialog with three buttons: **Deny** (default), **Approve this time** and **Remember...** (in Spanish: **Rechazar**, **Aprobar solo esta vez** and **Recordar...**). "Remember..." asks for how long (15 minutes, 1 hour, 8 hours or always) and trusts, for that time and from any project, each value marked NEW at its place; the dialog names the places and how to undo it (`zks trust list`, then `zks trust remove <key>`); an apply whose writes are all covered opens no dialog and is audited with `approval: "trusted"`, unless it reads the clipboard (a clipboard value always asks). When the dialog opens but nothing is new (a rotation, a clipboard read), it offers only **Deny** and **Approve**.

A remembered approval covers the place **and** the exact values you approved there (3.6.1): the variable's name, `sensitive`, its fixed value or its source, and the same of every variable it is built from; a source that is a file of the project also covers the project's folder. A write is trusted only when an entry that has not ended has both. A new variable, another source for the same name or a changed fixed value is marked `[NEW value for this place]` and asks, so an agent that edits the policy cannot send another secret to a remembered place. A new secret stored at the same source (the same Keychain or 1Password item) does not ask again. Several approvals may share a place, each with its own end.

Places remembered before 3.6.1 do not say which values you approved: they cover nothing, the next apply asks, and **Remember...** replaces them. `zks trust list` says so in their description.

| Destination key | Trusts |
|---|---|
| `github:<owner>` | every repository of that GitHub owner (lower case) |
| `vercel:team:<teamId>` or `vercel:personal` | every project of that Vercel team, or of the personal account (no `teamId`) |
| `aws:<profile or default>:<roleArn or no-role>:<region>` | SSM and Secrets Manager writes with that profile, role and region |
| `railway:<projectId>` | that Railway project |
| `supabase:<projectRef>` | that Supabase project |
| `netlify:<accountId>` | every site of that Netlify account |
| `docker-swarm:<host>` | the swarm daemon at that unix socket |
| `compose:<absolute dir>` | that Compose secrets directory |
| `dotenv:<absolute path>` | that one `.env` file |
| `cpanel:<user>@<origin>:<path>` | that one `.env` file of that cPanel account |
| `run:<sha256>:<absolute executable>` | not a destination: that one exact `zks run` command, for 15 minutes or 1 hour (see [Run](#run)) |
| `login:<sha256>:<service>/<account>@<origin>` | not a destination: that one exact `zks capture login`, for 15 minutes or 1 hour (see [Login](#login-capture-login)) |

Keys trusted before this format (`vercel:<teamId>`) no longer match any write; `zks trust list` describes them as an old Vercel key format and `zks trust remove <key>` drops them. The keys live in `~/.config/zks/trust.json` (mode `600`), signed with HMAC-SHA256 by a key in the Keychain item `zks`/`trust-hmac`. A file that is unparsable or whose signature does not match trusts nothing: every write asks again and `apply` and `doctor` report `trust: "invalid"`. `zks trust list` shows the keys and, in `values`, the names each one covers; `zks trust remove <key>` drops every entry of that key without a dialog. Remember, remove and `zks audit restore` change the file one at a time under a lock (`~/.local/state/zks/trust.lock`) and replace it whole, so a remove is never undone by another zks process and an interrupted write leaves the old file. A lock that is not free in 5 seconds is an error and nothing is remembered. A `trust.json` that is a symlink is refused when zks has to change it.

A timed trust stores its end as `expiresAt`, inside the signed entry: changing or removing it invalidates the whole file. `apply` reports it as `trustedUntil`. From that moment its values are NEW again and the next apply asks; using the place does not extend the time. `zks trust list` shows `expiresAt` and `expired` for timed entries (expired ones are dropped the next time a place is remembered); `zks trust remove <key>` ends one early. The time is measured with the Mac's clock. zks 3.6.2 and older list a remembered login as an unknown destination and never use it. zks 3.3.0 and older cannot verify a file with a timed entry, nor 3.6.0 and older one with `values`: they trust nothing and ask every time.

## Rotate

`zks rotate NAME [--target t1,t2]` writes a NEW value of a variable with a `generate` source to every one of its targets (or the `--target` subset, which must be targets of NAME) and, in the same apply, rewrites the variables derived from it (`template` and `public-key` sources referencing it) with the new value. The approval dialog always opens, even when every destination is trusted (`approval: "dialog"`); it starts with `zks wants to rotate NAME in project "...": a NEW value replaces the current one...`, says the old value is not cancelled at the services, and lists every write. Records are audited with `action: "rotate"`; a denial writes nothing and is audited `denied` (exit 3). The old value is not revoked at any provider.

- A variable without a `generate` source (op, keychain, prompt, dotenv, template, public-key or a literal) is refused with `not_rotatable` (exit 2): nothing is resolved or written, and each of its targets is audited `failed` with that code.
- A derived variable that also uses another generated value is refused the same way (`AB also uses B, another generated value; rotating A alone would replace it too`).
- With `--target`, every derived variable must have all its targets inside the selection; otherwise the rotation is refused with `dependents_outside_selection` (exit 2): nothing is resolved or written, every write it would have made is audited `failed` with that code, and `error.dependents` lists `{dependent, targets}` for the targets outside the selection. Rerun without `--target`, or include those targets (they must be targets of NAME too).
- The output is the `apply` output plus `rotated` (NAME) and `dependents` (the derived variables written).

### Rotate --check

`zks rotate NAME --check [--target t1,t2]` answers "did every place get the new value?" after a rotation or a renew. For every write `zks rotate NAME` would make (NAME and the variables derived from it, on its targets or the `--target` subset), it asks the destination **when it last changed**, from provider metadata only (never a value), and compares that time with the latest applied `set` or `rotate` audit record of the same variable × target × provider. It generates nothing, writes nothing, opens no dialog and appends no audit record; it reads provider tokens like `apply` does. It also accepts a variable without a `generate` source (no `not_rotatable`), to check its destinations after a manual renew and `zks apply`.

- `current`: the provider time is at or after the **newest** applied write of that variable to any destination, minus 120 seconds (clock tolerance).
- A destination the newest write did not reach (a partial rotation or renew, per the audit) is `stale` with `newestWrite` and a reason, even when its provider time matches its own older write or the provider gives no timestamp.
- `stale`: older than that: this destination probably still has the old value.
- `missing`: the destination has no such variable, secret or file.
- `unknown` with `reason`: the provider exposes no timestamp, there is no applied audit write for it (`providerTime` is still shown), or the call failed (for example a missing provider token, with its `zks auth set` hint, or `AWS AccessDeniedException`).

| Provider | Timestamp read |
| --- | --- |
| `vercel` | `updatedAt` of the project env vars named NAME for each environment (the oldest; an environment without one is `missing`) |
| `github` | `updated_at` of `secrets/NAME` (sensitive) or `variables/NAME`; 404 is `missing` |
| `aws-ssm` | `LastModifiedDate` from `DescribeParameters` with an exact `Name` filter (never `GetParameter`). A target with `roleArn` gets `unknown` (`AWS AccessDeniedException`): the zks session policy allows writes only |
| `aws-sm` | `LastChangedDate` from `DescribeSecret` (never `GetSecretValue`); `ResourceNotFoundException` is `missing` |
| `netlify` | `updated_at` of the env var when Netlify returns one, otherwise `unknown` |
| `dotenv` | the file's modification time when it defines NAME (the file is read only to find the name); no file or no definition is `missing` |
| `compose` | the modification time of `<dir>/NAME` (never read) |
| `railway`, `supabase`, `docker-swarm`, `cpanel` | none: always `unknown` (`<provider> exposes no last-modified time`) |

The output is `{ok, name, checks: [{variable, target, provider, destination, status, providerTime?, lastWrite?, reason?}]}`; exit 0 only when every check is `current`, 1 otherwise (`ok: false`). A file time or a provider time only says the place changed after the write, not that it holds the value zks wrote; `stale` and `missing` are what to fix.

```json
{
  "ok": false, "name": "DB_PASSWORD",
  "checks": [
    { "variable": "DB_PASSWORD", "target": "web", "provider": "vercel", "destination": "vercel project prj_1 env production",
      "status": "current", "providerTime": "2026-11-04T12:00:03.000Z", "lastWrite": "2026-11-04T12:00:00.000Z" },
    { "variable": "DATABASE_URL", "target": "backup", "provider": "aws-sm", "destination": "aws-sm us-east-1 app/DATABASE_URL",
      "status": "stale", "providerTime": "2026-08-01T08:00:00.000Z", "lastWrite": "2026-11-04T12:00:01.000Z" }
  ]
}
```

## Run

`zks run [--policy FILE] [--only A,B] [--agent LABEL] -- <command> [args...]` runs one command that needs secrets without the agent reading `.env` files or pulling values:

```sh
zks run --only DATABASE_URL,STRIPE_SECRET_KEY -- pnpm test
```

- zks resolves the selected variables (every variable of the policy, or the `--only` names) with the same sources as `apply`, in memory, and starts the command with them as environment variables of that child process only. No value is written to disk, printed, passed as an argument or put in zks's own environment; zks zeroes its buffers once the child has started (the child's environment copy is the child's).
- The approval dialog opens unless you remembered this exact command and its time has not ended. Its buttons are **Deny**, **Approve this time** and **Remember...** (15 minutes, preselected, or 1 hour; never longer). It shows the absolute path of the executable, its arguments in full (more than 300 characters is refused with `arguments_too_long`, exit 2, before the dialog; nothing is cut), the folder it runs in and each variable name with its source. Values are resolved only after approval: a denial, a timeout or no GUI reads no secret, runs nothing, exits 3 and is audited `denied`.
- **Remember...** covers one exact command. zks asks again when any of these change: the project, the executable (path, symlink target or content), the arguments or their order, the folder, the search path, the set of variables, the source or fixed value of any of them or of a variable they are built from, `package.json` of the folder, and the content (or symlink target) of every file given as an argument, also after a `=` (`--config=vercel.json`), and of every tool given as an argument by name (`env vercel`, `npx tsc`). It also covers **the whole project folder**: the Git work tree (or the folder itself without Git), `node_modules` included and `.git` excluded. A new, removed, replaced or edited entry there asks again, also when the command itself makes the change (a build that writes `dist` asks every time) and when a file is swapped and put back with its old time. zks compares names, sizes and system times, not contents: about 0.2 to 0.5 seconds for 8,000 entries on a busy Mac, twice per remembered run. The second time may take up to 30 seconds; if the folder still cannot be checked, nothing runs and the error is `folder_unchecked` (exit 1), not a change. A folder with more than 300,000 entries, or that takes more than 10 seconds or cannot be read whole, is never remembered: the approved run goes on and stderr says it. A run approved only this time does not read the folder, unless this same command is remembered with another state of it. A new value at the same source does not ask again. While it is remembered, runs open no approval dialog (a `prompt` source still opens its hidden box) and are audited `approval: "trusted"`; using it does not extend the time. `zks trust list` shows it as `command <executable>, exact arguments and values, while its project folder stays the same`, without the arguments, and `zks trust remove <key>` ends it. If it cannot be saved, the approved run goes on and zks writes one line `zks: {"trustError":"..."}` to stderr.
- A command always asks, with **Deny** and **Approve** only, when it reads the clipboard (directly or through a `template`) or names a folder, a pipe or a file zks cannot read (so `pnpm test` always asks in a project with a `test` folder).
- Before every run starts, remembered or not, zks checks the command again, after the dialog and once the values are read. If the command or a file it names (and, while remembered, the project folder) changed meanwhile, nothing runs: `command_changed` (exit 1), audited `failed`. This also stops a command approved only this time when another program keeps writing a file it names, such as a log or a SQLite database; a very large file is read again at each check, which delays the start.
- `zks dev` follows the same rules. The MCP server never runs a command, remembered or not.
- Generated variables are skipped unless named: without `--only` they are not injected, and a `generate` variable, or a `template`/`public-key` derived from one, named in `--only` is a usage error (exit 2) before the dialog: `run cannot inject generated values; they exist only at their destinations (NAME, ...)`. zks would otherwise create a new value that matches none of its destinations.
- The child gets `HOME`, `USER`, `LOGNAME`, `LANG`, `PATH=<cwd>/node_modules/.bin:<the fixed system PATH>` and the injected variables, nothing else from your shell. A bare command name is looked up on that `PATH`, a relative path against the current directory; anything that is not an executable file is `command_not_found` (exit 1) before any dialog. stdin, stdout and stderr are the command's own, except that a remembered run (no dialog) gets an empty stdin.
- On success zks prints nothing of its own on stdout and exits with the command's own exit code (`128 + N` when signal N killed it), so the exit code alone does not tell a denial apart: the command itself may exit 3. A denial is recognised by the `not_approved` JSON on stdout (exit 3). Other errors print the usual JSON error: `command_not_found`, a source error such as `source_missing`, or `run_failed` when the command cannot be started (exit 1); usage errors such as a missing `--`, `--target`, an unknown or generated `--only` name, or `arguments_too_long` (exit 2).
- The audit anchor and mirror are updated after the command exits; if one fails, zks writes one line `zks: audit anchor/mirror: <message>` to stderr and still exits with the command's code.
- Every run appends one record per injected variable: `action: "run"`, `provider: "run"`, `target` the executable's absolute path, result `applied`, `denied` or `failed`. Never a value and never the arguments. `zks inventory` skips these records: it is about stored destinations.
- `SIGINT`, `SIGTERM` and `SIGHUP` sent to zks are forwarded to the command; zks itself exits only after the command does. Ctrl-C in a terminal also reaches the command through its process group.

**Honest limit:** the child process holds the values. An agent that runs `zks run -- printenv` (or a script that prints or uploads its environment) sees them; that is why the dialog shows the full command. Remembering a command also accepts what zks does not check during that time: files outside the project folder that the command uses without naming them as arguments (a module or a configuration file of another folder or of your home, also through a link) and what is in `.git` (hooks, settings). The agent can change those and run it again with no dialog. Remembering also approves the project files as they are at that moment, not as you last read them: choose **Approve this time** for project code you do not trust the agent with. A run without a dialog gets an empty standard input, so a remembered `bash`, `node` or `psql` cannot be fed another program (a command that needs input must be approved each time). Zks checks everything before the start, but the command opens its files afterwards: a program running as you that swaps one at that exact moment, or while the command runs, is not seen. Putting the file back does not hide it: the next run asks, so a remembered command gives it one attempt, not unlimited ones. The exception is a program that already holds a file open through a memory map: macOS does not move the time of the file until the map is closed. Such a program can read the Keychain directly anyway. Read the command before approving, prefer wrapping single commands (`pnpm test`, `pnpm prisma migrate deploy`), and never wrap a whole agent session or an interactive shell.

## Deploy

`zks deploy [--policy FILE] [--agent LABEL]` publishes the current commit in production on Vercel: it builds on your Mac, checks the result, uploads it, publishes it and puts the previous version back when the health check fails. The policy says what and where:

```json
"deploy": {
  "provider": "vercel",
  "teamId": "team_REPLACE_ME",
  "projectId": "prj_REPLACE_ME",
  "branch": "main",
  "domain": "app.example.com",
  "cli": "48.12.1",
  "variables": ["SENTRY_AUTH_TOKEN", "NEXT_PUBLIC_SITE_URL"],
  "commitVariable": "RELEASE_SHA",
  "healthUrl": "https://app.example.com/api/health"
}
```

| Field | Required | Meaning |
|---|---|---|
| `provider`, `teamId`, `projectId` | yes | `"vercel"` and the full ids (`team_...`, `prj_...`) |
| `branch` | yes | the commit must be in `origin/<branch>` |
| `domain` | yes | the production domain visitors use, as a bare lower-case host name (`www.example.com`): a verified domain of the project, not a redirect and not tied to a branch or custom environment. **What is live** always means the version the Vercel alias of this domain points to |
| `cli` | yes | `48.12.1`, the only version of the Vercel CLI `zks deploy` accepts, installed in the fixed system `PATH`: `npm install -g vercel@48.12.1`. Its code was read and it was run with the sandbox. Newer ones do more: 65.11.0 runs the `vercel.ts` of the project outside the sandbox while the token is on disk. A new version is added to zks only after the same check |
| `variables` | yes | names of policy variables the build receives; may be `[]`. Clipboard and generated variables (and those built from one) are refused |
| `commitVariable` | no | environment variable of the build that receives the commit SHA; not a variable of the policy |
| `healthUrl` | no | `https://` address, without user or password, checked after publishing |

**New, and not yet proven.** The authors have run `zks deploy` with the real Vercel CLI (48.12.1) against a simulated Vercel API, never against a real Vercel project. Use it first on a throwaway project with its own domain, and try a failing `healthUrl` there too, before you point it at a site that matters.

Before the first one: run it in the root of the repository (where `vercel build` writes `.vercel/output`), with `.vercel` in `.gitignore`, the dependencies installed, workspace packages built, and a `zks/vercel` token for that team.

What it does, in order. Every step has a time limit, and any failure, time-out or Ctrl-C before step 6 leaves production as it was:

1. **Checks, before asking.** No file is changed or untracked, the commit is in `origin/<branch>`, the CLI is the exact version, the project belongs to the team, `domain` is a verified production domain of it, and no promotion or rollback is running. No variable is read. The sandbox of the build must start (`sandbox_unavailable`).
2. **One dialog, every time.** **Deny** or **Approve**, never remembered: domain, project and team, commit and its message, branch, folder, variables with their sources, the version that is live, the health address and what happens if it fails (or that there is no version to restore).
3. **Build.** `vercel pull` and `vercel build --prod`. The build gets the listed variables and never the Vercel token, and runs in a macOS sandbox (see below).
4. **Check of the output.** Refused when `.vercel/output/static` is missing, a file there is a source map or contains `sourceMappingURL=`, or any file of `.vercel/output` contains the value of a sensitive variable the build received (as is, or JSON-escaped, HTML-escaped, with `\u00XX`, URL-encoded, base64, base64url or hex). `static` is also searched for the variables `vercel pull` wrote, when they have 16 characters or more. Not searched: public names (`NEXT_PUBLIC_`, `VITE_`, `PUBLIC_`, `REACT_APP_` and similar), `VERCEL_*` other than tokens, plain `http(s)` addresses without user, password or query, and values that are also under a public name. A link in `static`, to a file or a folder, must stay in `static`. The CLI also uploads `.vercel/routes.json` and the project files a server function names in its `filePathMap`: they are searched for the sensitive variables too, and one outside the project is refused (`output_unreadable`), as is a `.vercel` or `.vercel/output` that is a link. Of a folder named there the CLI uploads only the name. The check takes at most 5 minutes (`check_timeout`). The commit and the folder are checked again.
5. **Upload without publishing.** `vercel deploy --prebuilt --prod --skip-domain`; Vercel must say it is READY, for production and of this project. If a checked file was changed, replaced, added or removed before the upload ended, nothing is published (`output_changed`); the same when the output cannot be checked again (`output_unchecked`). If production changed since the dialog, zks stops (`production_changed`).
6. **Publish and confirm.** zks promotes it and reads the alias of `domain` until it points to the new version.
7. **Health check.** `healthUrl` must answer 2xx three times in a row within 20 tries (a redirect is a failure), and the domain is read once more after it: if someone else published meanwhile, the result is `promote_failed` with the version that is live. If the health check fails, zks restores the previous version, confirms it and exits 1. If Vercel does not say what is live after the promotion, the health check still runs: a good answer leaves things as they are (`promote_failed`, `live: "unknown"`, exit 1), a bad one asks for the restore, once. zks does not restore over a promotion or rollback that someone else asked for meanwhile: `health_failed` names it. If Vercel does not answer who asked (5 tries), the restore is asked anyway, so a broken version is not left live. From step 6 on, a signal does not stop zks until it knows what is live.

- stdout is one JSON object: `commit`, `previous` (`null` when nothing was live), `deployment`, `url`, `promoted`, `live` (a deployment id, or `"unknown"`), `health` (`ok`, `failed` or `not_checked`) and `error`. Exit 0 only when the new version is confirmed live and healthy (or has no health check). stderr says when each step starts and, once per minute, that it goes on; what the CLI prints follows after each step, with the secrets removed.
- **The token.** Only `vercel pull` and `vercel deploy` get it, in the CLI's own credentials file (mode 600) inside a private temporary folder that exists only while that command runs, never as an argument or environment variable. The build gets an empty CLI folder, so it does not use your own `vercel login` either.
- **The sandbox of the build.** The build and every program it starts, also one that keeps running afterwards, can do everything except:
  - read or write the folders of zks (configuration, state, install), `~/Library/Keychains` and the temporary token folders, under any name or link, or use the Keychain services;
  - read or write your other logins: the Vercel CLI (`~/Library/Application Support/com.vercel.cli`), `~/.aws`, `~/.config/gh`, `~/.ssh`, `~/.netrc`, `~/.git-credentials`, `~/.config/git/credentials`, `~/.docker`, `~/.kube`, `~/.config/gcloud`, `~/.azure` and 1Password (`~/.config/op` and its group container). Logins of other tools stay readable;
  - run `security`, `osascript`, `launchctl`, `open`, `at` or `crontab`, open apps, send Apple events, or signal or debug a process outside the sandbox. macOS also refuses programs that run as root (`sudo`);
  - write `~/Library/LaunchAgents`, the Git data and settings (`.git`, also of submodules, worktrees and the folders up to the top of the repository, `~/.gitconfig`, `~/.config/git`), `/opt/homebrew`, `/usr/local`, the Vercel CLI and every `node_modules` it could load from, the Node that runs zks, `~/.node_modules` and `~/.node_libraries`.

  zks runs git in this sandbox too, and so does the Vercel CLI during `zks deploy`: a git filter or hook of your own settings that the build changed cannot read the token. `~/.npmrc` stays readable, because builds install packages with it: a build can read a token you keep there.

  A build that needs one of these fails: for example one that fetches a private repository over SSH or with `gh`, or uses an AWS profile. Do that step before the deploy. So does one that starts its own macOS sandbox (Chrome without `--no-sandbox`). There is no way to build without it.
- **Cleanup.** `.vercel/output` and `.vercel/.env.production.local` (the production variables `vercel pull` writes) are removed on every way out. A file that cannot be removed is named in `notRemoved`.
- **One at a time** per folder (`deploy_in_progress`).
- Each approved, denied or failed deploy is one audit record: `action: "deploy"`, target the project, `providerVersion` `commit=<sha> deployment=<id> live=<id>`. A refusal before the dialog is not audited. The MCP server never deploys.

| Error | What to do |
|---|---|
| `worktree_dirty`, `commit_changed`, `commit_not_on_branch` | commit or ignore the files it names; push or merge, `git fetch`, and deploy again. A build that rewrites tracked files (for example `next-env.d.ts`) must commit the result or stop writing it |
| `cli_not_found`, `cli_version_mismatch`, `git_not_found`, `vercel_dir_invalid` | run the command, or make the change, in the message |
| `sandbox_unavailable` | macOS did not start the sandbox of the build, usually because zks itself runs inside another sandbox (some agents do that); run it in a normal terminal |
| `output_changed` | something wrote to the output after the check, such as a build that leaves a process running; stop it and deploy again |
| `output_unchecked` | the output could not be read again in time after the upload; nothing was published, deploy again |
| `git_failed` | run it in the folder of the repository, with git 2.31 or newer |
| `value_too_short` | a sensitive variable under 8 characters is refused: so short a text appears in a bundle by chance, so a search for it proves nothing. Use a longer value, or a plain `value` if it is not secret |
| `domain_invalid` | write the production domain exactly as the Vercel project shows it, or verify it there |
| `source_map_in_output`, `secret_in_output`, `output_missing`, `output_unreadable`, `check_timeout` | correct the build; the message names the file and the variable, never the value. A public variable must be a plain `value` with `"sensitive": false` |
| `rolling_release_unsupported`, `production_unknown`, `production_changed` | look at the project in Vercel first |
| `promote_failed`, `promote_unconfirmed`, `restore_failed` | the message and `live` say what visitors get; check production now |

**Honest limits:**

- **What zks does not do:** install dependencies, build workspace packages, deploy an API or a database, or check that they fit this version. Do that first, without secrets.
- **The build code sees its variables**, and also everything `vercel pull` writes: the production variables of the project that Vercel lets the token read. That includes your dependencies, and the install command if the Vercel project runs one. Approve only code you trust. An agent of the same macOS user can also read those files while the build runs, and the token file while pull or upload run (it can read the Keychain too).
- **Code of the build can outlive it.** When the build ends, zks ends what is left of its process group. A process that left the group on purpose (`setsid`, a daemon) keeps running, inside the same sandbox: it cannot read the token file or the Keychain. The sandbox is not a full wall. The build can still write your other files, some of which run later outside it (shell settings, `node_modules`, tools in your home, a file your `~/.gitconfig` includes, instructions of your agents), and ask a service of yours that is already running to act for it (Docker, `tmux`, an SSH server, an open debugger). A process that left the group can also change an output file through a memory map without `output_changed` seeing it. For a hard boundary, build as another macOS user.
- **The check of the output finds known forms only.** It does not find a value that is compressed, encrypted, split or encoded in another way, or a pulled variable in a server function (or a short or excluded one).
- **"Clean" is what git says.** Ignored files (`node_modules`, local `.env*` files) and files git was told not to watch take part in the build and are not checked. `origin/<branch>` is your local copy of it: zks does not contact the Git server.
- `live` is about `domain` only. Other domains of the project normally move with it, but zks does not read them. The health check sees one address from your Mac. A restore changes the site only, not a database, and Vercel then stops publishing new pushes by itself until the next promotion.
- If zks or the Mac is killed (`kill -9`, power loss), the cleanup does not run: the token file can stay in `/tmp/zks-deploy-*` until a restart, and production stays as it was at that moment. The next deploy of the folder removes the old `.vercel` files.

## Inventory

`zks inventory [--project P] [--policy FILE] [--older-than <N>d]` reads only the local audit log (no network, no values) and the policy. For each variable × destination it prints `{variable, provider, target, environment, lastWrittenAt, ageDays, writes, status, renew}`: the latest applied `set` or `rotate` record, its age in whole days and how many applied writes there were. `status` is `written`, `never_written` (in the policy, never written: `lastWrittenAt` and `ageDays` are `null`, `writes` 0) or `not_in_policy` (written before, no longer in the policy). Denied and failed writes, captures and `zks run` records do not count.

`--older-than <N>d` (N a whole number of days from 1 to 3650, e.g. `--older-than 90d`) lists only what is due for rotation: entries whose last applied write is strictly more than N days old, plus `never_written` entries (unknown age). The output then adds `olderThanDays: N`; names, destinations and dates only, never a value. Any other form is a usage error (exit 2). Without the option every entry is listed and there is no `olderThanDays`.

Every entry of a policy variable (with or without `--older-than`) ends with `renew`, how to replace its value (metadata only, never a value):

- `generate`: `{"how":"rotate","command":"zks rotate NAME"}`. A `template` or `public-key` derived from generated variables names the first in policy order and lists the others in `also`; one derived from no generated variable lists the sources it reads in `from` (`{variable, source, step}`), or is `how: "edit"` when they are all literals.
- `keychain`, `op`, `dotenv`, `prompt`, `clipboard`: `{"how":"source","source":KIND,"step":...,"then":"zks apply --only NAME"}`.
- literal values: `{"how":"edit","step":"change the value in the policy","then":"zks apply --only NAME"}`.
- `not_in_policy` entries, and every entry without a policy to compare with, have no `renew`.

zks never revokes the old value at the provider: every `rotate` and `source` hint adds `"revoke":"delete the old value at the provider yourself"`.

```json
{
  "variable": "STRIPE_SECRET_KEY", "provider": "vercel", "target": "web", "environment": "production",
  "lastWrittenAt": "2026-08-01T08:00:00.000Z", "ageDays": 104, "writes": 1, "status": "written",
  "renew": {
    "how": "source",
    "source": "keychain",
    "step": "replace the Keychain item stripe/secret with a new value from the provider (zks capture read or zks capture file)",
    "then": "zks apply --only STRIPE_SECRET_KEY",
    "revoke": "delete the old value at the provider yourself"
  }
}
```

The project is `--project` or the policy's `project`. With `--project` and no policy file in the directory, or a policy of another project, the audit entries are listed without a comparison (`policy: null`, every entry `written`).

## Where

`zks where NAME [--policy FILE]` answers "which places use this key" before a rotation or a renew, so none is left with the old value. It searches the project for **the name only**, never a value, and prints paths, line numbers and kinds; never a line of text (a dotenv line holds the value). Read-only: no dialog, no audit record, no network.

- `NAME` must match the policy variable-name rule (`^[A-Za-z_][A-Za-z0-9_]{0,127}$`, otherwise exit 2 without echoing it); it need not be in the policy.
- Files: `git ls-files --cached --others --exclude-standard` when the current directory is in a Git work tree (tracked and untracked, `.gitignore` respected), otherwise a walk of the current directory. Always skipped: `node_modules`, `.git`, `dist` and `build` directories, symlinks, files over 1 MiB, binary files (a NUL byte) and the policy file itself. At most 20,000 files; beyond that `truncated` is `true`.
- Matches are whole words (`[A-Za-z0-9_]` boundaries): `STRIPE_KEY` does not match `STRIPE_KEY_ID` or `MY_STRIPE_KEY`. A line counts once.
- `kind` of each file: `github-workflow` (`.github/workflows/*.yml|yaml`), `compose` (`*compose*.yml|yaml`), `dockerfile` (`Dockerfile`, `Dockerfile.*`, `*.dockerfile`), `railway` (`railway.toml|json`), `vercel` (`vercel.json`), `netlify` (`netlify.toml`), `dotenv` (the file names a `dotenv` target accepts), `ci-other` (`.gitlab-ci.yml`, `bitbucket-pipelines.yml`, `azure-pipelines.yml`, `.travis.yml`, `.drone.yml`, `Jenkinsfile`, `.circleci/`, `.buildkite/`), `script` (`*.sh`, `Makefile`, `package.json`), `code` (anything else).
- `managed`: a policy target of NAME writes that place: `github-workflow` ↔ a `github` target, `compose` and `dockerfile` ↔ `compose` or `docker-swarm`, `railway`, `vercel` and `netlify` ↔ the same provider, `dotenv` ↔ a `dotenv` target with that exact path. Dotenv templates (`*.example`, `*.sample`, `*.template`) only document the name: managed as soon as NAME is in the policy.
- `unmanaged`: every other place (a `ci-other` file always is): **a place that uses this key and zks does not know**. Update it by hand or add a target, then rotate.
- `consumers`: `code` and `script` references, which read the key at run time rather than store it.

```json
{
  "ok": true, "name": "DB_PASSWORD", "inPolicy": true,
  "targets": [{ "target": "web", "provider": "vercel" }],
  "managed": [{ "path": "vercel.json", "line": 4, "kind": "vercel" }],
  "unmanaged": [{ "path": "backup/docker-compose.yml", "line": 12, "kind": "compose" }],
  "consumers": [{ "path": "src/db.ts", "line": 3, "kind": "code" }],
  "scanned": 214, "truncated": false
}
```

Exit 0 on every completed scan: unmanaged entries are a finding, not an error. Only files in the project are searched; a provider, server or backup job configured outside the repository is not, so tell the human to check those too.

## Plan effects

Every `plan` operation carries `effect`, and `effects` groups the operations by effect (`{effect, operations, targets}`). `apply` and `rotate` never redeploy anything; [`zks deploy`](#deploy) is a separate command.

| Provider | `effect` |
|---|---|
| vercel | `applies on the next deployment; redeploy to use it now` |
| railway | `Railway redeploys the service` (`applies on the next Railway deploy (skipDeploys)` with `skipDeploys: true`) |
| github | `used by the next workflow run` |
| aws-ssm, aws-sm | `consumers read it on their next fetch` |
| supabase | `Edge Functions use it on their next invocation` |
| netlify | `applies on the next Netlify build or deploy` |
| docker-swarm | `update services to use the new secret` |
| compose | `restart the Compose stack to use it` |
| dotenv | `restart processes that read the file` |
| cpanel | `restart the app that reads the file` |

## Doctor --fix

`zks doctor --fix` repairs only file modes, then prints the usual doctor report plus `fixed` (the equivalent shell command of each change) and `notFixable`:

- creates `~/.config/zks` and `~/.local/state/zks` with mode `700` (and chmods them to `700`);
- chmods `config.json`, `trust.json`, `audit.db`, `audit.db-wal` and `audit.db-shm` to `600`.

It never follows a symlink (reported in `notFixable` as `symlink`) and never touches the install, `integrity.json`, trust content, the audit chain or the Keychain. Those appear in `notFixable` as `{check, status, command}`: a modified install or a changed tool pin → `./install.sh` (`sudo ./install.sh --system` for a system install), `trust: "invalid"` → re-trust in the next apply, a broken audit chain → `zks audit verify`, a missing token → `zks auth set <provider>`. `zks doctor` without `--fix` changes nothing.

## Vault

By default any program that runs as you can read a Keychain item zks stored, with no prompt. The vault closes that for the items you choose: their value in the Keychain becomes encrypted text, and macOS gives the key only to the zks launcher.

```sh
zks vault status            # off, on, locked or unsupported, and the names of the protected and plain items
zks vault on                # once: makes the key
zks vault protect --all --except my-tool/token
```

- **Daily use does not change and shows no new prompt.** Every zks command opens protected items by itself, and `zks capture` sends them to the browser script through a private one-use connection instead of the Keychain.
- **What `--all` covers:** the provider tokens of zks, its trust and audit keys, and every item a capture stored. Name any other item yourself, such as a cPanel token saved with `zks auth set`. Each item is read back and compared; if anything fails the old value is put back. zks needs no approval to protect; `unprotect` always asks.
- **A tool that reads the Keychain by itself** (`security find-generic-password`) gets only encrypted text from a protected item. Leave its items out with `--except`, and capture new ones for it with `--plain` (`capture read`, `fill`, `clipboard` and `file`). With the vault on, a new item is protected unless you say so, and a write never changes whether an existing one is protected.
- **Approvals you remembered ask once more.** `vault on` makes a new protected `zks/trust-hmac` and forgets what the old one signed, and protects the audit anchor `zks/audit-head`: another program could have read the old one and signed its own approvals. A remembered login also asks once more when its item is protected.
- **After an upgrade** the launcher is another program for macOS, so the vault is `locked`: commands that need a protected item, or store a new one, fail with `vault_locked`. The others work: remembered approvals ask, and the output carries `anchorError` because the audit anchor cannot be updated until you unlock. Run `zks vault unlock`, type your login password and choose **Always Allow**. A running `zks mcp` must be started again.
- `vault_damaged` means the encrypted value does not open: it was copied from another item, damaged or made with another key. zks never types or sends it. If it is one item, store its value again.
- **If several protected items stop opening at once, another program touched the Keychain.** The likely cause is that it deleted the key of the vault and left another one in its place, which it may know. What to do:
  1. Do not store new values: they would be encrypted with that other key.
  2. Run `zks vault status` to see which items are protected.
  3. In Keychain Access, delete the item `zks`/`vault-key` and the protected items that do not open.
  4. Run `zks vault on` to create the key again, and capture the items again.
  5. Renew at the provider any value you stored after the items stopped opening, and find the program that did it.
- **Do not delete the Keychain item `zks`/`vault-key`.** Without it the protected values cannot be recovered. `zks vault on` refuses to make another one while protected items remain, and a new item is refused (`vault_key_missing`) instead of being stored plain; plain items keep working. Before you uninstall zks, unprotect what you want to keep.
- **No older zks may run with protected items.** A version before 3.9.0 takes the encrypted text for the value and could send it to a provider. `vault on` and `vault protect` refuse while one runs (`old_zks_running`, with its process ids); do not start one afterwards.
- Another tool that changes an item while zks converts it keeps its value: zks says `item_changed`. Two zks processes wait for each other (up to 5 s, then `vault_busy`).
- A plain value over about 2,000 bytes does not fit in the way zks writes plain items, so `unprotect` of a longer one fails and leaves it protected.

It needs macOS 14.4 or newer and an install made with Apple's command line tools (`xcode-select --install`) and the Node of nodejs.org: a Node that loads libraries from its own folder, as the one of Homebrew does, cannot run as the protected copy the launcher uses. Otherwise `./install.sh` says why, installs the launcher of always and `zks vault status` says `unsupported`. Over an install that already has the protected launcher it stops instead, with the reason, and leaves that install working: an update never takes the vault away. Before each command the launcher reads the whole install once, compares it with what was installed and runs exactly those bytes from memory, which adds about 0.07 s. A changed file is `install_modified` and nothing runs (`start_failed` when the files could not be checked in time: try again); one changed during or after the check is never used. macOS itself allows only the Node of the install to run there and ends any other program (`Killed: 9`).

**What the vault does not stop:**

- **values leaving without a dialog where you did not ask for one.** `capture fill --from` into the website an item came from does not ask, and neither do a remembered login, a remembered `zks run` command or a remembered place. Another program of your user can start them, and if it also drives the browser on that website it can read the field zks filled;
- a program that replaces the launcher file for good. In an install for one user the file is yours, so that program can put its own there: it does not get the key, but it can show you a false zks and ask for your password. `--system` closes it;
- the values you approve to send to a program or a page: `zks run`, a file or a website holds them after that, and another program can read them there;
- a program that deletes a protected item, or replaces it with an old encrypted value of the same item or with a plain one;
- someone who has your login password, or a dialog of macOS in which you give it to a program that is not zks;
- what other programs read before you protected an item. If you suspect one did, renew the value at the provider.

## Web token capture

The agent drives the non-secret steps in an ego-browser TaskSpace (open the token page, fill the token name and expiry), then hands the secret step to zks:

```sh
zks capture read --space 7 --page p1 --click "loc=role:button[name='Create']" \
  --selector "[role=dialog] input[readonly]" --store zks/vercel --origin https://vercel.com
zks capture fill --space 7 --page p1 --selector "#password" --store indec/password --generate 24 \
  --origin https://api.indec.gob.ar
zks capture fill --space 7 --page p1 --selector "#password" --from indec/password --origin https://api.indec.gob.ar
zks capture fill --space 7 --page p1 --selector "input[type=password]" --store hostinger/vps-root \
  --generate-password 24 --symbols "-().&@?'#,/;+" --origin https://hpanel.hostinger.com
```

- zks builds the script itself (every input embedded only through `JSON.stringify`) and pipes it to `ego-browser nodejs`. The script checks the page origin (`--origin`), optionally clicks `--click` (any ego selector), waits up to 15 s for `--selector` (plain CSS, exactly one element) to hold a value, takes `value` (inputs, textareas) or the trimmed text, blanks the element (`""` or `[captured by zks]`), stores it with `/usr/bin/security -i` (on stdin, hex) and navigates the page to `about:blank`. Once a `--click` ran (or was attempted), the page goes to `about:blank` on every outcome, including `not_found`, `origin_mismatch`, `keychain_failed` and errors.
- `fill` always needs `--origin`. `fill --generate BYTES` (16–128) makes a base64url password in zks, stores it, and the script reads it back inside ego (`security find-generic-password -w`, kept in memory). `fill --generate-password LENGTH` (12–128) makes a password with the policy `password` generator instead: at least one uppercase letter, one lowercase letter, one digit and one symbol, and nothing outside letters, digits and the symbol set. `--symbols CHARS` (only with `--generate-password`) is the set a site accepts, 1–32 distinct printable ASCII punctuation characters (for Hostinger's VPS root password, `"-().&@?'#,/;+"`); without it the set is ``!#$%&()*+,-./:;<=>?@[]^_{|}~``. The set is not secret and may appear in argv. `--generate`, `--generate-password` and `--from` exclude each other; the output, audit (`capture-generate`) and replace dialog are the same as for `--generate`. `fill --from SERVICE/ACCOUNT` fills an existing item, for example a confirmation field: on hPanel's root-password form (12–50 characters, symbols only from `-().&@?'#,/;+`, so `--generate-password 24 --symbols "-().&@?'#,/;+"`) fill the second field with `--from hostinger/<vps>-root --origin https://hpanel.hostinger.com` (same origin, no dialog). hPanel's «Generate a strong password» button reveals the field (`type=text`): toggle visibility back before any snapshot. The script then runs one `page.evaluate` in the page's main frame that re-checks `document.location.origin`, requires `--selector` to match exactly one `<input type="password">` (otherwise `not_password_field`, nothing filled), sets it with the native value setter and fires `input` and `change`. It never uses `page.fill`, so it never reaches into iframes. The value never appears in the script, argv or output.
- `fill --from` runs without a dialog only into the origin the item was last captured or generated from (the latest applied `capture-read` or `capture-generate` audit record of that item). Any other origin, or an item with no such record, asks "zks wants to type the secret saved as <service>/<account> into the website <origin>."; denial exits 3, is audited `denied` and runs nothing. An approved fill does not make the next one silent.
- The script prints one line, `ZKS_RESULT {"ok":true,"length":N}` or `{"ok":false,"code":...}`; zks reads only that line and never relays any other ego output.
- Output: `{ok, command: "capture", mode: "read"|"fill", store, origin, length, auditId, mirror}`. Errors (exit 1): `origin_mismatch` (nothing stored or filled), `not_found`, `not_password_field`, `keychain_failed`, `browser_failed`, `restore_failed`. Usage errors exit 2 and never echo a value.
- One-time codes that are not secrets worth keeping (an e-mail verification code) are not captured: the agent types them with normal ego actions.
- Service `zks` (any case) is reserved: only `zks/vercel` (`--origin https://vercel.com`), `zks/railway` (`https://railway.com`), `zks/supabase` (`https://supabase.com`), `zks/netlify` (`https://app.netlify.com`) and `zks/sheets-hmac` (`https://script.google.com`) can be captured, plus one cPanel API token per cPanel account, `zks/cpanel_<user>_<host>` or `zks/cpanel_<user>_<host>_<port>` (the account the `cpanel` sink reads), only with `--origin https://<host>` or `https://<host>:<port>` as its name encodes; a malformed `zks/cpanel_...` name is refused. All of them only with `read` and only from that origin. `fill` and `login` never use service `zks`; `zks auth status` and `zks doctor` list only the five fixed tokens.
- Replacing an existing Keychain item (`read`, `fill --generate`, `fill --generate-password`) opens an approval dialog first; denial exits 3 and runs nothing. After approval zks reads the old value into memory (never output, audited or put in the script); if the capture then does not end ok (any error code, isolated refusals included, or a thrown error), zks writes the old value back after the script returns and the error output adds `restored: true`. If that write-back fails the error is `restore_failed` (exit 1, audited). The in-memory copy is zeroed in every case; on success the new value stays. The first capture into a new item, `zks/*` included, needs no approval (see [What is guaranteed, and what is not](#what-is-guaranteed-and-what-is-not)).

### Clipboard capture

```sh
zks capture clipboard --store stripe/api-key
```

- Always asks before the clipboard is read: a new item opens `zks: approve saving the clipboard` (`zks wants to save what is on the clipboard in the Keychain as SERVICE/ACCOUNT.`), an existing item the replace dialog (one dialog either way). Denial exits 3 with `not_approved`, reads nothing and is audited `denied`.
- Stores the macOS clipboard (`/usr/bin/pbpaste`, one trailing `\n` or `\r\n` dropped) in the Keychain item, then clears the clipboard with `/usr/bin/pbcopy` only if it still holds the value read (re-read and compared in constant time). The clipboard is cleared only after the item is stored, so a failed write leaves it there to retry.
- Output: `{ok, command: "capture", mode: "clipboard", store, length, clipboardCleared, auditId, mirror}`, never the value. `clipboardCleared: false` means the clipboard changed since the read (left alone) or pbcopy failed: clear it yourself if needed.
- A failed write to an existing item puts the old value back (`restored: true`).
- Errors (exit 1): `clipboard_empty`, `clipboard_unavailable`, `keychain_failed`, `restore_failed`. Service `zks` is refused (exit 2): provider tokens use `zks auth set` or `capture read` from their pinned origin.
- Audited as `sourceKind: "capture-clipboard"` with no origin, so a later `fill --from` of that item always asks.

### File capture

```sh
zks capture file --store gcp/deploy-sa ~/Downloads/my-project-1234-abcd.json
```

For keys a site hands over as a download (a Google service-account `.json`, an Apple `.p8`): zks stores the file in the Keychain without the agent opening it, and deletes it.

- PATH (relative to the current directory or absolute) must be inside `~/Downloads` or the current directory, compared after resolving symlinks of its parent directory (so `..` or a symlinked directory cannot leave them). The current directory counts only when it is strictly inside your home directory (never `~` itself or `/`), and no directory between your home (or the root) and the file may start with `.` (`.ssh`, `.aws`, `.git`...), even when you run it from inside one, so the command cannot reach your dotfiles. A file with more than one hard link is refused too. The file itself must be a regular file, not a symlink, 1 to 65536 bytes. Anything else is `file_invalid` (exit 1) before any dialog, with nothing read or deleted; a missing file is `file_not_found`. Messages may name the path, never the contents.
- Always asks before the file is read: a new item opens `zks: approve saving a file` (`zks wants to save the contents of the file <path> (<size> bytes) in the Keychain as SERVICE/ACCOUNT.`, `zks deletes the file afterwards.`), an existing item the replace dialog naming the same path and size (one dialog either way). Denial exits 3 with `not_approved`, reads nothing, keeps the file and is audited `denied`.
- The file is opened with `O_NOFOLLOW` and must still be the file the dialog named (same inode and size). Its bytes are stored exactly as read, trailing newline included; a file that is not UTF-8 text is `file_invalid` and kept (the Keychain write takes text). The read buffer is zeroed afterwards.
- Only after the item is stored is the file deleted. A failed write keeps the file and puts an existing item's old value back (`restored: true`), or reports `restore_failed`.
- Output: `{ok, command: "capture", mode: "file", store, length, fileDeleted, auditId, mirror}`, never the contents. `fileDeleted: false` (still exit 0) means the delete failed or the path changed after the read: delete the file yourself.
- Errors (exit 1): `file_invalid`, `file_not_found`, `keychain_failed`, `restore_failed`. Service `zks` is refused (exit 2), and so is a path whose dialog line would exceed 420 characters (`dialog_too_long`, exit 2, before the dialog).
- Audited as `sourceKind: "capture-file"`, `provider: "keychain"`, with no path and no origin, so a later `fill --from` of that item always asks.

### Isolated capture (`--isolated`)

By default the secret step runs in the agent's own TaskSpace, so the agent's ego session could look at the page while the token is on it. `--isolated` closes that window: zks opens its own space in a separate ego-browser profile that holds only your provider logins, does the secret step there, and closes the space.

One-time setup (the human, once):

1. In Ego Lite, create a separate profile (for example `zks-capture`), not the default one the agent uses.
2. Open that profile once and log in to each provider you capture from (Vercel, Railway, Supabase, Google Apps Script, API sites). The sessions stay in that profile.
3. Tell zks its id, the `id` that ego-browser's `profiles()` lists for it (`echo 'console.log(JSON.stringify(await profiles()))' | ego-browser nodejs`): `zks config set capture-profile zks-capture`. The change opens an approval dialog; so does `zks config unset capture-profile`. `zks config show` shows it.

```sh
zks capture read --isolated --url https://vercel.com/account/settings/tokens --click "text=Create" \
  --selector "[role=dialog] input[readonly]" --store zks/vercel --origin https://vercel.com
```

- `--isolated` replaces `--space`/`--page` (combining them is a usage error) and needs `--url` (http or https, at most 1000 printable ASCII characters) and `--origin`; the URL must be on that origin.
- Inside the ego script, zks checks `profiles()`: the configured id must be listed (else `isolated_profile_missing`) and must not be the default profile (`isDefault` must be `false`, else `isolated_profile_not_isolated`). It then creates the space `zks-capture-<16 random hex>` with `taskSpace(name, { profileId })`, opens a page, goes to `--url` and requires the page to land on `--origin`; a redirect to a login page or anywhere else is `login_required` (log in once in that profile, then retry). Then the usual `read` or `fill` steps run, and the space is always closed with `task.finish({ keep: [] })` in a `finally`, on success and on every failure.
- No profile configured (or an invalid id in `config.json`) is `isolated_profile_unset`, before any dialog, Keychain write or browser step. All four errors exit 1 and are audited `failed`; nothing is read or filled. A refused isolated `fill --generate` removes the item zks had just created for it; an existing item replaced after approval gets its old value back (`restored: true`).
- Output adds `isolated: true`. A replacement dialog says `The new value is read from <website> (separate browser profile <id>).`
- Honest limit: the agent never gets the space id and never drives that space, but it runs as the same macOS user. While the capture runs, a same-user agent can still list and claim the space by id through ego-browser, or edit `config.json` to point at another non-default profile. `--isolated` narrows the window; a hard boundary still needs a dedicated macOS user for the agent.

### Login (`capture login`)

Logs the agent's browser into a website (a hosting panel, a dashboard) with a password stored in the Keychain, which the agent never sees. The username (an e-mail or login name) is not a secret and is passed as a plain flag:

```sh
zks capture login --recipe hostgator --user me@example.com --from hostgator/password --isolated
zks capture login --origin https://host.example.com:2083 --recipe cpanel --user me --from cpanel/password \
  --space 7 --page p1
zks capture login --origin https://app.example.com --url https://app.example.com/login --user me@example.com \
  --user-selector "#email" --password-selector "#password" --submit-selector "button[type=submit]" \
  --success-selector "[data-test=dashboard]" --from example/password --space 7 --page p1
```

- The approval dialog opens unless you remembered that exact login (see [Remembered logins](#remembered-logins)): it names the website, the page, the user name, the Keychain entry and what happens ("zks types it into the password box and submits the form"), where the password was saved from, and the browser (window and page, or the separate profile). Denial exits 3, is audited `denied` and reads nothing. A dialog line over 420 characters is `dialog_too_long` (exit 2): shorten `--url`, `--user` or the `--from` item name.
- The script (same guarantees as `fill --from`): goes to `--url` (on `--origin`; a pinned `zks` item is never used, any other origin is allowed because you approve it), checks the origin, sets the user field (exactly one non-password input) to the username, then fills the password field through fill's path (one `<input type="password">`, Keychain read inside ego, typed through the keyboard, never in the script, argv, env, output or audit), clicks `--submit-selector` and waits up to 15 s for the page to settle. A failure before the submit blanks the password field and leaves the page on `about:blank`. A pending result with the password field still on the page (the click did not submit, or the form came back) blanks that field before zks reports; the page itself stays.
- Result, exit 0: `{ok: true, command: "capture", mode: "login", origin, from, loggedIn, finalOrigin, pending?, auditId, mirror}`. `loggedIn` is true when `--success-selector` is given and found (it wins over captcha and code-input detection), or, without it, when the password field is gone and no one-time-code input or captcha shows. A captcha frame or code input counts only if it appeared after the submit or the page changed (another URL, or the password field is gone); one already on the login page (an invisible reCAPTCHA, a phone field) does not. Otherwise `loggedIn: false` with `pending`: `captcha` (an iframe whose host contains `captcha`, or a `/recaptcha/` frame), `2fa` (an `input` of type `tel` or `number`, or `autocomplete="one-time-code"`) or `unknown` (the password field is still there on the same page after 15 s: wrong password, or the page did not react). Pending is not an error: the human finishes the 2FA or captcha in the browser. With `--isolated`, a pending login keeps its page open in the capture profile (`task.finish({ keep: [page] })`) and the output adds `space` (`zks-capture-<hex>`) and `page`, so the human finishes the challenge there; a logged-in or failed isolated login closes the space as before. Give `--success-selector` when the logged-in page has number or phone inputs, or they read as `2fa`.
- **Verification code.** When the site asks for the 6-digit code of an authenticator app, keep its setup secret (the base32 text shown next to the QR code) in a Keychain item and add `--totp-from SERVICE/ACCOUNT --code-selector "#code"`, and `--code-submit-selector` unless the page submits the code by itself. The same approval covers both; the dialog adds `Verification code: zks makes it from the secret saved in the Keychain as SERVICE/ACCOUNT and types it.`
  - After the password submit zks waits up to 15 s for that input (exactly one), checks the origin, reads the secret inside ego, makes the code (RFC 6238: SHA-1, 30 s, 6 digits; spaces, `-`, `=` and lower case in the secret are fine) and types it through the keyboard. With less than 5 s left it waits for the next code. Neither the secret nor the code is ever in the script, argv, env, output or audit, or passed to page JavaScript.
  - No code input within 15 s (a device the site remembers) gives the usual result; `--success-selector` avoids that wait. After the code, phone or number inputs of the landing page no longer read as `2fa`. If the code input is still there (the site refused the code), zks clears it and reports `pending: "2fa"`.
  - Output adds `codeFrom: "SERVICE/ACCOUNT"`. Errors: `not_found` when the item is missing (before any dialog), when the code selector matches more than one input or when the submit is not found; `totp_invalid` when the secret is not base32 (no code is typed). If typing or submitting the code fails, zks clears it and leaves the page on `about:blank`.
  - Two logins with the same secret inside 30 s make the same code, which a site may refuse the second time: wait for the next period. A code split into several boxes, 8 digits, SHA-256 and `otpauth://` links are not supported.
- Leaving `--origin` during the flow (a login wall on another origin, an SSO hop) is `login_redirected` (exit 1) with `finalOrigin` (the origin only, never the path). Other errors as `fill`: `not_found` (item, user field or submit), `not_password_field`, `keychain_failed`, `browser_failed`, `isolated_profile_*`.
- Recipes: `--recipe NAME` fills the flags you did not give; explicit flags win. `zks capture recipes` lists them as JSON. `hostgator` (`https://www.hostgator.com/my-account/login`, `#userLoginName`, `#password`, `button[type=submit]`; the form was checked on the live page, the login itself was not run); `cpanel` (your own host, so it needs `--origin`; `--url` defaults to `<origin>/`; `#user`, `#pass`, `#login_submit`); `github` (`https://github.com/login`, `#login_field`, `#password`, `input[type=submit]`); `vercel` (`https://vercel.com/login`, `input[name=email]`, `input[name=password]`, `button[type=submit]`); `railway` (`https://railway.com/login`, `input[name=email]`, `input[name=password]`, `button[type=submit]`); `supabase` (`https://supabase.com/dashboard/sign-in`, `input[type=email]`, `input[type=password]`, `button[type=submit]`); `netlify` (`https://app.netlify.com/login`, `input[name=email]`, `input[name=password]`, `button[type=submit]`); `cloudflare` (`https://dash.cloudflare.com/login`, `input[name=email]`, `input[name=password]`, `button[type=submit]`); `hostinger` (hPanel, `https://auth.hostinger.com/login`, `input[type=email]`, `input[type=password]`, `button[type=submit]`; the form could not be inspected, and a successful login lands on `https://hpanel.hostinger.com`, another origin, so it ends `login_redirected` until recipes can declare a landing origin). With `hostinger`, use `--space ID --page p1`, not `--isolated` (an isolated `login_redirected` closes its space). `login_redirected` with `finalOrigin` exactly `https://hpanel.hostinger.com` only means probably logged in: snapshot the page and continue only if it shows the hPanel dashboard and no login form; any other `finalOrigin`, or a login form, is a failure. The password was typed only into auth.hostinger.com. All are `verified: false`: the selectors come from public documentation and are confirmed on the first real run; if one does not match, pass that flag explicitly.
- Audit: `provider: "capture"`, `action: "capture"`, `sourceKind: "capture-login"`, `target: <origin>`, `variableName: "<service>/<account>"`, result `applied` (the form was submitted, logged in or pending), `denied` or `failed`. `environment` is `code:<service>/<account>` when the login has a verification code, else empty. The username is not recorded.
- Honest limit: the logged-in session then lives in that browser profile, and an agent driving the profile can use it. Prefer `--isolated` (the session stays in the capture profile, not the agent's; the space is closed afterwards, except the page of a pending login, which stays open for the human to finish the 2FA or captcha in that profile) and log out when done. The username appears in the dialog and in the script piped to ego.

#### Remembered logins

An agent that tests an app as several users logs in many times. Declare those accounts once in `zks.policy.json` (names, never passwords):

```json
{
  "logins": {
    "patient": {
      "origin": "https://staging.example.com",
      "url": "https://staging.example.com/login",
      "user": "patient@example.com",
      "userSelector": "#email",
      "passwordSelector": "#password",
      "submitSelector": "button[type=submit]",
      "from": "example-staging/patient"
    },
    "doctor": {
      "origin": "https://staging.example.com",
      "url": "https://staging.example.com/login",
      "user": "doctor@example.com",
      "userSelector": "#email",
      "passwordSelector": "#password",
      "submitSelector": "button[type=submit]",
      "from": "example-staging/doctor"
    }
  }
}
```

```sh
zks capture login --name patient --with doctor --space 7 --page p1   # one dialog, both accounts
zks capture login --name doctor --space 7 --page p1                  # no dialog while it is remembered
```

- `logins` goes next to `targets` and `variables`. Fields: `user` and `from` (required), `origin`, `url`, `userSelector`, `passwordSelector`, `submitSelector`, `successSelector`, `totpFrom`, `codeSelector`, `codeSubmitSelector` (the verification code) and `recipe`, which fills the ones you leave out. They follow the rules of the flags of the same name, and `zks validate` checks them. `--name` cannot be mixed with those flags.
- **Approve this time** covers only the login being started. **Remember...** covers it and every login of `--with`, for 15 minutes or 1 hour, never always. It also works without a policy, for the one login of the flags.
- A remembered login is exact: another website, page, user name, selector, Keychain item (password or verification code), a new secret in one of them, or another browser profile asks again. The browser window does not matter. An item whose modification time zks cannot read is never remembered. If one login of `--with` has such an item, the dialog offers only **Deny** and **Approve**, for the login being started.
- A login that did not ask says `approval: "trusted"` and is audited the same way; the one you remembered says `trustedUntil`. `zks trust list` shows remembered logins without the user name and `zks trust remove <key>` ends one early.
- **What you accept:** until the time ends, any agent on this Mac can log in again with those accounts without asking. Use it for test accounts, not for real ones.
- Start the first login alone and wait for your answer: logins started at the same time, before anything is remembered, each open a dialog.
- One browser profile holds one session per website. Logging in as `doctor` ends the session of `patient` there, so do not run tasks for different accounts of one site at the same time in one profile.

- Every capture is audited: `provider: "keychain"`, `action: "capture"`, `target: "<service>/<account>"`, `environment: <origin>`, `sourceKind: capture-read|capture-generate|capture-from`, result `applied`, `failed` or `denied` (a login is recorded as above). Like `apply`, every capture then pushes pending records to the Sheets mirror (best effort) and reports it in `mirror`.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | ok |
| 1 | a write, check or deploy failed (`zks deploy`: `live` says what visitors get) |
| 2 | usage or policy error |
| 3 | not approved (denied, timed out or no GUI) |

`zks run` exits with the command's own exit code (`128 + N` when signal N killed it) once the command started; the codes above apply before that.

## MCP

`zks mcp` runs a stdio MCP server (protocol version `2024-11-05`) that exposes zks as tools, so any MCP client (Claude Desktop, a coding agent, an MCP gateway) can call zks without a shell:

```sh
zks mcp          # reads NDJSON requests on stdin, writes NDJSON responses to stdout
```

| Tool | zks command | Writes? |
|---|---|---|
| `zks_version` | `zks --version` | no |
| `zks_init` | `zks init [--detect] [--project NAME]` | no |
| `zks_validate` | `zks validate` | no |
| `zks_plan` | `zks plan` | no |
| `zks_inventory` | `zks inventory` | no |
| `zks_where` | `zks where NAME` | no |
| `zks_auth_status` | `zks auth status` | no |
| `zks_audit_list` | `zks audit list` | no |
| `zks_audit_verify` | `zks audit verify` | no |
| `zks_doctor` | `zks doctor [--fix]` | no (fix only touches `~/.config/zks` permissions) |
| `zks_capture_recipes` | `zks capture recipes` | no |
| `zks_apply` | `zks apply` | **no** — returns `not_approved` (exit code 3) |
| `zks_rotate` | `zks rotate` | **no** — returns `not_approved` |
| `zks_capture_login` / `zks_capture_read` / `zks_capture_fill` | `zks capture ...` | **no** — returns `not_approved` |

The MCP server has no GUI: every operation that needs a macOS approval dialog (`apply`, `rotate`, `capture login/read/fill`) returns a structured `not_approved` result naming the command to run in the terminal instead. It has no `run` or `deploy` tool, and a remembered command does not run through it. Read-only tools and `init`/`doctor --fix` work normally. It uses the same keychain, audit store, tool pins and trust store as the CLI, so behaviour matches `zks` exactly.

## Audit

Every apply and rotate appends one record per variable × target (`action: "set"` or `"rotate"`), and every `zks run` one per injected variable (`action: "run"`, see [Run](#run)), to `~/.local/state/zks/audit.db` (SQLite, append-only triggers, SHA-256 hash chain): time, human, agent, project, provider, target, environment, variable name, sensitive flag, source kind, result, provider version, error code, approval mode (`dialog` or `trusted`). There is no field for a value or a hash of a value.

- `zks audit list` — read records.
- `zks audit verify` — check the chain, and check it against the anchor (record count and last hash) that every apply stores in the Keychain item `zks`/`audit-head`; a deleted tail fails with `brokenAt: "truncated"`.
- `zks audit sync` — push to the optional Google Sheets mirror; setup in [docs/apps-script](./docs/apps-script/README.md). `zks config set|unset sheets-webhook` asks for your approval in a dialog.

## System install

```sh
./install.sh --system --dry-run   # print the layout, write nothing
sudo ./install.sh --system        # once, from your own account
```

| Path | Owner, mode |
|---|---|
| `/usr/local/libexec/zks/<version>/` (app, production `node_modules`, `tools.json`, `sbom.cdx.json`, and its own copy of `node`) | `root:wheel`, read-only |
| `/usr/local/libexec/zks/bin/zks` (launcher) | `root:wheel`, `555` |
| `/usr/local/libexec/zks/integrity.json` | `root:wheel`, `444` |
| `/etc/paths.d/zks` (puts the launcher on `PATH` for new shells) | `root:wheel`, `644` |

The build, the skill and the `~/AGENTS.md` block still run and write as you (`$SUDO_USER`), never as root. One step runs as root: the production `npm ci` inside the root-owned app. Both the build `npm ci` (as you, in the repository) and the production one run isolated from your npm config, cache and logs (in user and system installs alike): under `env -i` with a private `HOME`, cache, logs and empty global npmrc and no user npmrc, using the same checked node. It still executes your own `node` and `npm` files and npm's bundled `npmrc`, which your user can modify (same-user limit: install from a trusted state). The launcher is not written to `/usr/local/bin` because Homebrew often makes that directory user-owned; the install refuses to proceed when `/usr`, `/usr/local`, `/usr/local/libexec` or the zks prefix is not root-owned or is group/other-writable. The user-level launcher `~/.local/bin/zks` is removed so it cannot shadow the system one. `zks doctor` reports `install.mode: "system"` and an `ownership` check of the whole prefix (every entry root-owned, not group/other-writable, no symlink); a failed check turns `install.status` into `"ownership"`. Remove it with `sudo ./uninstall.sh --system`.

## Uninstall

```sh
./uninstall.sh
```

Removes the launcher, `~/.local/libexec/zks` (with `tools.json`), the skill and the `~/AGENTS.md` block. Keeps the audit log, `~/.config/zks`, the Keychain tokens and any item `zks capture` stored under another service, and prints where they are. Protected items stay encrypted: run `zks vault unprotect` first for the ones another tool needs.

## Development

```sh
npm ci
npm run check    # typecheck + tests
npm run build    # dist/
npm run deps:check   # exact versions, v3 lockfile in sync, no high/critical npm audit finding
npm run sbom         # CycloneDX SBOM of the production dependencies on stdout
```

CI runs the same steps on every push and pull request to `main` and `develop`, plus `deps:check --strict` (an unreachable registry fails), `npm audit signatures` and an `sbom` artifact.

### Supply chain

- Every dependency in `package.json` is an exact version and `.npmrc` sets `save-exact=true`; `deps:check` fails on a range, a tag, a URL or a lockfile that disagrees with `package.json`.
- `install.sh` runs `deps:check` before building (an offline registry only warns) and writes `sbom.cdx.json` into the read-only install, so the integrity digest covers it.
- socket.dev is not wired in: it needs an account and an API token; `npm audit` plus `npm audit signatures` cover known advisories and registry signatures.

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](./CONTRIBUTING.md) before you start. In short:

- Open an issue first for any change in behaviour. Then fork, branch from `develop` and open the pull request against `develop`. `main` and `develop` are protected: a merge needs a pull request, a review by the maintainer and a green CI `check`.
- Conventional Commits with a DCO sign-off (`git commit -s`). Tests first (RED, then GREEN), one test per rule. Tests, docs and code of one behaviour go in the same commit. Keep a pull request to about 400 changed lines.
- Never let a secret value reach argv, the environment, stdout, stderr, temp files or the audit log, and never write to a new destination without the approval dialog. A change to `src/sinks`, `src/gate`, `src/capture`, `src/platform` or `install.sh` explains its impact on the [threat model](./docs/architecture.md).
- Follow the [Code of Conduct](./CODE_OF_CONDUCT.md). Report vulnerabilities privately as [SECURITY.md](./SECURITY.md) describes, never in a public issue.

Changes are listed in [CHANGELOG.md](./CHANGELOG.md).

## Docs

- [Architecture, trust boundaries and threat model](./docs/architecture.md)
- [Agent flow and source decision table](./docs/agent-flow.md)
- [Google Sheets audit mirror](./docs/apps-script/README.md)
- [Agent skill](./skill/SKILL.md)

## License

zks is free software under the [Apache License, Version 2.0](./LICENSE). You may use, modify and distribute it, also in commercial and closed products, as long as you keep the license and the [NOTICE](./NOTICE) and say what you changed. It includes a patent grant, and comes **without warranty**. This is a summary; the license text is what counts.

Copyright 2026 Mauro Ciappina
