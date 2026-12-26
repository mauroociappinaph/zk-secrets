---
name: zks-secrets
description: "Trigger: secretos, variables de entorno, env vars, API key, token, crear token, Vercel env, AWS SSM, Parameter Store, Secrets Manager, GitHub secrets, Railway variables, Supabase secrets, rotar clave, deploy config. Do every secrets step yourself with zks and zks capture, never seeing values."
---

# zks-secrets

Set secrets and env vars on Vercel, AWS SSM, AWS Secrets Manager, GitHub Actions, Railway and Supabase through the `zks` CLI, and obtain the tokens and API keys they need yourself with `zks capture` in ego-browser. You write names, targets, sources and browser steps; zks moves the values; the human only approves a native macOS dialog for a new destination. You never see a value.

## Do it yourself

The human does not do setup steps. Never tell them to create, copy or paste a token, open a dashboard, or run `zks auth set`, `security add-generic-password` or any other setup command. Do it with ego-browser (their logged-in sessions are authorized) and `zks capture`.

Ask the human **only** for:

- a captcha;
- 2FA, a passkey or a security key;
- a browser-owned prompt (permissions, device chooser) — call `task.handOff()`, say what to do, resume after;
- the zks approval dialog for a new destination, for replacing a Keychain item, for filling a stored item into another origin than it came from, or for a `zks capture login` that is not remembered;
- a 2FA code or captcha after a `zks capture login` reports `pending`.

### How `zks capture` keeps the value away from you

You drive the non-secret steps in one ego-browser TaskSpace (print its `spaceId` and page label). zks then runs its own `ego-browser nodejs` script on that page for the secret step:

- `zks capture read --space ID --page p1 --click <reveal button> --selector <token element> --store <service>/<account> --origin <origin>` — clicks the button, waits up to 15 s for the element to hold a value, moves it straight into the Keychain, blanks the element and navigates the page to `about:blank`.
- `zks capture fill --space ID --page p1 --selector <password input> --store <service>/<account> --generate 24 --origin <origin>` — zks generates a random password, stores it, and fills it into the input. When the site has password rules (an allowed symbol set), use `--generate-password <12-128> --symbols "<the symbols the site allows>"` instead of `--generate`: an uppercase, a lowercase, a digit and a symbol, symbols only from that set (without `--symbols`, zks's default set). `--from <service>/<account>` fills an existing item instead.
- `fill` only fills a password field: `--selector` must match exactly one `<input type="password">` in the page's main frame (not an iframe, a textarea or a text input), else `not_password_field` and nothing is filled.
- `fill --from` runs without a dialog only into the origin the item was captured or generated from. Any other origin (or an item zks never captured) opens "Fill <service>/<account> into <origin>?"; tell the human a dialog will ask and wait.
- `--click` takes any ego selector (CSS, `text=Create`, `loc=role:button[name='Create token']`). `--selector` must be plain CSS (it is read with `document.querySelectorAll` and must match exactly one element).
- Output is metadata: `{ok, command, mode, store, origin, length, auditId, mirror}`. Errors: `origin_mismatch`, `not_found`, `not_password_field`, `keychain_failed`, `browser_failed` (exit 1); usage errors exit 2; a denied replacement or fill exits 3.
- `--origin` (for example `https://api.example.com`) is mandatory for `fill`; always pass it for `read` too. zks checks the page is on it before clicking or reading, and again inside the fill itself.
- After a `--click`, zks leaves the page on `about:blank` whatever happens, success or failure.
- **Prefer `--isolated` when a capture profile is configured** (`zks config show` lists `capture.profileId`). Do the non-secret steps in your own TaskSpace, then run the secret step with `--isolated --url <page that shows the reveal button> --origin <origin>` instead of `--space`/`--page`: zks opens its own space in that separate ego profile (the human's provider logins, not your session), goes to the URL, runs the step and closes the space. Your form input does not carry over, so use it where the URL alone reaches the reveal button (or `--click` does the whole step). Errors: `isolated_profile_unset` (no profile: fall back to `--space`/`--page`; do not run `zks config set capture-profile` yourself, it is the human's setup), `isolated_profile_missing` or `isolated_profile_not_isolated` (tell the human the profile is wrong), `login_required` (ask the human to log in to that site once in the capture profile). Never list, claim or drive a `zks-capture-*` space.

### Logging in to a website (`zks capture login`)

When a task needs a website login (a hosting panel such as HostGator or cPanel, a dashboard), use `zks capture login`; never ask the human for the password and never type it yourself. The password must already be a Keychain item (one zks generated at sign-up with `fill --generate`, or one the human keeps there); the username is not a secret and goes in `--user`.

- Known sites: `zks capture recipes` lists recipes. `zks capture login --recipe hostgator --user <email> --from <svc>/<account> --isolated` (or `--space ID --page p1`). cPanel: `--recipe cpanel --origin https://<host>:2083`. Hostinger hPanel: `--recipe hostinger` (see Hostinger below).
- Other sites: snapshot the login page first (no secret shown), then `zks capture login --origin <origin> --url <login page> --user <email> --user-selector <css> --password-selector <css> --submit-selector <selector> [--success-selector <css of something only the logged-in page shows>] --from <svc>/<account> (--isolated | --space ID --page p1)`.
- A dialog opens unless the human remembered that exact login (then `approval: "trusted"`); tell them it will ask and wait. Exit 3: denied, ask before retrying.
- **A login with a 6-digit verification code** (authenticator app): if its base32 secret is a Keychain item, add `--totp-from <svc>/<account> --code-selector <css> [--code-submit-selector <selector>]` (leave the last one out when the page submits by itself), or `totpFrom`, `codeSelector`, `codeSubmitSelector` in the policy login. zks makes and types the code with the same approval. It never needs `zks run` with a script: never compute, print or type the code yourself. Give `--success-selector` to skip a 15 s wait when the site remembers the device. Two logins with the same secret inside 30 s make the same code, which a site may refuse: wait for the next period. A code split into several boxes is not supported. `totp_invalid`: the saved secret is not base32; tell the human.
- **Several accounts, or the same login more than once** (testing as patient, doctor, patient...): declare each one in `"logins"` of `zks.policy.json` (`{"patient": {"origin", "url", "user", "userSelector", "passwordSelector", "submitSelector", "from": "<svc>/<account>"}}`; optional `successSelector`, or `recipe` to fill fields), run `zks validate`, then `zks capture login --name patient --with doctor (--isolated | --space ID --page p1)`. One dialog lists all of them; **Remember...** (15 minutes or 1 hour) covers them all, **Approve this time** only `patient`. Tell the human that it is one dialog, which accounts it lists and that remembering is for test accounts; never tell them which button to press. Later logins use `--name doctor`.
- Run the first login alone and wait for its answer before starting others: parallel logins each open a dialog. One browser profile keeps one session per site, so do not run tasks for different accounts of the same site in parallel there; do all the work of one account, then the next.
- `loggedIn: true`: continue. `loggedIn: false` with `pending: "2fa"` or `"captcha"`: stop and tell the human to finish the 2FA or captcha in the browser, then continue. If `"2fa"` came with `codeFrom`, zks typed the code and the site refused it, or `--code-selector` did not match: check the selector in a snapshot (zks leaves no code there). Retry only if it matches the code input, once and after 30 s; if it does not match, fix it first, because every retry submits the password again. Then ask the human; without `codeFrom`, use the code options above if the secret is in the Keychain. With `--isolated` the page stays open in the capture profile and the output names it (`space`, `page`): tell the human to finish the challenge there; do not claim or drive that space yourself. `pending: "unknown"`: the login did not go through (wrong password or selectors); snapshot the page (zks blanks the password field before reporting, so no password is shown), tell the human, do not loop. `login_redirected`: the page left the origin; report `finalOrigin` and do not retry blindly.
- Prefer `--isolated` when a capture profile is configured; log out when the task is done.

### Flow A — missing provider token (`missing_token` for Vercel, Railway, Supabase or cPanel; `vercel_forbidden`)

| Provider | Token page | Store | `--origin` (pinned, mandatory) |
|---|---|---|---|
| Vercel | `https://vercel.com/account/settings/tokens` | `zks/vercel` | `https://vercel.com` |
| Railway | `https://railway.com/account/tokens` | `zks/railway` | `https://railway.com` |
| Supabase | `https://supabase.com/dashboard/account/tokens` | `zks/supabase` | `https://supabase.com` |
| cPanel | Security » Manage API Tokens, after `zks capture login --recipe cpanel --origin <origin>` | `zks/cpanel_<user>_<host>[_<port>]`, exactly as the `missing_token` message names it | the target's `origin`, `https://<host>[:<port>]`, as the message names it |

1. Open the token page in your TaskSpace. Take a snapshot **before** creating anything (no secret is shown yet).
2. Fill the form yourself: name `zks-<hostname>` (`hostname -s`), the shortest sensible expiry the provider offers (for example 30 or 90 days), scope limited to the team that owns the project.
3. Do not click the final create button. Run `zks capture read --space ID --page p1 --click "<create button>" --selector "<element that will show the token>" --store zks/<provider> --origin <pinned origin>`. The element usually lives in the dialog that opens, for example `[role=dialog] input[readonly]` or `[role=dialog] code`.
4. Check with `zks auth status`, then retry the apply.

cPanel (one token per cPanel account; the token screen was not verified on a live server, so find every selector by snapshot, none is fixed):

1. Log in: `zks capture login --recipe cpanel --origin <origin> --user <cPanel user> --from <svc>/<account> (--isolated | --space ID --page p1)` (see Logging in above).
2. Open Security » Manage API Tokens and click Create. Take a snapshot **before** creating the token (no secret is shown yet) and pick the selectors from it.
3. Fill the form yourself: name `zks-<hostname>` (`hostname -s`; letters, digits, `-`, `_`, at most 50), and an expiry date (the shortest sensible one, for example 30 or 90 days).
4. Do not click the final create button. Run `zks capture read --space ID --page p1 --click "<Create button>" --selector "<token element>" --store zks/<account> --origin <origin>`, with `<account>` and `<origin>` exactly as the `missing_token` message gives them. cPanel shows the token only once.
5. Confirm "Yes, I Saved My Token": zks has already moved the page to `about:blank`, so open Manage API Tokens again, click "Yes, I Saved My Token" if cPanel still asks, and check that `zks-<hostname>` is listed (snapshot is safe here: the token is shown only once). `zks auth status` does not list cPanel tokens: retry the apply.
6. If Manage API Tokens is missing, the hosting provider disabled API tokens (or the login is a team user): tell the human; do not look for another way in.

### Flow B — third-party API key (a public data API, a SaaS)

1. Register in ego-browser with the user's logged-in identity (their e-mail, or "Sign in with Google" when offered).
2. Password field: `zks capture fill --space ID --page p1 --selector "#password" --store <svc>/password --generate 24 --origin <site origin>`; for a confirmation field, `zks capture fill ... --from <svc>/password --origin <site origin>` (same origin: no dialog). Log in later the same way with `--from` on the same origin. Do not snapshot, screenshot or evaluate the page after a fill: the field holds the password.
3. Verification mail: open the user's Gmail in ego-browser, open the message and click its link with `page.click`; do not print the link or the message body. If the mail holds a one-time verification code instead, it is not a secret to store: read it and type it into the site with normal ego actions (not with `zks capture`), then move on without repeating it.
4. Generate the key on the site and `zks capture read --click "<generate button>" --selector "<key element>" --store <svc>/<account> --origin <site origin>`.
5. Use it: a `{"kind":"keychain","service":"<svc>","account":"<account>"}` source in `zks.policy.json`, then `zks apply`; a new variable or source opens the dialog, also at a trusted destination.

### Flow C — local-only tools (an app that reads the Keychain itself)

Capture straight into the Keychain item the app expects. Example: a tool that reads `security find-generic-password -s mrm-indec -a indec -w` → register at the API site (Flow B), then `zks capture read --click "<generate>" --selector "<token>" --store mrm-indec/indec --origin https://api.indec.gob.ar`. No policy or apply is needed. If `zks vault status` says `on`, add `--plain`, or the tool gets only encrypted text.

### Hostinger (hPanel and a VPS)

1. Log in to hPanel: `zks capture login --recipe hostinger --user <email> --from <svc>/<account> --space ID --page p1`. Do not use `--isolated`: an isolated `login_redirected` closes its space. The recipe's selectors were not verified: if one does not match, snapshot the login page and pass that flag. zks reports `login_redirected` (exit 1) when the page leaves `https://auth.hostinger.com`. `login_redirected` with `finalOrigin` exactly `https://hpanel.hostinger.com` only means PROBABLY logged in: snapshot the page and continue only if it shows the hPanel dashboard and no login form. Any other `finalOrigin`, or a login form, is a failure to report (do not retry blindly). The password was typed only into auth.hostinger.com.
2. VPS root password: hPanel accepts 12–50 characters with an uppercase, a lowercase, a number and a symbol only from `-().&@?'#,/;+`, so use `--generate-password 24 --symbols "-().&@?'#,/;+"`. Generate it straight into the field: `zks capture fill --space ID --page p1 --selector "<root password input>" --store hostinger/<vps name>-root --generate-password 24 --symbols "-().&@?'#,/;+" --origin https://hpanel.hostinger.com`. If the form has a second confirmation field, fill it with `zks capture fill --space ID --page p1 --selector "<confirmation input>" --from hostinger/<vps name>-root --origin https://hpanel.hostinger.com` (same origin, no dialog). Never use the page's own generator: that password would be stored nowhere. hPanel's «Generate a strong password» button also reveals the field (`type=text`): if the field was revealed, toggle its visibility back before any snapshot. Do not snapshot the page after the fill.
3. The VPS itself is reached with an SSH key that zks does not manage (zks has no SSH or VPS target). Do not store a Hostinger API token with zks: nothing uses it.

### When a capture fails

- `not_found` after the click revealed a token: do **not** snapshot or screenshot the page. Navigate it away (`page.goto` the token list), delete the orphan token by its name in the list, and retry with another `--selector`.
- `origin_mismatch`: the page is not where you expect (redirect, phishing, login wall). Snapshot it (no secret shown), fix the navigation, retry.
- `not_password_field`: nothing was filled. Snapshot the page, pick a selector for the one `<input type="password">` in the main frame, retry. Never fill a password into another kind of field.
- `browser_failed`: check the TaskSpace id and page label; do not open a new TaskSpace to recover.
- `vault_locked`: zks has no key for the protected items; the message says why. After an upgrade it asks for `zks vault unlock`: tell the human to run `zks vault unlock`, type the login password and choose "Always Allow"; do not run it yourself and never answer that prompt. Then retry.
- `vault_damaged`: the protected value does not open. If it is one item, capture it again; never try to read or repair it. If several stopped opening at once, another program touched the Keychain: store nothing new, tell the human and point to "Vault" in the README.
- `vault_key_missing`: the vault was on and its key is gone, or zks was installed without the protected launcher. Nothing was stored. Tell the human; do not add `--plain` to get around it.
- `old_zks_running` (`vault on`, `vault protect`): an older zks is still running. Tell the human its process ids; never stop it yourself.
- `start_failed`: zks could not check its own files in time and ran nothing. Try once more; if it repeats, tell the human.
- `install_modified`: a file of the installed zks changed. Tell the human; do not reinstall on your own.
- Exit 3 on a replacement or a `fill --from`: the human denied replacing an existing item or filling it into that origin. Ask before retrying.

## Hard rules

- Never see, ask for, print or store a secret value. Every `zks` output is metadata only; keep it that way.
- Never snapshot, screenshot, `page.evaluate`, `page.fetch`, read or print a page while a secret may be shown (a new token, an API key) or after a `zks capture fill` (the password field holds it). Let `zks capture --click` perform the reveal, every time. One-time e-mail verification codes are the exception: type them yourself with normal ego actions.
- Never print or read Keychain items (`security find-generic-password -w`, `security dump-keychain`). zks reads them itself.
- `zks vault status` lists which items other programs can read. Run `zks vault on` or `zks vault protect` only when the human asks: a tool that reads a protected item by itself stops working, so ask which items to leave out with `--except`. `zks vault unprotect` always opens a dialog. Never touch the Keychain item `zks`/`vault-key`.
- Call only `zks` for secret values. Do not call provider CLIs or APIs to read or write secrets.
- Never pass `--value`, `--secret`, `--token` or `--password`. zks rejects them; do not look for a workaround.
- Never read `.env*` files, `auth.json`, `op read`, `vercel env pull`, `aws ... --with-decryption`, `aws secretsmanager get-secret-value` or the secret views of provider dashboards.
- When a command needs secrets (tests, migrations, a seed script), run it as `zks run --only A,B -- <cmd> [args]` instead of reading `.env` files, `vercel env pull` or `op read`. Wrap one command at a time; never `zks run` a shell, an agent session, `printenv`/`env` or anything that prints or sends its environment.
- Never tell the human to run `zks auth set` or `security add-generic-password`; capture the token yourself (Flow A).
- Never edit, chmod or replace files under `~/.local/libexec/zks` (including `tools.json`), `~/.local/bin/zks` or `~/.config/zks/integrity.json`.
- Never script, click, focus or dismiss the zks approval or prompt dialog (`osascript`, accessibility tools, `cliclick`, browser automation). The human answers it.
- If the human pastes a secret in chat: do not use it, do not repeat it, do not write it anywhere. Say it is now exposed and recommend rotating it, then capture a new one yourself.
- Literal `value` is only for `sensitive: false` variables. Every `source` needs `"sensitive": true`; zks rejects a source on a non-sensitive variable. If in doubt, mark it sensitive.
- Never use the Keychain service `zks` as a source: it holds zks's own tokens and is rejected. `zks capture` writes it only for `vercel`, `railway`, `supabase` and `sheets-hmac`, from their pinned origins, and never fills from it.
- At most 20 writes per apply (`too_many_operations`), 420 characters per dialog line and 6000 per dialog (`dialog_too_long`); split with `--only` / `--target`.
- Never edit `~/.config/zks/trust.json` or read the `zks`/`trust-hmac` Keychain item. Only the human adds trust, with **Remember...** in the dialog (15 minutes, 1 hour, 8 hours or always for a destination; 15 minutes or 1 hour for one exact `zks run` command or for logins); never tell them which time to pick, and expect the dialog again once a timed trust ends (`trustedUntil` in the output), and for any value not approved at that destination; you may run `zks trust list` and `zks trust remove <key>`.

## Workflow

1. **Doctor, once per session.** Run `zks doctor`. If it or another command fails on `~/.config/zks` or `~/.local/state/zks` (missing directory, permission error), run `zks doctor --fix` (it only creates those directories with 700 and chmods zks's own files to 600) and follow each `notFixable[].command` it prints only as described in this step. If `install.status` is not `"ok"` (`mismatch`, `not-installed`), reinstall it yourself only from a clean checkout of the published code: `cd ~/dev/zk-secrets && git fetch origin && git status --porcelain` must be empty and `git rev-parse HEAD` must equal `git rev-parse origin/main`; then run `./install.sh`. Never edit the code to make doctor pass. If the checkout is not clean or HEAD differs, or status is `mismatch` right after a reinstall, stop and report it: that can mean tampering. `tools["ego-browser"]` must be `true` for `zks capture`.
2. **Policy.** Look for `zks.policy.json` in the project root. If missing, run `zks init --project <name>`. Edit it with names, targets and sources only. Choose the source kind:

   | Situation | `source` |
   |---|---|
   | The key comes from a website | capture it first (Flow B), then `{"kind":"keychain","service":"<svc>","account":"<account>"}` |
   | The site gives the key as a downloaded file (Google `.json`, Apple `.p8`) | `zks capture file --store <svc>/<account> <path>` (in `~/Downloads` or the project; always asks, then deletes the file), then `{"kind":"keychain","service":"<svc>","account":"<account>"}`. Never open, `cat` or move the file yourself |
   | Human keeps it in 1Password | `{"kind":"op","ref":"op://Vault/Item/field"}` — the `op://` reference is not secret |
   | New random key (signing key, webhook secret) | `{"kind":"generate","bytes":32}` — warn: a NEW value on every apply, so it rotates each time |
   | Already in the macOS Keychain | `{"kind":"keychain","service":"...","account":"..."}` |
   | Migrating an existing `.env` file | `{"kind":"dotenv","path":".env.production","key":"NAME"}` — pass the path, never open the file; it must be a relative `.env*` file inside the project (no `..`, no absolute path) |
   | Only the human knows it and no site issues it | `{"kind":"prompt"}` — zks opens a hidden dialog |
   | The human says they already copied it | `{"kind":"clipboard"}` — read at apply, always asks (even for trusted destinations), cleared only if unchanged; to keep it, `zks capture clipboard --store <svc>/<account>` then `keychain`. Never ask the human to copy a secret, and never run `pbpaste` yourself |
   | Non-sensitive config (`sensitive: false`) | `"value": "..."` instead of `source` |

3. **Validate.** `zks validate`. Fix every listed issue and rerun until `"ok": true`.
4. **Plan.** `zks plan --only A,B --target t1,t2`. Show the human the list (name → `destination`, sensitive, source). The approval dialog shows the same destinations.
5. **Apply.** `zks apply --only A,B --target t1,t2` with the narrowest selection. Values the human already remembered for a destination open no dialog (`"approval": "trusted"`); a new variable, another source or a changed value at that destination asks again. For anything new, say "a macOS dialog will ask you to approve these writes" (Deny / Approve once / Remember...) and wait; do not retry a denial on your own. If the output has `trust: "invalid"`, tell the human the trust file was altered.
   - **Effects.** `plan` shows `effect` per write and an `effects` summary (for example Vercel: "applies on the next deployment; redeploy to use it now"). Tell the human which redeploys or restarts are needed after the apply; `apply` never redeploys.
   - **Where, before any rotation or renew.** Before `zks rotate NAME` or renewing a value at its source, run `zks where NAME` (read-only: paths, line numbers and kinds, never a line of text; no dialog). Tell the human every `unmanaged` entry (a place that uses the key and zks does not write: update it by hand or add a target first) and every `consumers` entry (code and scripts that read it and may need a restart or redeploy), and that places outside the repository (backup jobs, servers) are not searched. `truncated: true` means more than 20,000 files: say the list is incomplete. Never open the listed files to look at the value.
   - **Rotate.** When the human asks to rotate a generated secret (a leaked or old signing key, a DB password zks generated), run `zks rotate NAME` (optionally `--target t1,t2`) instead of `apply`: it writes a new value to its targets and rewrites the variables derived from it (templates such as `DATABASE_URL`, public keys). The dialog always opens, even for trusted destinations; say so and wait. `not_rotatable` means the variable is not generated by zks: rotate it at its origin (1Password, the provider site) and run `apply`. zks revokes nothing: tell the human to revoke the old value at its provider when that matters.
   - **Check, after any rotation or renew.** After `zks rotate NAME` or after renewing a value at its source and applying it, run `zks rotate NAME --check` (read-only: each destination's last-modified time from provider metadata, never a value; no dialog, no audit record; works for non-generated variables too). Report every check that is not `current` to the human: `stale` (likely still the old value), `missing` (not there) and `unknown` with its `reason` (railway, supabase and docker-swarm give no timestamp; no audited write; a failed call such as a missing token). Exit 0 means all `current`; exit 1 is a finding, not a reason to rotate again on your own.
   - **Run.** `zks run --only DATABASE_URL,STRIPE_SECRET_KEY -- pnpm test` resolves those variables (all of the policy without `--only`) and starts the command with them in its environment only. The dialog shows the command, its arguments, the directory and the names (Deny / Approve this time / Remember... for 15 minutes or 1 hour): say so and wait. While the human has that exact command remembered it runs with no dialog; any change to its arguments, directory, variables, sources, files given as arguments or any file of the project folder (`node_modules` included, `.git` excluded; also one the command itself writes) asks again, and a command that reads the clipboard always asks. Never edit the files a remembered command uses, to do something the human did not approve. `command_changed` (exit 1) means one of its files changed after the approval and nothing ran: tell the human before you run it again. `folder_unchecked` (exit 1) means the folder could not be checked in time and nothing ran: you may run it again. On success zks prints nothing and exits with the command's own code, so recognise a denial by the `not_approved` JSON on stdout (exit 3, nothing ran), not by the exit code alone: the command itself may exit 3. `command_not_found` (exit 1) and `arguments_too_long` (exit 2, more than 300 characters of arguments) come before any dialog. Generated variables are skipped unless named; naming one (or a variable derived from one) in `--only` is a usage error: their values exist only at their destinations. A `zks: audit anchor/mirror: ...` line on stderr does not change the command's result. `--target` is not valid for `run`.
   - **Deploy.** When the human asks to publish to production on Vercel and the policy has a `deploy` object, run `zks deploy` at the root of the repository; never run `vercel deploy`, `vercel promote`, `vercel pull` or `vercel env pull` yourself. First, without secrets: install dependencies, build workspace packages, commit, push and `git fetch`. A dialog opens every time: say so and wait. It can take many minutes, with one line per minute on stderr; do not stop it. If this project never used `zks deploy`, tell the human it has not been proven against real Vercel and suggest a throwaway project first. The JSON says what happened: `live` is the version visitors of `deploy.domain` get, or `"unknown"`. Exit 0: published and confirmed. Exit 3: denied, nothing changed. Exit 1 with `promoted: false`: production was not changed; do what `error.message` says. Exit 1 with `promoted: true`: tell the human at once `error.message`, `live` and `previous`, and do not deploy again on your own. `secret_in_output` or `source_map_in_output`: correct the build, never the check. The build runs in a macOS sandbox without the Keychain, the zks folders, the logins of AWS, `gh`, SSH, the Vercel CLI or 1Password, other apps, or writes to `.git`, `/opt/homebrew` and `/usr/local`: a build that needs one must do that step before the deploy. `sandbox_unavailable`: your own shell is probably sandboxed, so ask the human to run it in a normal terminal. `output_changed`: a process still writes to the output; find it, do not just retry. `output_unchecked`: it could not be read again in time; deploying again is fine. To add `deploy` to a policy, take the exact `teamId`, `projectId`, production `domain` and CLI version from the human or the project's configuration, and give the build only the variables it needs. Never read the files of `.vercel`.
   - **Inventory.** To answer "where is X and how old is it", run `zks inventory` (metadata from the audit log, no network); for "which keys should I change", run `zks inventory --older-than 90d` (only writes older than 90 days plus never-written entries). Each policy entry carries `renew`: follow it (`how: "rotate"` → its `command`; `how: "source"` → do its `step` (or each `from[].step`) yourself as this skill describes (zks capture read or zks capture file), then its `then`; `how: "edit"` → change the policy, then `then`). zks never revokes: when `renew.revoke` is present, tell the human the old value is still valid at the provider and never revoke or delete it yourself without asking the human first. Suggest `apply` for `never_written` and cleanup at the provider for `not_in_policy` (no `renew`).
6. **Report.** Show only the JSON `results`: `name`, `target`, `result`, `version`, `auditId` (plus `error.code` when failed). Exit codes:

   | Code | Meaning |
   |---|---|
   | 0 | every write applied |
   | 1 | a write or check failed (see `error.code`) |
   | 2 | usage or policy error (fix the command or policy) |
   | 3 | not approved: denied, timed out or no GUI; nothing was written |

7. **Credentials.**
   - `missing_token` for Vercel, Railway, Supabase or cPanel: Flow A. Never ask the human for the token.
   - `vercel_forbidden` (Vercel answered 401/403): the `zks/vercel` token cannot access that project, usually because its scope is another team or the personal account, or it expired. Do not report it as "no permission" and stop: run Flow A, choosing as scope the team the message names (or the personal account), replace `zks/vercel` (replacing an existing token opens an approval dialog for the human: say so and wait, never click it), then retry the apply (or the `zks rotate --check`, where it shows as `unknown` with this message as its reason). Only if the logged-in Vercel account is not a member of that team, tell the human which team to join.
   - AWS uses the existing AWS SSO or profile. If credentials are expired, run `aws sso login` (add `--profile <name>` when the target sets `profile`) yourself; the human only completes the browser sign-in or 2FA step if one appears.
   - GitHub: zks reads the `gh auth login` token with `gh auth token` and calls `api.github.com` itself. If `missing_token`, run `gh auth login --web` yourself and finish the device flow in ego-browser; `github_unavailable` means `gh` was not found at install time (install it with `brew install gh`, then reinstall zks as in step 1); `github_failed` carries the HTTP status (for example 403: the login lacks write access to the repo).

## Policy example

```json
{
  "version": 1,
  "project": "acme-shop",
  "targets": {
    "vercel-prod": { "provider": "vercel", "projectId": "prj_REPLACE_ME", "teamId": "team_REPLACE_ME", "environments": ["production", "preview"] },
    "ssm-prod": { "provider": "aws-ssm", "region": "us-east-1", "prefix": "/acme-shop/prod/", "roleArn": "arn:aws:iam::123456789012:role/zks-secret-writer" },
    "sm-prod": { "provider": "aws-sm", "region": "us-east-1", "prefix": "acme-shop/prod/", "profile": "acme-prod" },
    "github-prod": { "provider": "github", "repo": "acme/shop", "environment": "production" },
    "railway-prod": { "provider": "railway", "projectId": "REPLACE-ME", "environmentId": "REPLACE-ME", "serviceId": "REPLACE-ME", "tokenType": "project" },
    "supabase-prod": { "provider": "supabase", "projectRef": "abcdefghijklmnopqrst" }
  },
  "variables": {
    "STRIPE_SECRET_KEY": {
      "sensitive": true,
      "description": "Stripe live secret key, kept in 1Password",
      "source": { "kind": "op", "ref": "op://Production/Stripe/secret_key" },
      "targets": ["vercel-prod", "ssm-prod", "sm-prod", "github-prod", "railway-prod", "supabase-prod"]
    },
    "LOG_LEVEL": {
      "sensitive": false,
      "value": "info",
      "targets": ["vercel-prod", "ssm-prod", "github-prod", "railway-prod", "supabase-prod"]
    }
  }
}
```

Names match `^[A-Za-z_][A-Za-z0-9_]{0,127}$`; target keys match `^[a-z0-9][a-z0-9-]{0,62}$`; `project` matches `^[A-Za-z0-9._-]{1,64}$`. Keychain `service`/`account` match `^[A-Za-z0-9_.-]{1,128}$`; `op://` references are printable ASCII without spaces.

## Target fields

| Provider | Required | Optional | Rules |
|---|---|---|---|
| `vercel` | `projectId`, `environments` (non-empty subset of `production`, `preview`, `development`) | `teamId`, `gitBranch` | Ids match `^[A-Za-z0-9_.-]{1,100}$`; `gitBranch` has no `..`. Sensitive variables cannot target `development`. Sensitive → Vercel type `sensitive`, plain → `plain`. |
| `aws-ssm` | `region` (e.g. `us-east-1`), `prefix` | `profile`, `roleArn`, `kmsKeyId` | `prefix` starts and ends with `/` (e.g. `/app/prod/`). `kmsKeyId` is `alias/<name>`, a key UUID or a KMS ARN. Sensitive → `SecureString`, plain → `String`. |
| `aws-sm` | `region`, `prefix` | `profile`, `roleArn`, `kmsKeyId` | `prefix` has no leading `/`; empty or segments ending in `/` (e.g. `app/prod/`). |
| `github` | `repo` (`owner/name`, at most 100 characters) | `environment` (`^[A-Za-z0-9_.-]{1,255}$`) | Sensitive → Actions secret, plain → Actions variable. |
| `railway` | `projectId`, `environmentId` | `serviceId`, `tokenType` (`account` or `project`), `skipDeploys` (boolean) | Ids match `^[A-Za-z0-9-]{1,64}$`. Without `serviceId` the variable is shared across the environment. |
| `supabase` | `projectRef` (exactly 20 lowercase letters or digits) | — | Edge Functions secrets. Names must not start with `SUPABASE_`. |

`roleArn` matches `arn:aws:iam::<12 digits>:role/<name>`; zks assumes it for 15 minutes with a session policy that only allows writes under `prefix`.

## Audit

- `zks audit list [--limit N] [--project P]` — metadata records (time, human, agent, project, provider, target, variable, result). Captures appear with `provider: "keychain"`, `action: "capture"`, `target: "<service>/<account>"` and the page origin. Never values.
- `zks audit verify` — checks the hash chain and the Keychain anchor; exit 1 (`brokenAt` a record id or `"truncated"`) means the local log was altered. Tell the human.
- `zks audit sync` — pushes pending records to the Google Sheets mirror, if configured.

## When to stop and ask the human

- A captcha, 2FA/passkey, browser-owned prompt, or a zks approval dialog is waiting (see "Do it yourself").
- `zks doctor` install status is not `ok`.
- The human must choose between real options you cannot infer: which project, team or environment gets the value, or which existing account to use.
- A dialog was denied (exit 3): ask whether to retry; never retry silently.
