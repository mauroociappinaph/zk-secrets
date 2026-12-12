# zks Hostinger: site password rules for `capture fill` and an hPanel login recipe

Makes `zks capture fill` generate a password that a site's password rules accept (Hostinger's VPS root password
in hPanel was the case that failed), and adds a `hostinger` login recipe for hPanel.
Branch `feat/hostinger-support` (from `origin/main` at `d22e911`, v2.1.0). Nothing here was run against a live Hostinger page.

## Specs

**S1** — Password rules of a site. Owner, verbatim: "mejora la herramienta zks para que sea compatible con hostinger si necesitas agregar nuevas funcionalidades o lo que sea necesario agregarlo".

What failed (2026-12-11): the hPanel VPS root-password field requires 12–50 characters, one uppercase, one lowercase, one number and one symbol from exactly `-().&@?'#,/;+`, and no other symbol. `zks capture fill ... --generate 24` filled 32 base64url characters with a symbol outside that set, so the agent fell back to the page's own generator and the password was stored nowhere.

Design (agent-owned):

- `zks capture fill ... --store SERVICE/ACCOUNT --generate-password LENGTH [--symbols CHARS] --origin ORIGIN`: a password made by the existing policy generator (`generate` format `password`, `src/sources/resolve.ts`; no second copy of the algorithm), stored in the Keychain and filled like `--generate`.
- `LENGTH` is an integer 12–128, else `--generate-password must be an integer between 12 and 128`.
- `--symbols CHARS` (only with `--generate-password`, else `--symbols needs --generate-password`): 1–32 distinct printable ASCII punctuation characters (no letters, digits, spaces or repeats), else `--symbols must be 1-32 distinct printable ASCII punctuation characters`. Without it the generator's default symbol set is used.
- The password has at least one uppercase letter, one lowercase letter, one digit and one symbol of the set, and no character outside letters, digits and the set.
- `--generate`, `--generate-password` and `--from` are mutually exclusive: `capture fill takes --store with --generate or --generate-password, or --from alone`.
- The symbol set is not secret (it may appear in argv); the value never appears in argv, stdout, stderr, the script or the audit (canary test). Output stays `{ok, command, mode, store, origin, length, auditId, mirror}`; the audit `sourceKind` is `capture-generate`, as for `--generate`.
- Replacing an existing item asks first, as `--generate` does.
- Preset `--preset hostinger-root`: not added (see L3).

**S2** — hPanel login recipe. Owner, verbatim: "ahora que hostinger está funcionando y abierto en ego lite pasale al zks para que configure e instale su nueva versión".

Design (agent-owned): a `hostinger` entry in `LOGIN_RECIPES` (`src/capture/recipes.ts`): origin `https://auth.hostinger.com`, url `https://auth.hostinger.com/login`, `input[type=email]`, `input[type=password]`, `button[type=submit]`, no success selector, `verified: false`. Help, README, skill, CHANGELOG and the tests that pin the recipe list (`test/capture-login.test.ts`, `test/mcp.test.ts`) follow.

## Tasks

- [x] T1 — S1: `--generate-password` / `--symbols` on `capture fill`, exported password generator, help, README, skill, CHANGELOG, architecture capture data flow step 5, tests. Route: worker.
- [x] T2 — S2: `hostinger` recipe, help, README, skill, CHANGELOG, tests. Route: worker.

## Log

L1: User request, verbatim: «mejora la herramienta zks para que sea compatible con hostinger si necesitas agregar nuevas funcionalidades o lo que sea necesario agregarlo» and, after renting the server, «ahora que hostinger está funcionando y abierto en ego lite pasale al zks para que configure e instale su nueva versión».

L2: Out of scope: storing a Hostinger API token (no scope defined and nothing in zks uses it) and any SSH/VPS target (it reverses the recorded «no ssh://» decision of the `docker-swarm` target and needs its own design). The VPS is reached with an SSH key that zks does not manage.

L3: No `--preset hostinger-root`. The only preset mechanism is `LOGIN_RECIPES`, which describes login forms for `capture login --recipe`; a password rule is a different thing on a different command, so a preset would be a new mechanism with one use. The skill documents the two flags instead: `--generate-password 24 --symbols "-().&@?'#,/;+"`.

L4: The hPanel login form could not be inspected on 2026-12-11: auth.hostinger.com answers 403 to non-browser clients and the owner's browser was already signed in. A successful hPanel login lands on `https://hpanel.hostinger.com`, a different origin. `capture login` treats any page that leaves `--origin` as `login_redirected` (exit 1) and recipes have no allowed landing origin, so with this recipe a successful login is expected to report `login_redirected` with `finalOrigin: "https://hpanel.hostinger.com"`. Not invented here; follow-up: an allowed post-login origin per recipe.

L5: `--symbols` rejects repeated characters: the generator draws uniformly from the joined class string, so a repeat would silently weight that symbol.

L6: Independent verification of T1–T2: no blockers. Advisories applied: 1 (regression test `test/password-generator.test.ts`: the real `generatePassword` over a random source stepping through every byte value, for the Hostinger, default and `#` sets; an all-0xff source throws `source_failed`), 2 (`test/capture-password-failures.test.ts`: on fill failure of a new item, fill failure with restore and ego throwing with restore, the generated value is absent from stdout, stderr, argv, env, the script, the raw audit bytes and the decoded audit records, and the `--symbols` set is not audited), 4 (the hostinger login test asserts `finalOrigin === "https://hpanel.hostinger.com"`), 5 (skill and README: use `--space ID --page p1`, not `--isolated`; `login_redirected` to exactly `https://hpanel.hostinger.com` only means probably logged in, confirmed by a snapshot of the dashboard with no login form), 6 (skill and README: fill a confirmation field with `--from hostinger/<vps>-root`; hPanel's «Generate a strong password» button reveals the field, toggle it back before any snapshot). Open: 3 — a random-source failure of `--generate-password` is not audited, the same as `--generate`; 7 — symbols such as `"`, `\` and `` ` `` were not verified through the real Keychain (`security -i`).

L7: Leak tests proven by mutation in a scratch copy under the OS temp dir: the redactor scrubs every stdout form the test checks, so the stdout mutation also had to drop `redactor.register(value)`; with it, all three failure tests fail with `stdout leaked the generated value`. Writing the value to `process.stderr` on the failure path (redactor kept) fails all three with `stderr leaked the generated value`. Follow-ups: an allowed post-login origin per recipe (L4), so a hostinger login can end `ok`; auditing a random-source failure of `capture fill` (advisory 3); a real-Keychain check of quote, backslash and backtick symbols (advisory 7).

L8: Release 2.2.0 (branch `release/2.2.0` on `ae920ad`): version `2.2.0` in `package.json`, `package-lock.json` (top-level fields only) and the MCP `SERVER_VERSION`, with the tests that pin it (`test/mcp.test.ts`); CHANGELOG Unreleased entries became `[2.2.0] - 2026-12-11`. Compare links left as they were: no `v2.x` tags exist and the 2.0.0–2.1.0 releases added none.
