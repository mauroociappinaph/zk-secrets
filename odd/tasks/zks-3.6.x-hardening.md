Hardening after 3.6.0. Source: residual risks told to the owner, a read-only audit, and probes of macOS sandbox-exec (27.2.1).
Order: 3.6.1 = T1 alone (security fix, ships first). 3.6.2 = T2 and T3.

## Specs
S1 (user): "Mitiga los riesgos que me pasaste y cualquiera que encuentres". The two told: a file swapped while a remembered command starts; the Vercel token read while `zks deploy` pulls or uploads.

T1 design, trust covers what was shown:
A1 Today a remembered place skips the dialog for ANY variable and source sent there. An agent that edits the policy can send another Keychain or 1Password item to a remembered `.env`, repository or project with no dialog. From now on a remembered approval covers the place AND the exact values approved: variable name, `sensitive`, literal value or source spec, and the same for every variable it derives from.
A2 Stored in the signed entry as `values: [{name, digest}]`. Several entries may share a place, each with its own end. An operation is trusted when an active entry has its place and its digest. `[NEW place]` marks a write that is not covered; when the place is known but the value is not, the mark is `[NEW value for this place]` (Spanish: `[VALOR NUEVO para este lugar]`).
A3 Entries saved before this have no `values`: they still verify, cover nothing, and `trust list` says that they ask again. The next Remember replaces them for that place. `trust list` shows the names covered. `trust remove <place>` removes every entry of the place.
A4 The dialog note says that Remember covers these values at these places; a new value, or another source for the same name, asks again.
A5 Every read-modify-write of trust.json (remember, remove, restore) holds one exclusive lock, and the file is replaced atomically with mode 600. A remove made at any moment is never undone. A lock that cannot be taken in 5 s is an error, and never trust.

T2 design, a remembered command covers its folder:
B1 The digest of a remembered `zks run` also covers the folder: every entry (files, folders, links; `node_modules` included, `.git` excluded) under the Git work tree root of cwd, or cwd without Git, by path, type, size, inode, mtime and ctime in nanoseconds, and link target. Named files outside it get the same stamp next to their sha256. A program cannot set ctime, so a file swapped and put back also asks again: the start race drops from unlimited silent retries to one.
B2 Any change in the folder asks again, also one the command itself made. Too many entries (300,000) or too slow (10 s) means not rememberable, never partly checked. `run` approved once keeps today's checks and speed: no folder walk is needed to start it.
B3 Dialog, README, help, skill and docs say it. What stays: imports from outside the folder, and one attempt at the start race by a program of the same user, which can read the Keychain directly anyway.

T3 design, the build of `zks deploy` is confined:
C1 `vercel build` runs under `/usr/bin/sandbox-exec` with a profile zks writes: everything allowed except reading or writing the zks config, state and install folders, the Keychain files and the temporary token folders; running `security`, `osascript`, `launchctl`, `open`, `at`, `crontab`; the Keychain services; and writing LaunchAgents. It is inherited by every descendant, also one that leaves the process group. If the sandbox cannot be applied, the deploy stops (`sandbox_unavailable`); there is no unconfined fallback.
C2 The checked output is the uploaded one: `.vercel/output` is stamped (B1 function) when checked and compared after the upload; a difference is `output_changed` and nothing is promoted.
C3 Evidence with the real CLI: vercel@48.12.1 from npm, run in scratch against a local fake API (`--api http://127.0.0.1`), never against Vercel: pull, a confined build of a small static project, deploy --prebuilt. Not committed as a test.

Not in scope, told to the owner: any program of the same user can read Keychain items through /usr/bin/security. Closing that changes daily use (a locked keychain or a separate system user) and needs an owner decision.

## Tasks
- [x] T1 A1-A5. Risk: items 2, 3. Commit:
- [x] T2 B1-B3. Risk: item 2. Commit:
- [x] T3 C1-C3. Risk: items 2, 5. Commit:

## Log
L1 (user, verbatim): "Mitiga los riesgos que me pasaste y cualquiera que encuentres"; then "ok" to the plan (confined build, one attempt, real CLI against a local fake).
L2 (evidence): sandbox-exec denied the private folder, exec of /usr/bin/security, and a detached descendant; node and network kept working; a nested sandbox-exec fails, so it is used for the build only.
L3 (evidence): vercel@48.12.1 ran the whole `zks deploy` flow against a local fake API with the build confined. It also uploads `.vercel/routes.json` and any `filePathMap` path, even outside the project: now checked, and refused outside. Open: whether real Vercel sets `aliasAssigned` with `--skip-domain`; if not, the upload times out after 30 minutes and nothing is published.
L4 (evidence): the verifier escaped the build sandbox by rewriting the `.git` file of a linked worktree. Fixed for worktrees, separate git folders, folders below the top level and submodules; git after the build runs confined too. The final profile ran the real CLI 48.12.1 with a static project and a real Next.js 15.5 build against a fake API.
L5 (user, verbatim): "Actualiza el readme eso si"; "Agregale lalicencia tambien"; "dejalo como pendiente esto" (the Atlassian login).
L6 (evidence): the second verification found that newer Vercel CLIs (65.11.0) run the project's `vercel.ts` unconfined during `deploy`. Decision: accept only 48.12.1, the version checked, until another one passes the same check. More logins hidden from the build.
