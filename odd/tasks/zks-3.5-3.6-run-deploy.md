Timed approval for one exact `zks run` command (3.5.0), then `zks deploy` for Vercel (3.6.0). Source: the audit log shows about 34 HisMia `zks run` approvals since 2026-11-19 (18 web deploys, 12 production TOTP tests).
Flow: feature branch -> develop -> release/X.Y.Z -> main, tag, `./install.sh`. Each version ships on its own.

## Specs
S1 (user, 3.5.0): approve for a time one exact `zks run` command. "solo el mismo ejecutable, argumentos, carpeta y variables. Si cambia algo, pregunta de nuevo. No habría opción «Siempre»." Only 15 minutes and 1 hour.
S2 (user, 3.5.0): "guardaría también la huella del archivo, con un máximo de 1 hora".
S3 (user, 3.6.0): "un `zks deploy` con el deploy de Vercel ya definido".
S4 (user): "asegurate que no halla ningun tipo de reisgo ni error": every risk is closed, tested or written down.

Design of 3.5.0:
D1 Key. The approval is a trust.json entry `run:<sha256>:<absolute executable>` with `expiresAt`. The digest covers canonical JSON of: project; executable path, its realpath and content sha256; args in order; cwd; search path; for each injected variable its name, `sensitive` and full source spec, including the specs of every variable it depends on (template, public-key); and D2.
D2 Fingerprinted files, as sorted [path, realpath, sha256]: every argument (and the part after `=` of an argument) that names an existing regular file relative to cwd; every argument without "/" that resolves to an executable on the search path (so `env vercel` and `npx tsc` pin the inner tool); and `package.json` of cwd when present. Also the `.js`/`.json` file Node.js loads for a name without extension, and the interpreter of every pinned script. An unreadable file, a folder, a pipe or a device makes the command not rememberable, never silently skipped.
D3 Dialog. `run` shows Deny / Approve this time / Remember..., and the list has only 15 minutes (preselected) and 1 hour. "always", "8h" or any other token is a denial. The text replaces "zks asks every time" with what Remember covers and its limit: other files the command uses may change without asking. English and Spanish, no dialog cut, limits respected.
D4 Never rememberable: a selection that reads the clipboard, directly or through a dependency (plain Deny / Approve).
D5 A remembered run opens no dialog and is audited `approval: "trusted"`; a dialog one stays `"dialog"`. Failures keep the approval they had.
D6 No swap window. The digest is recomputed right before the command starts, for every run; if it changed since the dialog (or the trust check) nothing runs, exit 1, `command_changed`, audited failed.
D7 trust.json is re-read right before saving (apply and run share one helper), so a `zks trust remove` made while a dialog is open is not undone. Failing to save never blocks the approved run; it is reported as one JSON line on stderr (the child owns stdout).
D8 `zks trust list` describes the entry (`command <executable>, exact arguments, folder, values and files`), never the arguments. `zks trust remove <key>` ends it. `zks dev` shares the behavior because it delegates to run.
D9 The MCP server still never runs a command without a dialog, even when it is remembered.
D11 A run without a dialog gets an empty standard input, so a remembered interpreter cannot be fed another program.
D10 README (also its "Honest limit" and the sections that say run always asks), CHANGELOG Unreleased, skill/SKILL.md, docs/ and help text say exactly this, including the residual limits: files used indirectly are not pinned, and the child holds the values.

Design of 3.6.0, `zks deploy` (decided by the agent, see L2). Today's flow: `vercel pull`, `vercel build --prod`, source map check, `vercel deploy --prebuilt --prod`, health check, promote to roll back (HisMia deploy-prod.yml, vercel-rollback.sh).
E1 Policy. One optional `deploy` object: `provider: "vercel"`, `teamId`, `projectId`, `branch`, `cli` (exact Vercel CLI version), `variables` (names of policy variables given to the build), optional `commitVariable` (receives the commit SHA) and optional `healthUrl` (https). Strict validation like the rest of the policy; clipboard and generated variables are refused.
E2 One dialog per deploy, always, Deny / Approve only, never remembered. It shows project and team, commit SHA and subject, branch, folder, variables with sources, the health URL, and that a failed health check restores the previous version.
E3 Before the dialog, with no secret read: git work tree clean (untracked files included), HEAD contained in `origin/<branch>`, CLI version equal to `cli`. HEAD and cleanliness are checked again after the build and before the upload.
E4 Least privilege. The build runs project code: it gets `variables` and never the Vercel token. `pull`, `deploy` and `promote` get the token and never the variables. The token is never in argv: it goes in the CLI's own credentials file (600) inside a private temporary `--global-config` directory (700), removed on every exit including signals.
E5 The build output is refused, before any upload, when `.vercel/output/static` is missing, has a `*.map` file or `sourceMappingURL=`, or contains the value of any sensitive variable.
E6 Users never see an unverified build: `deploy --prebuilt --prod --skip-domain`, confirm READY and the right project through the API, then promote. If the production deployment is no longer the one seen before the dialog, nothing is promoted (`production_changed`).
E7 After promoting, confirm the production deployment id through the API, then poll `healthUrl`. If it fails, promote the previous deployment, confirm it, and exit 1 saying exactly which version is live. An unconfirmed state is reported as unknown, never as success.
E8 One deploy at a time per folder (exclusive lock). The build output and the environment files `vercel pull` writes under `.vercel` are removed on every exit.
E9 Audit: action `deploy`, one record per outcome with the commit and deployment id; a denial is audited. CLI output goes to stderr through the redactor, stdout is one JSON result. MCP never deploys.
E10 Out of scope, documented: installing dependencies, building workspace packages, API and database deploys and their compatibility checks. The project runs those first, without secrets.

E11 (corrects E1, E6, E7) What visitors get is read from the domain, not from the project. `deploy.domain` is a required bare hostname, checked to be a verified domain of that project. "Live", `previous`, the confirmation of a promotion and of a restore all mean: the deployment id the Vercel alias of that domain points to. No other API field decides it. A domain with no deployment yet means there is no previous version. The dialog shows the domain.
E12 Unconfirmed promotion. When the live version stays unknown after the promotion was requested, `healthUrl` is still probed: healthy leaves it and reports `promote_failed` with live unknown; unhealthy asks for the restore of `previous`, once. Exit 1 in every case. No restore is asked while another promotion or rollback, not ours, is pending or done: `health_failed` names it.
E13 Output check, more: a linked folder inside `static` must stay inside `static`, else refused; values `vercel pull` wrote are searched in `static` too (16 characters or more, except names with a public prefix, system names such as VERCEL_*, and plain http(s) URLs without credentials); secrets are also searched HTML-escaped and with \u00XX escapes. The check stops on a signal and has a time limit.
E14 Progress: one stderr line when each step starts and one per minute while it runs, never a value.
E15 Honest docs: never run against real Vercel by the authors, first use on a throwaway project; code of the build that leaves its process group survives it and, like any program of the same user, could read the token file or the Keychain item.

## Tasks
- [x] T1 S1 S2 S4 D1-D10: timed approval of an exact run command. Risk: item 2. Route: worker, then verify and native review. Commit: c650b7b, 166376b and the hardening commit after it
- [x] T2 release 3.5.0. Commit: tag v3.5.0
- [x] T3 S3 S4: `zks deploy`. E1-E10. Risk: items 2 and 5. Commit:
- [ ] T4 release 3.6.0. Commit:

## Log
L1 (user, verbatim): "SI. Y despues hace la  3.6.0 de zks deploy y asegurate que no halla ningun tipo de reisgo ni error" (SI answers: "¿Avanzo con la 3.5.0 así, con 15 minutos y 1 hora como únicas opciones?")
L2 (user, verbatim): "toma el rol de CTO superior y toma las decisiones vos". The agent decides design and delivery; provider consent still belongs to the user.
L3 (evidence): vercel 48.12.1 has no VERCEL_TOKEN support and reads the token from its credentials file under --global-config. The Mac has 65.11.0 installed while the HisMia runbook pins 48.12.1, hence `cli`.
L4 (user, verbatim): "El permiso --admin es para todas las versiones." Used only with green CI.
L5 (user, verbatim): "ok hace hasta la 3.10.0 y ⭐ Chequeo de compatibilidad entre API y web antes de publicar." Scope and order: Queue in RELEASE_POLICY.md. 3.7.0 to 3.10.0 get their own feature document when they start.
L6 (decision): the worker left standard input open as a documented risk of a remembered command; closed instead (D11).
L7 (user, verbatim): "Hace hasta la la 3.6.0 una vez que est etodo en main e instalada en la mac no sigas con el resto". Stop after 3.6.0; 3.7.0 to 3.10.0 stay queued.
L8 (evidence): the native review found folders and pipes unpinned (fixed, approved). The verifier ran other code in a remembered command through `node deploy` -> deploy.js and a planted `node_modules/.bin` interpreter (both closed), and by racing a file swap against the start (131 of 300 tries; not closable from zks, now stated in README and architecture; needs a hostile program running as the same user).
L9 (decision): restore uses Vercel's rollback endpoint, because a deployment promoted before cannot be promoted again. Secrets under 8 characters are refused for the build. Not run against real Vercel: it stays off until a policy has a `deploy` object, and the first real use must be a throwaway project.
L10 (evidence): native review approved with 11 advisories; the verifier blocked on missing docs and on `targets.production` having no documented meaning. Decision: E11-E15, in the same version.
L11 (evidence): second review approved, 7 advisories; second verification found one blocker (success reported when someone else publishes during the health check). Fixed: the domain is read again after the health check. Advisories fixed in the same commit: file links out of static, readable build output, bounded retry before a restore.
