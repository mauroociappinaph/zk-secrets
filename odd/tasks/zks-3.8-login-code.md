The verification code of a login (TOTP), typed by zks with the same approval as the password. Ships as 3.8.0.
Before: the agent ran `zks run -- node totp.mjs` for each login (31 dialogs in the audit log), saw the code and typed it itself.
Atlassian leaves the queue (owner, 2026-12-26; its local branch feat/login-two-steps stays). TOTP was 3.9.0.

## Specs
S1 (user, approved proposal): "TOTP dentro del login": "zks pondría la contraseña y el código con la misma aprobación, sin mostrarle el código al agente."
S2 Options of `capture login`: `--totp-from SERVICE/ACCOUNT` (Keychain item with the base32 secret), `--code-selector CSS`, optional `--code-submit-selector SELECTOR` (absent: the page submits by itself). Policy login fields `totpFrom`, `codeSelector`, `codeSubmitSelector`, same rules; `--name` refuses the flags like the others. `--totp-from` and `--code-selector` go together, and `--code-submit-selector` needs them, else a usage error (`logins.NAME: ...` in validate). The item follows the rules of `--from` (service `zks` refused). `--code-selector` is plain CSS matching exactly one input.
S3 Script, after the password submit, only when a code is configured: wait until the code input appears (up to waitMs). It counts when new since the submit or once the page changed, as the existing rule for code inputs. Then: check the origin, read the item inside ego (same reading as the password), compute RFC 6238 (SHA-1, 30 s, 6 digits; spaces, `-`, `=` and lower case accepted in the secret), wait for the next period when less than 5 s are left, check origin and the single input again in one secret-free evaluate that clears and focuses it, type with `page.keyboard.insertText`, confirm that the input holds 6 digits, click the submit selector if given, and wait again until the code input is gone or the success selector shows.
S4 Never as an evaluate argument, never in output, audit, argv, env or script text: neither the secret nor the code.
S5 Results. Logged in: as today (after the code step, phone or number inputs of the landing page do not mean 2fa). No code input within waitMs: the existing verdict (a remembered device is `loggedIn: true`; a success selector avoids the wait). The code input still there at the end: cleared, `loggedIn: false`, `pending: "2fa"`. A captcha: `pending: "captcha"`. Page left the origin: `login_redirected`. Missing item: `not_found` before any dialog, also for `--with` (`the Keychain item of login "NAME" was not found`). Secret not base32: new code `totp_invalid`, exit 1, field left empty. Submit selector not found or typing failed: the input is cleared and the page goes to about:blank, `not_found` / `browser_failed`.
S6 Dialog (en, es), one more line after the password line when configured: `Verification code: zks makes it from the secret saved in the Keychain as X and types it.`; each `--with` line names its item too. No jargon ("TOTP" is not used in dialogs).
S7 A remembered login also covers the code item, its modification time (unknown: not rememberable) and both code selectors. Another value asks again.
S8 Output adds `codeFrom: "SERVICE/ACCOUNT"` when configured; the audit record puts `code:SERVICE/ACCOUNT` in `environment`.
S9 Without the new options: script behavior, output, dialog and audit stay as they are.

## Tasks
- [x] T1 S1-S9: src, tests, help, README, skill/SKILL.md, CHANGELOG `## [Unreleased]`. Risk: item 2.
- [x] T2 release 3.8.0, sync, install, HisMia logins file.

## Log
L1 user: "Si entonces hacelo asi y segui con el TOPT y borra todas las copias de trabajo wt- que estan obsoletas"
L2 Evidence for T1: commit 43f19c3 and the fix after it; a real ego-browser run against a local page (right code: logged in; wrong code: pending 2fa, field empty); independent verification S1-S9 met; native review approved, its findings fixed in the same release. Not verified: the real dialog, the real Keychain item and hismia.com.
