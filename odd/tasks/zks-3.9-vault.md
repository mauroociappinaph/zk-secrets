Vault: Keychain items that other programs of the same user cannot read. Ships as 3.9.0; the queue moves one number.
Today any program can read them with `/usr/bin/security find-generic-password -w`, with no prompt (checked with a dummy item).

## Specs
S1 (user): protect the Keychain better: "Hoy, cualquier programa que corra con tu usuario puede leer las claves que guarda zks." "hace la 3. toma el rol de cto y decidi vos todo sin tocar bingun aechivo de hismia"

Design (CTO). Daily use must show no new prompt. Facts measured on this Mac (macOS 27.2, M3):
F1 An item added with SecItemAdd by an ad-hoc signed program with hardened runtime is readable by that exact build only: another build with the same identifier gets an error when interaction is off.
F2 DYLD_INSERT_LIBRARIES is ignored by it.
F3 The official Node has `get-task-allow`, so a debugger can read the memory of zks. A copy re-signed ad hoc with hardened runtime and only `allow-jit` and `allow-unsigned-executable-memory` runs zks and refuses the debugger.
F4 A script in `ego-browser nodejs` can read from a unix socket served by another process.
F5 Node 22 has `--disable-sigusr1`.

S2 Protected value: the Keychain item stays (same service, account); its value becomes `zks1:` + base64(iv 12 | tag 16 | ciphertext), AES-256-GCM, additional data `service/account`, so a value moved to another item does not open. The master key is 32 random bytes in item `zks`/`vault-key`.
S3 Launcher: a small Swift program built by install.sh replaces the sh launcher on macOS (hardened runtime, ad hoc). Same fixed environment as today (HOME, USER, LOGNAME, LANG, PATH, ZKS_AGENT_LABEL, no core files), plus `--disable-sigusr1`. Before anything it checks every file of the installed app against a digest compiled into it and refuses on any difference (`install_modified`, exit 1). Then, if `vault-key` exists, reads it with user interaction OFF, puts it in a pipe and execs the app's own re-signed Node with `ZKS_VAULT_FD=<n>` (`ZKS_VAULT_STATE=locked` when macOS refuses). Never prints it, never puts it in argv or env.
S4 zks reads the pipe to the end and closes it before anything else runs or any child starts, and removes both variables from its environment. No child process ever inherits the descriptor.
S5 `zks vault status`: `{ok, state: "off"|"on"|"locked"|"unsupported", protected: [...], plain: [...]}` for the items zks knows (its own token accounts, and applied captures in the audit log that still exist). Names only.
S6 `zks vault on`: creates the key through the launcher (a hidden internal action, not Node, so the item belongs to the launcher). Refuses when a key exists. If the key is missing while a protected item exists, says so and creates nothing.
S7 `zks vault protect SERVICE/ACCOUNT...|--all`: for each item: read, encrypt, write, read back, decrypt and compare; on any failure put the old value back and report. Already protected: `unchanged`. `--all` is every known item of S5. `--all --except S/A,S/A` leaves some out. No dialog (it only reduces who can read).
S8 `zks vault unprotect SERVICE/ACCOUNT...`: back to plain; ALWAYS asks (dialog in plain words, en and es); denial exits 3.
S9 Every zks read opens a `zks1:` value by itself; without the key the error is `vault_locked`, which says to run `zks vault unlock`. A value that does not open (moved, damaged, other key) is `vault_damaged`; never treated as a plain value and never typed or sent.
S10 Every zks write keeps the state of an existing item. A new item is protected when the vault is on, unless `--plain` is given (`capture read|fill|file|clipboard`), for a local tool that reads the Keychain by itself. The output of a capture adds `protected: true|false` only when the vault is on.
S11 `zks vault unlock`: after an upgrade the launcher is another build, so macOS refuses the key. This is the only command with user interaction ON: macOS asks once for the login password ("Always Allow"). install.sh says so at the end when a key exists; it never triggers the prompt itself.
S12 Browser script (capture read, fill, login, code): with a protected item the script does not call `security`. zks serves the value over a one-use unix socket in a new 0700 temporary directory: one connection, one item, a random 32-byte token that the script sends first, a deadline equal to the script timeout; a wrong token closes it for good. `read` sends the captured value to zks the same way and zks stores it. A login with a code uses one socket per value. The value never enters the script text, argv, env or files. Plain items keep today's path exactly.
S13 Protecting an item changes its modification time. A `protect` or `unprotect` must not make the dialogs say "it was changed after that" when it was not: the audit record of the action carries the origin forward when the item was unchanged before. Remembered logins of the item ask once more.
S14 With the vault never turned on, output, dialogs, audit, Keychain items and scripts are as in 3.8.0.
S15 Without swiftc or codesign, or on Linux, install keeps the sh launcher: `vault status` is `unsupported`, `vault on` refuses with the reason.
S16 Docs say what it does not stop: a program that rewrites the installed files in the instant between the check and the start (the `--system` install closes it), the values a human approves to send to a program or page, deleting items, and someone with the login password.

## Tasks
- [x] T1 S2, S4-S10, S13, S14: src/vault, Keychain, commands, dialogs, audit, tests, help.
- [x] T2 S12: one-use socket for the browser script, tests.
- [x] T3 S3, S6, S11, S15: Swift launcher, install.sh, tests on macOS only.
- [x] T4 S16, README, SECURITY, architecture, skill, CHANGELOG.
- [x] T5 release; install only after the running publisher (zks 3.6.2 process) ends; protect items after that.
Risk of all: items 1 (stored values), 2 (security), 5 (installer).

## Log
L1 user (2026-12-26): "hace la 3. toma el rol de cto y decidi vos todo sin tocar bingun aechivo de hismia"
L2 Rejected: a second keychain with a password (readable by everyone while unlocked, one more prompt); Touch ID for each read (a prompt for each remembered action); a separate macOS user (changes daily work).
L3 Independent verification: F1 every write and conversion holds `vault.lock`, and a conversion never overwrites a value another program wrote; F2 `lastCapture` looks names up as 3.8.0 did, so an item with a long name asks; F3 the docs list the uses that ask nothing, a replaced launcher, the shell-launcher fallback and older versions; F4 with the vault on a plain `audit-head` is not believed either, and `vault on` protects it and `trust-hmac` at once; F5 with the key deleted a new item is refused (`vault_key_missing`), never stored plain; F6 `vault on` and `protect` refuse while an older zks runs (`old_zks_running`); F7 with the vault locked, commands on plain items work and report `anchorError`.
L4 Review G1-G11. G1 replaces S3 and S4 as built: the launcher starts a helper and becomes the signed node, which runs a loader compiled into the launcher; the helper reads the app once, compares those bytes with the digest, and sends them with the key through a pipe only after the process it serves runs that node (code signature seen by the system). The loader runs the app from memory. The helper serves only the launcher that made it: besides the code of its parent it checks that the parent had the same process version when it made the helper, because a program can start the helper and then become the launcher. G2 a plain value left in an item recorded as protected is protected again by the next write. G4 new state `broken`.
L5 H1: a program in the place of the app's node could run the genuine node afterwards, with its own code and the inherited pipe, and got the key. Now macOS itself enforces which node may run: the launcher becomes it with POSIX_SPAWN_SETEXEC and a launch constraint on its code hash, and the helper accepts only that as the first program. build.sh proves at install that a wrong hash is refused, or install.sh falls back to the shell launcher. Before macOS 14.4 zks runs without the key and says why.
L6 Independent attack testing of the launcher was not completed (the verifier stopped). Evidence: native review of the launcher slice, permanent tests of the two leaks found, reading by the owner's agent. Adoption is gradual: own items of zks first.
L7 `vault unlock` after an upgrade was tried by the owner with a test keychain: one macOS prompt, "Always Allow", and later commands did not ask.
