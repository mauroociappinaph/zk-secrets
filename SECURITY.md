# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.3.x | yes |
| < 0.3 | no |

Fixes land on `develop` and ship in the next 0.3.x release; older minors get no backports.

## Reporting a vulnerability

Report vulnerabilities privately. **Do not open a public issue, discussion or pull request for a vulnerability.**

- Use GitHub private vulnerability reporting: [Report a vulnerability](https://github.com/mauroociappinaph/zk-secrets/security/advisories/new) (repository **Security** tab → **Advisories** → **Report a vulnerability**).
- Include the zks version (`zks --version`), macOS and node versions, the install mode (user or `--system`), the steps to reproduce and what an attacker gains.
- Never include a real secret value, a real provider token or audit records with real project or variable names. Use throwaway values.

You will get an acknowledgement within **7 days**. The maintainer then confirms or rejects the report, agrees a fix and disclosure date with you, and publishes a GitHub Security Advisory with credit (unless you prefer not to be named).

## Scope

In scope: anything that lets an agent or another process

- obtain a secret value through zks: through its argv, environment, stdout, stderr, temp files, the audit log, the dialog, an error message, a `zks capture` script or a provider write zks makes to a destination other than the one shown;
- bypass the approval dialog or the trusted-destination check: a write to a new destination, or of a value (name, `sensitive`, fixed value, source, or any of these in a variable it is built from) not approved for that destination, a `zks rotate` or a `zks deploy` without the dialog, a deploy that publishes something other than the approved commit or gives the Vercel token to the build, a build that reads the token, the zks folders, the Keychain or the logins its sandbox hides, or that makes a later git or Vercel command of `zks deploy` do it, a `zks run` without the dialog unless that exact command is remembered and its time has not run out, a dialog that hides or misstates a write, or a forged trust entry accepted without the HMAC key;
- read a Keychain item protected with `zks vault` without the login password or a use of zks that asks nothing by design (below): from the Keychain, the launcher, the memory of zks, a program put in the place of its Node, the socket of a capture, or a module zks loads from outside its install;
- tamper with the audit log without `zks audit verify` detecting it.

Out of scope: the limits zks already documents as limits, above all what an agent running as the **same macOS user** can do (read plain Keychain items with `/usr/bin/security`, delete or replace any item, replace the launcher file of a user install, start a `fill --from` into the website the item came from or a login, command or place the human chose to remember and read the value there (these ask nothing, also for a protected item), run a zks older than 3.9.0 with protected items, edit `~/.aws/config` or `~/.config/gh`, replace Homebrew binaries, rewrite the local audit log in a tamper-evident way). They are described in the threat model in [docs/architecture.md](./docs/architecture.md) and in the "Honest limits" part of [README.md](./README.md#what-is-guaranteed-and-what-is-not). They are not vulnerabilities; a way around one of zks's checks that does **not** rely on them is.

The same goes for code that `zks deploy` builds and that leaves its process group: it keeps running after the build, still inside the sandbox of the build, and can reach what that sandbox does not close, such as other files of yours or a service that runs outside it (see [Deploy](./README.md#deploy)). `zks deploy` has not been run by the authors against a real Vercel project.

Also out of scope: the providers' own access rules after a write (who can read an SSM SecureString, a Railway variable), and vulnerabilities in `gh`, `op`, `docker`, ego-browser or the providers themselves (report those to their vendors).
