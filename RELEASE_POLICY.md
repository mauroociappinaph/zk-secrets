# zk-secrets Release Policy

## Versioning
- Follows Semantic Versioning: MAJOR.MINOR.PATCH
- Current version: see `package.json`; the queue of upcoming releases is the Release plan at the end of this file.

## Release Checklist

### ✅ Pre-Release
- [ ] TypeScript typecheck passes: `npm run typecheck`
- [ ] Tests passing: `npm test` (minimum 90% tests)
- [ ] Build successful: `npm run build`
- [ ] Changes documented in CHANGELOG.md
- [ ] Release policies reviewed

### ✅ Optimization #5: Short-circuit Validation
- [ ] Early exit validation tested manually
- [ ] Backwards compatibility verified
- [ ] No breaking changes in public API

### ✅ New Features
- [ ] Documentation updated
- [ ] Tests covering new cases
- [ ] Performance benchmark if applicable

### ✅ Post-Release
- [ ] Git tags: `git tag v2.3.0`
- [ ] `git push origin v2.3.0`
- [ ] Announcement in relevant channels

## 📦 Branch Strategy

```
main        → Production (always stable)
release/*   → Preparing next release
feature/*   → New features (this optimization #5)
bugfix/*    → Bug fixes
```

## 📝 ChangLog Entry Format

Each release must have an entry like this:

```
## 2.3.0 (FECHA)
### Optimizaciones
- short-circuit validation en validatePolicy (early exit mode)

### Bugfixes
- (listar bugs arreglados)

### Features
- (listar features nuevas)

### Breaking Changes
- (if applicable, document what changed)
```

## 🛡️ Release Gate

Before publishing a new version:

1. ✅ `npm run typecheck` - passes without errors
2. ✅ `npm test` - minimum 90% tests passing (currently 538/540 = 99.4%)
3. ✅ `npm run build` - successful build
4. ✅ Manual verification - early exit optimization tested
5. ✅ CHANGELOG.md updated with corresponding entry

## Release plan

The queue, worked top to bottom. Cut a release from what is merged and verified; a theme can ship in several cuts.

### 3.1.0 — released 2026-12-20
Audit fixes for 3.0.0 (odd/tasks/audit-fixes-3.1.md): db-credential hardening, audit import/backup/restore, honest CI.

### 3.1.1 — released 2026-12-20
`db-credential` TLS: `ca`, a closed `urlParams` allowlist and real handshake tests. MySQL sessions are killed on expiry, sweeps are audited, and housekeeping failures are reported as `warnings`. The git pre-commit hook. Docs and package hygiene. (odd/tasks/releases-3.1.1-3.2.0.md)

### 3.2.0 — released 2026-12-20
`zks audit restore` runs inside one SQLite transaction, so concurrent writers keep their records. The capture commands exist once, with no import cycles.

### 3.2.1 — released 2026-12-20
- `audit restore` verifies outside the write lock (only O(1) checks inside), and checks the committed log afterwards. The audit log is opened with `busy_timeout` before the WAL switch: a real bug where zks processes starting together could fail with "database is locked", found while chasing a flaky test.
- `db-credential`: verified TLS URLs for Prisma on PostgreSQL (`client: "prisma"`).
- CI fails on any import cycle (madge).
- MySQL with an IP-literal host and TLS stays refused. mysql2 3.27.0 (the latest, pinned) checks an IP host against "localhost" and ignores custom identity checks; the upstream override is still an open PR (sidorares/node-mysql2 #2295, related issue #2177). Revisit when a mysql2 release verifies IP hosts.

### 3.3.0 — released 2026-12-20
Plain-language approval dialogs in the Mac's language (English or Spanish), with clearer buttons, compact lines and the full KMS key identity. The README explains what each dialog says and what to choose (odd/tasks/release-3.2.1-dialogs.md T6).

### 3.4.0 — released 2026-12-22
Approve a destination for a limited time: "Remember..." in the apply dialog offers 15 minutes, 1 hour, 8 hours or always, with the end time signed in trust.json.

### 3.5.0 — released 2026-12-22
Approve one exact `zks run` command for 15 minutes or 1 hour; any change to it, its files or its variables asks again (odd/tasks/zks-3.5-3.6-run-deploy.md).

### 3.6.0 — released 2026-12-22
`zks deploy`: publish a commit in production on Vercel with one dialog, a token the build never sees, a check of the output, and a restore when the health check fails. Never run against real Vercel by the authors: the first use must be a throwaway project (odd/tasks/zks-3.5-3.6-run-deploy.md). Also a rare wrong `pending` answer of `zks capture login`.

### 3.6.1 — released 2026-12-22
Security: a remembered place covers only the values approved there; places remembered before ask once more (odd/tasks/zks-3.6.x-hardening.md T1).

### 3.6.2 — released 2026-12-22
Security: the build of `zks deploy` runs in a macOS sandbox, only what was checked is published, and a remembered command covers its project folder (odd/tasks/zks-3.6.x-hardening.md T2, T3).

### 3.7.0 — released 2026-12-25
Fewer dialogs for logins: remember one exact login for 15 minutes or 1 hour, and approve several accounts of the policy in one dialog (odd/tasks/zks-3.7-remember-login.md). Asked by the owner ahead of the queue, which moved one number.

### 3.8.0 — released 2026-12-25
`zks capture login` types the 6-digit verification code of a login with the same approval as its password, without showing it (odd/tasks/zks-3.8-login-code.md).

### 3.9.0 — released 2026-12-26
`zks vault`: Keychain items hold encrypted text that only zks can open, and macOS gives the key only to the zks launcher (odd/tasks/zks-3.9-vault.md). Asked by the owner ahead of the queue, which moved one number. Not done: an independent attack test of the launcher; until then, protect the items of zks first and the others after some days of use. Cost while open: a flaw there would give the vault key to a program of the same user, the situation of every item before 3.9.0.

### Dropped
- Atlassian login in two steps (owner, 2026-12-26): the Atlassian MCP covers the tickets. The code stays on the local branch `feat/login-two-steps`.

### Queue (approved by the owner on 2026-12-22, in this order, each one its own cut)
- **3.10.0** `zks deploy status`, `zks deploy rollback`, and the API/web compatibility check before a deploy: the live API must be the commit being deployed, or an ancestor with no change in the declared API paths.
- **3.11.0** Compare the variables that should exist with the ones each destination has (names and dates, never values), and check that a provider credential works before using it.
- **3.12.0** Named commands in the policy (`zks run <name>`). A name never widens an approval: the 3.5.0 fingerprint rules apply.
- One browser session per account, so tasks for different users of one site can run at the same time (today they replace each other's session in one profile). No version yet: the owner approved only the two parts of 3.7.0. Cost while open: such tasks must run one after the other.

### Next
Nothing else is queued. New findings go here with their version, why they were deferred, and their cost while open.
