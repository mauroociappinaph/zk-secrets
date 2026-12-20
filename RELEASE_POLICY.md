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

### 3.2.1 — next
| Item | Why deferred | Cost while open |
| --- | --- | --- |
| `audit restore` verifies the whole chain while holding the write lock | Needs a design that verifies before `BEGIN` and only re-checks the head inside. | On a very large log a concurrent zks append fails loudly ("database is locked") instead of waiting; no record is lost silently. |
| `db-credential` with Prisma on PostgreSQL | Prisma does not accept `sslmode=verify-full`, which the `urlParams` rule requires. It needs Prisma-specific TLS keys checked against a real Prisma client. | A Prisma PostgreSQL consumer cannot get a verified-TLS URL from `urlParams` today. |
| MySQL with an IP-literal host and TLS | mysql2 cannot verify an IP before login; this needs a driver change upstream or a different driver. | Such policies are refused; use the DNS name in the certificate. |
| A CI check that runs madge | Needs madge as a pinned dev dependency, so it is its own dependency change. | A new import cycle would only show up in review. |
