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

### 3.1.1 — next
| Item | Why deferred | Cost while open |
| --- | --- | --- |
| `db-credential`: per-source CA bundle, and `sslrootcert` in the delivered PostgreSQL URL | Different topic (TLS compatibility). Needs its own design and verification. | Databases behind a provider-private CA (Supabase direct connections, RDS, Cloud SQL) fail TLS verification. The workaround is adding the CA to Node's store. libpq clients may need `sslrootcert` in the URL. |
| `db-credential`: report housekeeping-sweep failures in `apply` output | Changes the resolver/apply output contract that other sources share. | When the admin cannot list users, expired users pile up silently. `zks db-credential sweep` reports this. |
| `db-credential`: test that a mismatched host-name certificate is refused | Needs a TLS test server with generated certificates. | Host-name verification is pinned by option tests, not by a handshake. |
| `db-credential` (MySQL): end the open sessions of users the expiry event already dropped | `DROP USER` in an event cannot kill sessions; needs a procedure or a sweep by prefix, with its own verification. | A pooled MySQL connection of an expired credential keeps working until it closes. |
| `db-credential`: write an audit record for `sweep --all` | Touches the audit record types that 3.1.0's audit work also changed; its own slice. | A revoke that causes an outage leaves no trace in the audit chain. Stdout carries the details. |
| `db-credential` (MySQL): a URL TLS parameter that Node clients (mysql2, Prisma) honor | Same TLS-compatibility theme as the CA bundle. | `ssl-mode=VERIFY_IDENTITY` is a MySQL CLI/Connector option. Node clients ignore it and need their own TLS options. |
| Husky hooks: `core.hooksPath` points to an invalid path, and pre-commit greps for text tsc never prints | Different topic (tooling). | Hooks do not run. CI is the gate. |

### 3.2.0
| Item | Why deferred | Cost while open |
| --- | --- | --- |
| `zks audit restore` while another zks process has `audit.db` open | Needs a locking design and its own verification (concurrency). | A zks process writing during a restore can lose its audit records. |
| Remove the duplicated capture code (`src/run.ts` and `src/services/capture-service.ts`), and the 3 madge cycles | Different topic (refactor). | Two copies of capture logic can drift apart. |
| Remove the CHANGELOG/README claims about `earlyExit` and cached regexes, which do not exist in the code. Also fix 7 broken README anchors and move `@types/pg` to devDependencies | Different topic (docs and package hygiene). | The docs promise behavior that does not exist. |
