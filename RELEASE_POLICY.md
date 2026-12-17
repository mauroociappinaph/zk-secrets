# zk-secrets Release Policy

## Versioning
- Follows Semantic Versioning: MAJOR.MINOR.PATCH
- Current version: 2.2.0
- Next planned release: 2.3.0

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
