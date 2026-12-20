Implements the 3.1.1 and 3.2.0 rows of the Release plan in RELEASE_POLICY.md (deferred findings from the 3.1.0 reviews).
Each task is one topic branch from `develop` → PR into `develop` with the required `check` green. 3.1.1 is cut first, then 3.2.0 (owner release rules: small cuts, one large risk per cut).
Workers read until `## Log`.

## Specs

Each spec quotes its Release plan row verbatim ("Item" | "Cost while open"); the acceptance line is the design decision taken for it.

### 3.1.1
S1: "`db-credential`: per-source CA bundle, and `sslrootcert` in the delivered PostgreSQL URL" | "Databases behind a provider-private CA (Supabase direct connections, RDS, Cloud SQL) fail TLS verification. The workaround is adding the CA to Node's store. libpq clients may need `sslrootcert` in the URL."
  Acceptance: optional policy field `ca`, a relative path to a PEM file inside the project (same containment rules as `dotenv` paths, symlinks resolved). The admin connection trusts it (pg `ssl.ca`, mysql2 `ssl.ca`) and still verifies the host name. It is only valid with `tls: "require"`. Optional `urlParams` (string → string, validated) replaces the default TLS query parameters of the delivered URL. This covers `sslrootcert=system` for libpq ≥ 16 and client-specific parameters; README recipes for libpq, node-postgres, Prisma and mysql2.
S2: "`db-credential`: report housekeeping-sweep failures in `apply` output" | "When the admin cannot list users, expired users pile up silently. `zks db-credential sweep` reports this."
  Acceptance: a failed listing or failed drops during the housekeeping sweep never block the credential. `apply` (and `rotate`/`run` where they resolve) reports them in an additive `warnings` array (variable, code, message; never a value). Existing output fields are unchanged.
S3: "`db-credential`: test that a mismatched host-name certificate is refused" | "Host-name verification is pinned by option tests, not by a handshake."
  Acceptance: tests run a real TLS handshake with the actual pg and mysql2 drivers against in-process fake servers, using a certificate generated at test time (skipped with a stated reason when openssl is missing). A certificate for another host name is refused, and a matching one passes the TLS stage.
S4: "`db-credential` (MySQL): end the open sessions of users the expiry event already dropped" | "A pooled MySQL connection of an expired credential keeps working until it closes."
  Acceptance: the expiry event drops the user and then kills its sessions, verified on a real MySQL 8.4. Sweeps also kill sessions of zks users of that scope whose account no longer exists.
S5: "`db-credential`: write an audit record for `sweep --all`" | "A revoke that causes an outage leaves no trace in the audit chain. Stdout carries the details."
  Acceptance: `zks db-credential sweep` writes metadata-only audit records: one per dropped or failed user, and a denied record when the `--all` dialog is refused. The records go through the existing chain and anchor. No values are written.
S6: "`db-credential` (MySQL): a URL TLS parameter that Node clients (mysql2, Prisma) honor" | "`ssl-mode=VERIFY_IDENTITY` is a MySQL CLI/Connector option. Node clients ignore it and need their own TLS options."
  Acceptance: covered by S1's `urlParams`, with documented values for mysql2 and Prisma; a test shows mysql2 parses the documented URL into TLS options.
S7: "Husky hooks: `core.hooksPath` points to an invalid path, and pre-commit greps for text tsc never prints" | "Hooks do not run. CI is the gate."
  Acceptance: plain git hooks in `.githooks/`; pre-commit runs `npm run typecheck` and `npm test` and fails on their exit codes. A `prepare` script sets `core.hooksPath` when inside a git work tree and never fails outside one. The `.husky/` directory and the junk post-commit are removed; CONTRIBUTING documents the hook.

### 3.2.0
S8: "`zks audit restore` while another zks process has `audit.db` open" | "A zks process writing during a restore can lose its audit records."
  Acceptance: restore no longer swaps the audit.db file. Inside one SQLite write transaction on the live database it removes the rows, re-appends the verified records and re-creates the canonical triggers; any failure rolls back. Concurrent writers wait on SQLite's lock (busy_timeout) and never write to an unlinked file. A test with a second connection proves no record is lost.
S9: "Remove the duplicated capture code (`src/run.ts` and `src/services/capture-service.ts`), and the 3 madge cycles" | "Two copies of capture logic can drift apart."
  Acceptance: one copy of each capture function remains. The live, tested behavior is kept, not the stale copy. `npx madge --circular --extensions ts src/` reports none. CLI behavior is unchanged: the full suite passes, and a differential check of `zks capture …` usage errors against the previous build shows identical stdout, stderr and exit codes.
S10: "Remove the CHANGELOG/README claims about `earlyExit` and cached regexes, which do not exist in the code. Also fix 7 broken README anchors and move `@types/pg` to devDependencies" | "The docs promise behavior that does not exist."
  Acceptance: no doc claims `earlyExit` or cached regexes (CHANGELOG keeps a correction note). Every `](#anchor)` in README resolves to a heading. `@types/pg` is in devDependencies, and `npm run deps:check` passes.

## Tasks

- T1 S1,S3,S6 — db-credential TLS: `ca`, `urlParams`, handshake tests (worker A, worktree) — branch feature/db-credential-tls — done
- T2 S2 — housekeeping warnings in apply output (inline) — branch feature/db-credential-warnings — done
- T3 S4,S5 — MySQL session kill on expiry + sweep audit records (inline, after T1 merges) — branch feature/db-credential-revoke — done
- T4 S7 — git hooks (inline) — branch chore/git-hooks — done
- T5 3.1.1 release — release/3.1.1 → main, tag, install — done
- T6 S8 — restore inside one SQLite transaction (worker B, worktree) — branch fix/audit-restore-concurrency — done
- T7 S9 — capture dedupe + cycles (worker C, worktree) — branch refactor/capture-dedupe — done
- T8 S10 — docs and package hygiene (inline) — branch docs/hygiene-3.2 — done
- T9 3.2.0 release — release/3.2.0 → main, tag, install — done

## Log

L1 (2026-12-20, user): "Ok hace la 3 1 1 y 3 2 0"
L2: The live capture functions are the ones in src/run.ts (run.ts:2298-2995). The same names in src/services/capture-service.ts are unused copies. Husky is not a dependency, so `.husky/` never ran.
L3: Shipped. 3.1.1 = PRs #23 #24 #26 #28 #29, release #30, tag v3.1.1, sync #31. 3.2.0 = PRs #25 #27, release #32, tag v3.2.0, sync #33. Both installed with install.sh (integrity ok).
L4: S7 amended: hooks are enabled with an explicit `npm run hooks:install`, not a `prepare` lifecycle script, because install.sh runs an isolated `npm ci` inside the repository.
L5: S1 amended twice after review. urlParams is a closed per-engine allowlist: a denylist kept leaking (mysql2 socketPath, Prisma socket). MySQL with an IP host and TLS is refused, because mysql2 checks IP hosts against "localhost" and ignores custom identity checks, so a post-login check would leak the admin password. A review lineage that tried that was stopped, and a fresh one approved the final design.
L6: S8 design changed after verification: the restore commits last, after the anchor and trust.json writes, so a failed write rolls back the transaction instead of rewriting rows.
