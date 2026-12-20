Implements the 3.2.1 rows of the Release plan (RELEASE_POLICY.md) and rewrites the approval dialogs in simple language. Ships as 3.2.1 (plan items), then 3.3.0 (dialogs). Everything ends on main, and the final version is installed on this machine.
Workers read until `## Log`.

## Specs

S1 (plan 3.2.1): "`audit restore` verifies the whole chain while holding the write lock" | "On a very large log a concurrent zks append fails loudly ("database is locked") instead of waiting; no record is lost silently."
  Acceptance: the full chain verification of the backup and of the live log runs before `BEGIN IMMEDIATE`. Inside the lock only O(1) head checks and the writes remain. Every guarantee of 3.2.0 is kept (tests unchanged or strengthened).
S2 (plan 3.2.1): "`db-credential` with Prisma on PostgreSQL" | "A Prisma PostgreSQL consumer cannot get a verified-TLS URL from `urlParams` today."
  Acceptance: a documented, validated `urlParams` shape that Prisma (PostgreSQL) accepts and that verifies the certificate and host name, based on Prisma's documented behavior. The README states which clients each recipe is safe for.
S3 (plan 3.2.1): "MySQL with an IP-literal host and TLS" | "Such policies are refused; use the DNS name in the certificate."
  Acceptance: check whether the current or a newer mysql2 verifies IP hosts. If a pinned upgrade fixes it, allow IP hosts with that version, proved by a handshake test. If not, keep the refusal and record the upstream status in the plan (no outward publishing without the owner).
S4 (plan 3.2.1): "A CI check that runs madge" | "A new import cycle would only show up in review."
  Acceptance: madge is a pinned devDependency, `npm run cycles` fails on any cycle, and the required `check` job runs it. `deps:check` passes.
S5 (user, 3.3.0): "mejora la interface de los mensajes que salen para aprobar. Usa un vocabulario simple para que lo ebtienda cualquiera y actualiza el readme tambien"
  Acceptance: every human approval dialog (apply/rotate, run, capture read/fill/login/clipboard/file, audit import/restore, db-credential sweep --all, trust, auth) uses plain words a non-developer understands. It says what will happen, where, and what to choose, with no jargon such as "sink", "anchor" or "HMAC" (or explained in a few words when unavoidable). Button labels are clear. The dialogs stay within their line limits and show no secret values. Tests pin the new text. The README shows what each dialog looks like and what to answer.
S6 (user): "Cuando termines 3.2.1 y este todo instala la version final en la compu y que quede todo en main"

## Tasks

- T1 S1 — restore: verify outside the lock — done
- T2 S2 — Prisma PostgreSQL urlParams recipe — done
- T3 S3 — mysql2 IP-host check — done
- T4 S4 — madge in CI — done
- T5 release 3.2.1
- T6 S5 — plain-language approval dialogs + README — done
- T7 S6 — release 3.3.0, main, install

## Log

L1 (2026-12-20, user): "Cuando termines  3.2.1 y este  todo instala la version final en la compu y que quede todo en main mejora la interface de los mensajes que salen para aprobar. Usa un vocabulario simple para que lo ebtienda cualquiera y actualiza el readme tambien ."
L2 (2026-12-20, user decision): dialogs follow the Mac's language: Spanish when macOS prefers Spanish, otherwise plain English.
L3: Inventory: 18 dialog call sites (dialog.ts approve/approveWithTrust/promptSecret). Buttons are Deny / Approve / Approve once / Always allow. MAX_LINES 25, MAX_DIALOG_LINE 300.
L4: S2 design: Prisma's CLI treats sslmode=verify-full as prefer (no checks; reproduced publicly with Prisma 7.10.1, 2026-12-12). It verifies only with sslmode=require&sslaccept=strict, so urlParams accepts that pair for PostgreSQL, documented as Prisma-only.
L5: S3: mysql2 3.27.0 (pinned) is the latest; the checkServerIdentity override (sidorares/node-mysql2 PR #2295) is still open, so the refusal stays.
L6: Shipped. 3.2.1 = PRs #35 (Prisma client), #36 (madge), #37 (restore lock + WAL/busy_timeout open bug), #38 (plan), release #39, tag v3.2.1, sync #40. 3.3.0 = PR #41 (dialogs), release #42, tag v3.3.0, sync #43. 3.3.0 installed with install.sh (integrity ok).
L7: S2 amended after review: Prisma's form needs an explicit `client: "prisma"`, which also makes it the default URL and refuses verify-full for that source.
L8: S1 finding: the flaky gated-writers test was a real product bug. openAuditStore switched to WAL before setting busy_timeout, so concurrent opens failed with "database is locked".
L9: S5 amended after verification: compact write lines and a 420-character line cap (realistic AWS/RDS applies were refused at 300). The sanitizer is narrowed to Latin-1 plus Œ œ ¿ ¡. Full KMS key identity is shown, because aliases are chosen by the policy author.
