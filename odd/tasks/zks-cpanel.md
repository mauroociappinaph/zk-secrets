# zks cPanel: `cpanel` sink and cPanel API token capture

Lets `zks apply` write variables into a `.env` file of a cPanel hosting account (HostGator included) through the
cPanel UAPI, and lets the agent capture the cPanel API token the sink needs without anyone seeing or copying it.
Branch `feat/cpanel-sink` (from `feat/v2.0.0` at `5a910e6`). Nothing here was run against a live cPanel server.

## Specs

**S1** — Sink. Approved proposal, verbatim: "En tu `zks.policy.json` declarás un destino cPanel: el host, el usuario y la ruta del archivo, por ejemplo el `.env` de tu app." / "`zks apply` toma cada secreto de su origen (Keychain, 1Password, etc.) y lo escribe en ese archivo dentro de tu cuenta de hosting, sin que el agente vea el valor." / "Pasa por el mismo diálogo de aprobación y queda en el log de auditoría, como cualquier otro destino."

Design (agent-owned, from the cPanel documentation quoted in L2):

- Target: `{ "provider": "cpanel", "origin": "https://host.example.com:2083", "user": "cpuser", "path": "/home/cpuser/app/.env" }`. `origin` is an `https://` origin only (lower-case host, optional port, no path; never `http://`). `user` is the cPanel account name. `path` is an absolute path to a `.env*` file, printable ASCII, at most 200 characters, with no `.` or `..` segment.
- Read: `GET <origin>/execute/Fileman/get_file_content?dir=<dir>&file=<file>&from_charset=UTF-8&to_charset=UTF-8` with the header `Authorization: cpanel <user>:<token>`. The URL never carries a value.
- The file must already exist. When the read does not return status 1 with a string `data.content` (read inside `result` when the answer has that wrapper, at the top level otherwise; see L7), nothing is written: error `cpanel_read_failed` telling the human to create the file (empty) in cPanel File Manager and to check the token. zks never creates the file, so a failed read can never replace an existing file.
- Write: the content is updated with the existing `upsertDotenv` and `dotenvLine` of `src/sinks/dotenv.ts` (same rules as the local `dotenv` sink) and sent with `POST <origin>/execute/Fileman/save_file_content`, body `application/x-www-form-urlencoded` with `dir`, `file`, `content`, `from_charset=UTF-8`, `to_charset=UTF-8`, `fallback=0`. The value travels only in the POST body, never in the URL, and there is no fallback to a query string.
- Both requests refuse redirects (a redirect is a failure; the token and the body never follow one) and time out like the other HTTP sinks.
- A write that does not answer HTTP 2xx with status 1 (same two shapes) is `cpanel_failed` (with the HTTP status, never the provider's error text). A network failure is `cpanel_unreachable`.
- Buffers holding file content are zeroed after use, as the `dotenv` sink does.
- Dialog line (`describeDestination`): `cpanel file <path> at <origin> as <user>`. Effect: `restart the app that reads the file`. Trust key: one per file, `cpanel:<user>@<origin>:<path>`, described as `cPanel file <path> at <origin> as <user>`.
- No `lastModified` (so `zks rotate --check` reports it as it reports any sink without one), no `init --detect`, no `where` coverage.

**S2** — Token capture. Approved proposal, verbatim: "El agente entra a cPanel con `zks capture login`, va a la pantalla de tokens de API y crea uno." / "`zks capture --click` revela el token y lo guarda directo en el Keychain. El agente nunca lo ve y vos no lo pegás en ningún lado." / "Es el mismo mecanismo que ya existe para los tokens de Vercel, Railway y Supabase."

Design (agent-owned):

- The token lives in the Keychain service `zks` (reserved: never a policy source), in one account per cPanel account. The account name is a pure function of the target's `origin` and `user`, exported from one place and used by the sink and by the capture check. Preferred format `cpanel:<user>@<host[:port]>`; if `keychainRef` or the Keychain layer rejects those characters, use another injective format made of accepted characters and record it in the Log.
- `zks capture read --store zks/<that account>` is accepted only with `--origin` equal to the `https://<host[:port]>` inside the account name. Any other origin is the existing usage error shape: `zks/<account> can only be captured with --origin <origin>`. The five existing token accounts and their pinned origins keep their behavior, and every other `zks/...` account is still refused.
- `zks auth set <account>` and `zks auth delete <account>` accept a cPanel token account. `zks auth status` and `zks doctor` keep their fixed list.
- Without the token, the sink fails with `missing_token` and a message that names the account and tells the agent to capture it (`zks capture read ... --store zks/<account> --origin <origin>`).

**S3** — Documentation. "When you add or change a command, option, or message, update the help text and docs that describe it."

- `src/help.ts` (targets list, `cpanel {origin, user, path}`, capture rule), `README.md` (providers, rules, honest limits), `CHANGELOG.md` (`[2.1.0]`), `docs/architecture.md` (threat-model impact, as `CONTRIBUTING`/README require for `src/sinks` and `src/capture` changes), `skill/SKILL.md` (Flow A row and steps for the cPanel token: log in with `zks capture login --recipe cpanel --origin <origin>`, open Security » Manage API Tokens, snapshot before creating, name `zks-<hostname>`, an expiry date, then `zks capture read --click "<Create button>" --selector "<token element>" --store zks/<account> --origin <origin>`, then confirm "Yes, I Saved My Token").
- Honest limits to state, verbatim from the approved proposal: "El `.env` quedaría en texto plano en un disco de hosting compartido." Also: the file mode is whatever cPanel gives it (zks cannot set 600 through UAPI); the read brings the whole remote file into zks memory (never printed); nothing was verified against a live cPanel server, and the hosting provider can disable API tokens.
- Version `2.1.0` in `package.json`, `package-lock.json` and the MCP `SERVER_VERSION`, with the tests that pin them.

## Tasks

- [x] T1 — S1, S3 (sink part): `cpanel` provider, sink, policy validation, describe, trust, help, README, architecture, tests. Route: worker. Commit: d0304b1
- [x] T2 — S2, S3 (token part): token account, capture pin, `auth set|delete`, skill, help, README, CHANGELOG, version 2.1.0, tests. Route: worker. Risk: item 2 (changes the guard on what `capture read` may store under `zks/`). Own commit: 576e222
- [x] T3 — Independent verification of S1–S3 (gentle-ai-verify) and native review of the T2 commit if due. Route: parent. Evidence: L7.
- [x] T4 — Verification follow-ups: answer envelope, missing tests, README wording. Route: inline. Commit: see git log (`fix: cpanel sink reads both UAPI answer shapes`).

## Log

L1: User request, verbatim: "hacelo". It answers the assistant's explanation of the two pieces, quoted in S1, S2 and S3, which ended with: "Que cPanel permita escribir archivos por API con un token lo digo de memoria. Hay que confirmarlo en su documentación y comprobar que HostGator lo habilite en tu plan antes de diseñar nada."

L2: Evidence from the cPanel documentation, read on 2026-12-11.
- docs.cpanel.net "How to Use cPanel API Tokens": "API tokens run UAPI functions and cPanel API 2 functions"; `curl -H'Authorization: cpanel username:APITOKEN' 'https://example.com:2083/execute/Module/function?parameter=value'`; "If you do not see this feature, your system administrator has disabled it."
- api.docs.cpanel.net `Fileman::save_file_content`: "Endpoint: GET /Fileman/save_file_content"; query parameters `file` (required), `content`, `dir`, `fallback` (0 = return an error), `from_charset`, `to_charset`; response `result.status` 1 success, 0 failed. The page documents only GET with query parameters: sending the parameters in a POST form body is not documented there and is unverified.
- api.docs.cpanel.net `Fileman::get_file_content`: `dir` and `file` required; `result.data.content` is the file's contents; `result.status` 1 success.
- docs.cpanel.net "Manage API Tokens in cPanel": Create, name (letters, digits, `-`, `_`, up to 50), expiry, then the token is shown once ("You cannot access the token after you navigate away from the interface"), then "Yes, I Saved My Token". "Team users cannot access this feature".

L3: Decision: POST body only. A value in a URL would land in the server's request logs; if a server refuses the POST form, the sink fails and the design is revisited, it does not fall back to GET.

L4: Decision: the sink never creates the file. The documentation does not say how a missing file differs from another read failure, so any failed read stops the write.

L5: T1 result. Token account format: `cpanel_<user>_<host>` or `cpanel_<user>_<host>_<port>` (`cpanelTokenAccount` in `src/sinks/cpanel.ts`). The preferred `cpanel:<user>@<host:port>` was not usable: `keychainRef` in `src/run.ts` only accepts `[A-Za-z0-9_.-]{1,128}`. It is injective because a valid user (`^[a-z][a-z0-9]{0,31}$`) and a host never contain `_`. `zks apply` writes sequentially (`await sink.apply` inside both loops of `src/run.ts`), so two variables for the same file never overlap; the `dotenv` sink relies on the same. A redirect surfaces as `cpanel_unreachable`. Evidence: `npm run check` 492 tests, 0 failed.

L6: T2 result (commit 576e222). `cpanelTokenOrigin(account)` is the inverse of `cpanelTokenAccount`; `capture read` pins a cPanel account to the origin its name encodes. The agent chooses the account name, so the pin does not restrict which server it captures from; it ties the token to the server the sink sends it to. Differential against d0304b1: only the two intentionally extended refusal texts differ. Evidence: `npm run check` 500 tests, 0 failed. Slice boundary: T1 and T2 are separate commits (377 and about 400 authored lines).

L7: T3 result. Native review of d0304b1..576e222 (lineage review-c468b0f850a71e28, lenses risk and reliability) closed approved; one non-blocking suggestion (R3-001: test another spelling of the service with a cPanel account), added in T4. Independent verifier: S1, S2, S3 pass; no blocker; redirects checked with real fetch against loopback servers (token and body did not follow). Its `npm run check` showed 6 failures that the base commit 5a910e6 also shows in its scratch runner (socket path over the macOS limit, one dotenv test); in the repository the suite passes. It could not run `zks apply` end to end with a cpanel policy (the safety guard blocks commands naming a dotenv path).
Correction to S1 from the verifier: the API reference documents the answer as `result.status` / `result.data.content`, the sink read the top level. Evidence for the top level: the `UapiResult` envelope of the cpanel-rs client (`metadata, data, errors, messages, status`). The two sources disagree and no live server is available, so the sink reads both shapes (T4); any other shape still writes nothing.
Evidence that settles L2's open point on POST: the official cPanel tutorial "Call UAPI's SSL::install_ssl Function in Custom Code" sends `$ua->post("https://localhost:2083/execute/SSL/install_ssl", Content => ...)`, so `/execute` takes POST form parameters. `save_file_content` itself over POST is still unverified on a live server.

L8: Native review of 5a910e6..3a6f8ac (lineage review-3f83c399375de10e, lenses risk, resilience and reliability) closed approved. Non-blocking findings left as later work: R3-001 a valid target can produce a dialog line over the 300-character limit (fails closed with `dialog_too_long`); R3-002 no run-level `zks apply` test with a cpanel policy; R4-001 lost update: a change made to the remote file between the read and the write is overwritten (UAPI has no compare-and-swap) and this limit is not documented yet; R4-002 a refused redirect is reported as `cpanel_unreachable`, the same as a network outage.

L9: Second independent verification, of 3a6f8ac (T4): pass, no blocker. Advisory A1: an answer whose `result` was a string, number or null was read at the top level and written, against L7's "any other shape still writes nothing". Fixed: an answer with a `result` key is read only there. Advisory A2 (wrapper precedence, wrapped write failure, wrapped non-string content, array and empty wrapper had no test): tests added. This last tightening was checked by those tests, not by a further independent run.

L10: Third independent verification, of d636097: pass, no blocker; the old top-level behavior is preserved and no error or URL carries the value or the token. Non-blocking: no test for a numeric or boolean `result`, a string or numeric write `result`, a wrapped write status 1 over a top-level 0, or a duplicate `result` key (same `typeof` branch as the tested cases). Left as later work with the L8 findings.
