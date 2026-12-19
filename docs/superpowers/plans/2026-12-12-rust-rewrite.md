# asn-blocker 1.0 (Rust rewrite) – Roadmap

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the Python implementation of asn-blocker with a Rust workspace that upgrades existing installations
in place, adds OpenID Connect sign-in and ships a redesigned, server-rendered web UI.

**Architecture:** One Cargo workspace, one binary. Seven crates split along the seams of the domain (network math,
storage, data sources, CrowdSec, engine, web, binary); every external effect sits behind a trait with a deterministic
fake, so the engine, the web layer and a demo mode run without network. The web UI is server-rendered (askama + htmx
with morphing swaps and SSE).

**Tech Stack:** Rust 1.97 (edition 2024), tokio, axum, tower-http, rusqlite (bundled SQLite), reqwest + rustls
(webpki-roots), askama, htmx 2 (+ idiomorph, sse, preload), scrypt, openidconnect, tracing, clap, proptest,
Playwright (UI tests, Node), Dex and CrowdSec containers in CI.

**Spec:** `docs/superpowers/specs/2026-12-12-rust-rewrite-design.md` (approved). Behaviour reference:
`docs/rewrite/inventory/01-data.md` … `04-ui.md`; references like *D-11.3* point into them (see the spec's intro).

## How this roadmap is executed

The work is split into phases. Each phase has its own detailed plan, written just before the phase starts so it
builds on the code that exists then. Phases end with working, tested software and a commit on the branch
`claude/rust-rewrite-179707868224691`. Crate boundaries below are the contract between phases; a later phase may
extend a crate's API but not change what an earlier phase published without updating its callers in the same
commit.

| Phase | Plan file | Delivers |
|---|---|---|
| 1 Foundation (done) | `2026-12-12-rust-rewrite-phase1-foundation.md` | Workspace + CI job, `asnb-net` (prefix math, `is_global`, map coverage), `asnb-store` (open, migrations 1–6, settings), migration fixtures generated from the Python code |
| 2 Data access (done) | `…-phase2-data.md` | `asnb-store` repositories for every table; `asnb-sources` (HTTP policy, bgp.tools, RIPEstat, Spamhaus, 20 VPN providers) with fakes; `asnb-crowdsec` (LAPI client + in-memory fake, LAPI integration test in CI) |
| 3 Engine (done) | `…-phase3-engine.md` | `asnb-engine`: policy evaluation + explain (one code path), runs, sanity checks, scheduler tasks, attackers, self-protection, notifications, events; golden tests generated from the Python engine; the §9 fixes |
| 4 Web core (done) | `…-phase4-web.md` | `asnb-web`: guard middleware, CSRF, sessions, local + proxy + OIDC sign-in, setup flow, SSE, static assets, layout shell; `demo` subcommand; CLI subcommands; Dex integration test in CI |
| 5 UI (done; the owner dropped the review gate on 2026-12-18) | `…-phase5-ui.md` | All pages; Playwright suite (a11y, feedback, flows, layout, live, runs) against the demo mode |
| 6 Ship (done) | this roadmap (no separate plan) | Dockerfile (static binary, distroless, UID 10001, HEALTHCHECK), CI image build + Trivy + in-container migration test, README and docs rewritten, screenshots, CHANGELOG 1.0.0, Python code removed, draft PR |
| 7 Review (done) | `docs/plans/2026-12-19-rust-review.md` | Full bug hunt and security review of the whole branch, findings fixed and documented in `docs/plans/` |

## Global Constraints

- Toolchain pinned in `rust-toolchain.toml` to `1.97.0`, edition `2024`, workspace `resolver = "3"`.
- No OpenSSL in the dependency tree: `cargo deny` bans `openssl`, `openssl-sys`, `native-tls`.
- No `unwrap()`, `expect()`, `panic!`, `todo!`, `unimplemented!` outside `#[cfg(test)]` and `tests/` (clippy lints
  set to `deny` at workspace level).
- Data directory from `DATA_DIR` (default `/data`); database `asn-blocker.db`, WAL mode, created with umask 077 and
  chmod 0600; backups `asn-blocker.db.schema-v<N>.bak`.
- Settings stay JSON text in `settings(key, value)`; a stored JSON `null` is `null`, not the default (S-8.11).
- Timestamps in the database are `f64` seconds since the Unix epoch (REAL), except `attack_ips.day` (`YYYY-MM-DD`).
- Ids of `runs`, `audit_log`, `policies` are `AUTOINCREMENT` and never reused (`sqlite_sequence` is kept).
- Environment variables keep their names and meaning: `DATA_DIR`, `LOG_FORMAT`, `LOG_LEVEL`, `USER_AGENT`,
  `HOST_UTMP`, `HOST_SESSIONS`, `SSH_CLIENT`/`SSH_CONNECTION` (CLI).
- Password hashes: `scrypt$<32 hex salt>$<128 hex>`, N=2^15, r=8, p=1, 64 bytes (S-4.1 test vector).
- Cookie `asnb_session`, session token stored as unsalted SHA-256 hex, 12 h lifetime.
- UI language English; copy rules of spec §6.4 (short, concrete, numbers and consequences, no marketing words,
  no emoji); "Block" in the UI, "ban" only for CrowdSec's own term.
- CSP stays `script-src 'self'; style-src 'self'` with no inline script or `style=""`.
- The Python code under `app/` and `tests/` is not changed on this branch; it is deleted in phase 6. Generator
  scripts that need it live in `scripts/rewrite/` and their outputs are committed.
- Every commit message ends with the two attribution lines given in the session (Co-Authored-By, Claude-Session).
- The pull request for this branch is a draft and is never merged automatically.

## Crate contracts (what each phase publishes)

Phase plans define the exact signatures; these are the names later phases rely on.

| Crate | Published by phase 1–4 |
|---|---|
| `asnb-net` | `parse_lenient`, `collapse`, `subtract`, `unmap`, `containing`, `is_global_addr`, `is_global_net`, `v4_addresses`, `v6_units`, `map::{Coverage, hilbert_d2xy, RESERVED_V4}` (phase 1) |
| `asnb-store` | `Db` (open, `read`, `write`), `migrate::{run, LATEST, MigrationReport}`, `settings::{Key, keys, get, put, bump_rev}` (phase 1); one module per table owner as in S-2.3: `policies`, `watch`, `runs`, `audit`, `cache`, `asn_names`, `sessions`, `attackers` (phase 2) |
| `asnb-sources` | `trait Sources` (prefixes per ASN, IP info, names, Spamhaus, VPN lists, routing table) + `HttpSources` + `FakeSources` (phase 2) |
| `asnb-crowdsec` | `trait Lapi` (login, add, list own, delete, alerts, cleanup) + `LapiClient` + `FakeLapi` (phase 2) |
| `asnb-engine` | `Engine` (start run → `RunId`, preview, check IP/explain, scheduler handle), `events::Events` (watch revision + typed events), `notify::Notifier` trait (phase 3) |
| `asnb-web` | `router(AppState) -> axum::Router`, `AppState::new(Engine, Db, AuthConfig)` (phase 4) |

## Review Focus

The five conditions most likely to hurt a real user that no single task's happy path exercises; each is pinned by a
test in the phase that owns the code:

1. **Upgrading a long-lived installation**: a v0 database with legacy quirks (JSON `null` settings, German `frei`
   watch status, unmasked notify URL in old audit rows, an ASN exemption `'0'`, a prototype `config.json` with an
   invalid action) must migrate without losing a row and without refusing to start. → phase 1: fixture `v0_quirks`
   for the database quirks; test `prototype_with_invalid_action_does_not_stop_start` for the invalid `config.json`
   (Python refused to start on it, so there is no Python fixture) and fixture `prototype_tricky` for the entries
   Python accepted in unusual forms.
2. **Two processes migrating at once** (CLI `docker exec … asn-blocker protect` while the server starts): the second
   one must see the new `user_version` and skip, never apply a step twice. → phase 1, test
   `concurrent_migration_applies_each_step_once`.
3. **No space or read-only volume during the pre-migration backup**: no step may run when the backup fails; the error
   names the path. → phase 1, test `failed_backup_stops_before_any_step`.
4. **Very large applied state** (≥ 150,000 ranges): map coverage, cap checks and the step-6 cap raise stay fast and
   within memory. → phase 1 (`coverage_of_200k_prefixes_under_200ms`), phase 3 (sanity on 200k ranges).
5. **Identity provider or LAPI unreachable / slow / returning garbage**: sign-in and runs fail with a clear message,
   never hang without a deadline, never panic. → phase 2 (LAPI client deadlines and malformed JSON), phase 4 (OIDC
   discovery timeout, bad JWKS, clock skew).

## Carried forward

Findings from finished phases that belong to a later one. Each phase plan takes over its lines.

From phase 1:
- **Phase 4 (done):**
  - On SIGTERM, shut down gracefully and call `Db::close`, so no `-wal` is left (spec §7.4).
  - Read the auth settings (`auth_mode` and the OIDC keys) with `settings::get_strict`.
  - Log the notes of `MigrationReport` on first start and store them as one audit row. This includes how many audit
    rows step 6 rewrote. A step's notes are also logged when a later step fails.
- **Phase 5:**
  - The audit view renders both detail shapes of `proxy.name_learned`: `{ip, name}`, and the legacy `{ip: name}`
    renamed by step 6.
  - The `decision_hours` note of step 6 ends with "Change it in Settings → Schedule & safety."
- **Phase 6:**
  - The release notes give the rollback steps: restore `schema-v5.bak`, delete `-wal`/`-shm`, start 0.7.16.
  - Add the §11.2 rollback test, including the leftover-WAL case.
  - CHANGELOG:
    - the prototype import keeps valid entries and notes the rest (Python imported all or nothing);
    - a `spamhaus_asndrop` value that is not JSON is removed with a note.
  - Correct inventory 01: the prototype import bumps `config_rev` by 2, and `policies.upsert` accepts all four
    effects.
- **Phase 7:**
  - Old `crowdsec.put` audit rows may hold LAPI URLs with userinfo.
  - `notify_url` values without a scheme (0.2–0.5) are not masked by step 6; check them again.

From phase 2:
- **Phase 3** (done in phase 3):
  - Split routing-table lines the way Python's `splitlines()` does.
  - Decide what happens to own decisions of an unknown type.
  - `FakeLapi::alerts` must honour `since`, `until` and `limit`.
  - Test the 16-lookup bound and the 120 s DNS deadline of VPN hostname resolution.
- **Phase 6:**
  - Reject LAPI URLs with a query or fragment when the connection is saved; today the query swallows the appended
    `/v1`.
- **Phase 7:** take a second look at these minor findings left open in phase 2:
  - `routes.db`:
    - the directory sync after the rename can report an error for a swap that already happened;
    - `Routes::lookup` skips an unparsable stored prefix without a log line.
  - HTTP client:
    - a 3xx without `Location` is followed instead of failing;
    - after a redirect, only the host is compared, not the port or userinfo;
    - 4 hops means 5 requests.
  - VPN parsers:
    - a list or object in a text cell fails the whole provider;
    - one unreadable IPVanish file name aborts the zip path.
  - `runs`:
    - duplicate ranges collapse silently through `INSERT OR IGNORE`;
    - an unknown run kind or phase maps to a default without a warning.
  - Store:
    - legacy ASN rows such as `" 65001\n"` can only be deleted by id;
    - a negative `user_version` reaches WAL setup before the migrator refuses it.

From phase 3 (the phase 4 items are done: audited refreshes, `Load::Vpn` removed, one `config_rev` bump in
`protect_ip`, `test-support` feature, `load_lapi`, named time zones):
- **Phase 5:**
  - Rule forms and import show the "ip rules cannot ban or captcha" case as an error, not a silent drop.
- **Phase 6:**
  - Reject `ip`-kind ban/captcha policies at the write boundary (API and import); the engine ignores them.
- **Phase 7:** minors left open in phase 3:
  - `evaluate_with` is one 440-line function; the Block-to-Effect mapping is written three ways.
  - A missing VPN input reuses `EvalError::NoPrefixes`.
  - Diff delete ids come out sorted by value, not in insertion order.
  - Session sources: overview lookups are sequential; the apply-from-plan SSH check runs only at accept.
  - Scheduler: a failing names retry hammers the source; a panicking tick resets the prune/attackers cadence.
  - Attackers: a false counter reset (bounded to 60 s) when the stored-id alert leaves the window.
  - Tests never run locally: include_ipv6 preview check, SSH status line, panic-notify (`runs.rs`), the announcing
    drop guard, and the fresh==0, cap, timeout and tick-panic paths.
  - Blocking file IO inside async `gather`.

From phase 4 (CI for f62b259 is green; tests were not run locally):
- **Phase 5:**
  - The layout has no sign-out button, no Check IP behaviour (the header field is a plain GET form) and no theme
    switch; pages still use the stopgap `page()` in `shell.rs`.
  - `/__demo/state` counts are per store area, not raw tables; the Playwright suite asserts on those.
  - UI jobs build the binary with `--features demo`; the release image has no `demo`.
  - htmx config comes from `csrf.js` at load, not a meta tag.
  - Error pages: framework 404/405 render `error.html`; htmx requests get plain text.
- **Phase 6:**
  - Run `cargo deny check` for the new dependencies (dns-lookup, jsonwebtoken, rcgen, scrypt, jiff, url, idiomorph
    licence file: is the 0BSD text the upstream one?).
  - CHANGELOG: OIDC uses `jsonwebtoken` with ES256/RS256 and its own discovery (not `openidconnect`); import errors
    are 400 (Python 422); the scheduler writes no `names.refresh`/`attackers.refresh` audit rows; `trust-proxy`
    audits only when it adds an entry; `migrate` without `--dry-run` is a usage error; the access log omits the
    query string.
- **Phase 7:**
  - OIDC pending-switch and setup windows live in memory (lost on restart; anyone allowed who reaches
    `/auth/oidc/start?switch=1` in the window completes the switch).
  - The login audit row is a separate transaction from session creation; the `id_token_hint` is lost on restart.
  - Paused-time OIDC slow-provider test uses real sockets and may be flaky.
  - Not verified locally: Dex's bcrypt hash, claims, form flow and end-session endpoint; the first demo apply run
    ending `ok`; shutdown within 5 s with an open stream.
