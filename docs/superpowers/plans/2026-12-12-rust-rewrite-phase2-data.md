# Phase 2: Data access – Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Typed access to every table of the database, the external data sources (bgp.tools, RIPEstat, Spamhaus,
20 VPN providers) and the CrowdSec LAPI, each behind a trait with a deterministic fake, so that phase 3 can build the
engine without touching SQL or HTTP.

**Architecture:** `asnb-store` gets one module per table owner (S-2.3). Write functions take `&Transaction` so a
caller can combine several changes and their audit row in one transaction. `asnb-sources` and `asnb-crowdsec` only
fetch and parse. Caching, lookup order (local table → cache → RIPEstat) and scheduling stay in the engine (phase 3).
Parsers are checked against expectations that the Python code produces from the same sample payloads, the way
phase 1 checked migrations.

**Tech Stack:** Rust 1.97, rusqlite, serde/serde_json, reqwest (rustls + webpki-roots, no default features), tokio,
futures, url, zip (central directory only), csv, thiserror, tracing; axum and tokio as dev-dependencies for local
test servers. Python 3 with `requirements.txt` for the fixture generator.

**Spec:** `docs/superpowers/specs/2026-12-12-rust-rewrite-design.md`. Roadmap:
`docs/superpowers/plans/2026-12-12-rust-rewrite.md`. Its Global Constraints apply to every task here. Behaviour
reference: inventories 01 (S-2, S-4 to S-6) and 02 (D-3, D-4), and the Python code under `app/`.

## Global Constraints

All of the roadmap's Global Constraints, plus these for this phase:

- **No store function reads the clock.** Functions that need the time take `now: f64` (epoch seconds). Functions that
  query by day take `since_day: &str` (`YYYY-MM-DD`, UTC), computed with `asnb_store::day`. This replaces SQLite's
  `date('now', …)`.
- **Function signatures:** writes take `tx: &Transaction<'_>` and reads take `c: &Connection` (a `&Transaction` derefs
  to it). No module opens its own transaction.
- **Values are typed when they go in and canonical when they are stored:**
  - an ASN `u32` is written as decimal text;
  - a CIDR `IpNet` is written with `trunc()` applied, in `Display` form;
  - an IP is written as `asnb_net::unmap(ip)` in `Display` form.
  - Stored rows that do not parse are handled as each task says, and never with a panic.
- **`config_rev`:** every policy write bumps it at most once per call, and only if a row actually changed (fixes H-8.19
  and D-11.31). Functions return what changed, so callers can say "nothing to save" or "not found" (H-8.23, S-8.21).
- **Audit rows** are written with `audit::record(tx, …)` inside the transaction of the change they describe. This fixes
  S-8.23. The callers come in phases 3 and 4.
- **Untrusted text** from outside (HTTP bodies, error messages, LAPI fields) goes through `asnb_net::clean(text, limit)`
  before it appears in an error message or a log line.
- **Network:**
  - every request has a deadline;
  - no automatic redirects;
  - User-Agent `asn-blocker (+https://github.com/larosen/asn-blocker)` unless the binary passes `USER_AGENT`;
  - proxies from the environment (`HTTPS_PROXY`, …) are honoured, as httpx did.
- **Async traits** are object-safe: methods return `futures::future::BoxFuture<'_, Result<T, E>>`. The engine holds
  `Arc<dyn Sources>` and `Arc<dyn Lapi>`.
- **Errors** are typed with `thiserror`. A malformed response gives an error value, never a panic (D-11.16).
- **Dependencies:** `cargo deny check` stays clean. Any new licence goes into `deny.toml`'s allow list only if it is
  OSI-approved and permissive.

## Review Focus

These are the five conditions most likely to hurt a real user that no single happy path exercises. Each is pinned by a
test in the task that owns the code:

1. **A hostile or broken source.** Examples: headers sent one byte a second, a 300 MB body, a gzip bomb, a redirect
   to `http://` or to another host. Each must fail with a clear message within its deadline, and memory must stay
   bounded. → Task 6.
2. **LAPI that misbehaves.** Examples: 401 after the token expired, a slow answer, HTML instead of JSON, a decision
   without an `id`. Expect one re-login on 401, a typed error and no hang. → Task 10.
3. **A provider changes its list format.** A missing key, a wrong type, or an empty list gives
   `"<Name>: unexpected server list format"` or `"<Name>: empty server list"`. It never panics and never returns an
   empty success. → Task 8, one broken payload per provider.
4. **Rows written by old releases.** Examples:
   - watch status `frei`;
   - `::ffff:` spellings;
   - an ASN exemption `'0'`;
   - runs with `summary` NULL or without `stopped`;
   - the legacy audit shapes.
   These must read without an error wherever Python read them. → Tasks 2–4, which read the migrated `v0_quirks` and
   `v5_full` fixtures through the new modules.
5. **Large volumes.**
   - `commit_apply` of 150,000 ranges, and run retention with 150,000 `run_changes` rows per run, finish in under
     2 s (release build).
   - Building `routes.db` from 1.6 million lines streams the lines and does not hold them in memory.
   → Tasks 4 and 5.

---

### Task 1: Phase 1 follow-ups in `asnb-store`

These are the residual findings of the phase 1 review and the cheap deferred minors that phase 2 builds on.

**Files:**
- Modify: `crates/asnb-store/src/migrate.rs`, `crates/asnb-store/src/db.rs`, `crates/asnb-store/src/dump.rs`,
  `crates/asnb-store/src/settings.rs`
- Test: `crates/asnb-store/tests/db.rs`, `crates/asnb-store/tests/settings.rs`,
  `crates/asnb-store/tests/non_utf8_data_dir.rs` (new binary, Linux only: `#![cfg(target_os = "linux")]`)

**Interfaces:**
- Consumes: phase 1 `Db`, `migrate::run`, `settings::put`.
- Produces: no API change.

- [ ] **Step 1: Write the failing tests**

```rust
// tests/non_utf8_data_dir.rs
#[test] fn non_utf8_data_dir_opens() {
    // dir = tempdir/<OsStr::from_bytes(b"d\xff")>; Db::open(dir) → Ok (fresh: user_version 6);
    // close; Db::open(dir) again → Ok, migration_report().from == 6
}
// tests/db.rs
#[test] fn newer_schema_is_refused_before_anything_changes() {
    // db file with user_version LATEST+1, journal_mode DELETE, mode 0644
    // → Err(NewerSchema); mode still 0644; journal_mode still "delete"; no -wal file
}
#[test] fn panic_in_write_rolls_back_and_the_writer_stays_usable() {
    // write closure inserts a settings row then panics (catch_unwind around blocking_write)
    // → row absent; next blocking_write succeeds
}
#[test] fn panic_in_read_returns_the_connection() {
    // 4 readers: panic inside blocking_read once (catch_unwind), then 5 sequential blocking_read calls succeed
}
#[test] fn prototype_import_runs_once() {
    // fixture "prototype": Db::open twice; second open: policies count, config_rev unchanged, no prototype note
}
// tests/settings.rs
#[test] fn put_over_an_unparsable_stored_value_writes() {
    // row interval_hours = 'not json' → put(INTERVAL_HOURS, 48) returns true; get → 48
}
```

- [ ] **Step 2: Run them and confirm they fail** · `cargo test -p asnb-store`
- [ ] **Step 3: Implement.**
  - `migrate.rs`: the open-file check reads the main database's file name from `PRAGMA database_list` as bytes
    (`ValueRef::as_bytes`, then `OsStr::from_bytes`), so a non-UTF-8 path works. Compare files by `(dev, ino)` as
    now.
  - `db.rs`: read `user_version` on the new connection before `restrict()` and before the WAL pragma, and return
    `NewerSchema` at once.
  - Wrap the five doc-comment lines that are over 120 columns: `dump.rs:1`, `dump.rs:16`, `migrate.rs:57`,
    `migrate.rs:58` and `settings.rs:180`.
- [ ] **Step 4: Run them and confirm they pass** · `cargo test -p asnb-store && cargo clippy -p asnb-store --all-targets -- -D warnings`
- [ ] **Step 5: Commit** · `git commit -m "asnb-store: non-UTF-8 DATA_DIR, refuse a newer schema before touching the file"`

---

### Task 2: `asnb-store` policies and their facades

**Files:**
- Create: `crates/asnb-store/src/policies.rs`, `crates/asnb-store/src/policies/{rules,exemptions,vpn,protection,lists}.rs`
- Create: `crates/asnb-store/src/audit.rs`. Every later task writes audit rows, so it goes in first.
- Modify: `crates/asnb-store/src/lib.rs`
- Test: `crates/asnb-store/tests/policies.rs`, `crates/asnb-store/tests/audit.rs`

**Interfaces:**
- Consumes: `settings::{bump_rev, get, put, keys::VPN_MODES}`, `asnb_net::{IpNet, unmap}`.
- Produces (`asnb_store::policies`):
  - `pub enum Source { Asn, Cidr, Ip, Vpn, List }`, `pub enum Effect { Ban, Captcha, Cap, Allow }` with
    `Effect::rank()` (allow 3 > cap 2 > ban 1 > captcha 0), `pub enum Block { Ban, Captcha }` (`From<Block> for
    Effect`), `pub enum Origin { Manual, Import, Attackers, Other(String) }`. Each has `as_str()` returning the stored
    text.
  - `pub struct Policy { id: i64, source: Source, value: String, effect: Effect, locked: bool, name: String, note: String, origin: Origin, created: f64, updated: f64, expires_at: Option<f64> }`
  - `pub struct NewPolicy { source, value: String, effect, locked: bool, name: String, note: String, origin: Origin, expires_at: Option<f64> }`
  - `#[derive(Default)] pub struct Filter<'a> { source: Option<Source>, value: Option<&'a str>, effects: Option<&'a [Effect]>, locked: Option<bool>, active_at: Option<f64> }`
    (`active_at = Some(now)` keeps only rows with `expires_at IS NULL OR expires_at > now`).
  - `pub enum Order { SourceValue, Id }`.
  - `pub fn list(c, f: &Filter, order: Order) -> Result<Vec<Policy>, StoreError>`
  - `pub fn count(c, f: &Filter) -> Result<u64, StoreError>`
  - `pub struct Upserted { inserted: usize, updated: usize, unchanged: usize }`
  - `pub fn upsert(tx, rows: &[NewPolicy], now: f64) -> Result<Upserted, StoreError>`. A row replaces the one of the
    same `(source, value, locked, group)`, where ban and captcha are the same group. `created` is kept. A row whose
    effect, name, note, origin and expires_at all match is `unchanged` and is not written: `updated` stays as it was
    and there is no bump.
  - `pub fn delete(tx, f: &Filter) -> Result<usize, StoreError>` and `pub fn set_effect(tx, f: &Filter, effect: Effect, now) -> Result<usize, StoreError>`
  - `pub fn expire(tx, now) -> Result<Vec<Policy>, StoreError>` deletes every policy with `expires_at <= now`.
- Produces (facades, same semantics as `app/store/*.py` unless stated):
  - `rules`:
    - `pub struct AsnRule { asn: u32, name: String, action: Block, note: String, origin: Origin, updated: f64, expires_at: Option<f64> }`
    - `pub struct NewAsnRule { asn: u32, name: String, action: Block, note: String, origin: Origin, expires_at: Option<f64> }`
    - `list(c) -> Vec<AsnRule>`, sorted by ASN. `active(c, now) -> BTreeMap<u32, AsnRule>`. `count(c, now) -> u64`
      counts active rules only (D-11.9).
    - `upsert(tx, &[NewAsnRule], now) -> Upserted`. `delete(tx, &[u32]) -> usize`.
      `expire(tx, now) -> Vec<(u32, String, Block)>` returns the expired ASN rules among all expired policies.
    - `apply_protection(tx, asns: &[u32], mode: ProtectMode, now) -> Vec<u32>`.
  - `exemptions`:
    - `pub enum Exempt { Asn(u32), Cidr(IpNet) }`.
    - `list(c) -> Vec<(Exempt, String /*note*/)>`, `asns(c) -> Vec<u32>`, `networks(c) -> Vec<(IpNet, String)>`,
      `count(c) -> u64`.
    - `add(tx, &[(Exempt, String)], origin: Origin, now) -> Upserted`. `delete(tx, &Exempt) -> usize`.
  - `vpn`:
    - `selections(c) -> BTreeMap<String, Vec<String>>`.
    - `select(tx, provider: &str, countries: &[String], mode: VpnMode, now) -> bool` (changed).
    - `add(tx, pairs: &[(String, String)], modes: &BTreeMap<String, VpnMode>, origin: Origin, now) -> usize`.
      It **merges** `modes` into the stored ones (H-8.21).
    - `count(c) -> u64`.
  - `protection`:
    - `pub enum ProtectMode { Exempt, Captcha }`, `pub enum Protected { Ip(IpAddr), Asn(u32) }`.
    - `pub struct Protection { target: Protected, note: String, created: f64, mode: ProtectMode }`.
    - `list(c)`, `ips(c) -> Vec<(IpAddr, String)>`, `asns(c, mode: Option<ProtectMode>) -> BTreeSet<u32>`.
    - `add(tx, &Protected, note: &str, mode: ProtectMode, now)`, `set_mode(tx, asn, mode, now) -> Option<bool>`
      (`None` = not protected, `Some(changed)`), `delete(tx, &Protected) -> usize`.
  - `lists`: `SPAMHAUS = "spamhaus-asndrop"`, `spamhaus(c) -> Option<Block>`,
    `set_spamhaus(tx, Option<Block>, now) -> bool` (changed).
- Produces (`asnb_store::audit`):
  - `pub fn record(tx, ts: f64, user: &str, action: &str, detail: Option<&serde_json::Value>) -> Result<i64, StoreError>`.
    `detail` is compact `serde_json` text with UTF-8 kept.
  - `pub struct AuditRow { id: i64, ts: f64, user: String, action: String, detail: Option<String> }`. `detail` is the raw
    stored text, because old rows have other shapes (S-5.3).
  - `pub fn list(c, limit: u32, before_id: Option<i64>) -> Result<Vec<AuditRow>, StoreError>`, newest first.

Stored values that do not parse:
- A policy value that does not parse is an error naming the id, because a rule that is silently dropped would change
  what is blocked. This applies to an `asn` value that is not a `u32`, and to an `ip` or `cidr` value that
  `parse_lenient` rejects.
- An `ip` value such as the prototype's `'198.51.100.7'` stays as it is when read. It is returned as written and
  parsed leniently.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn upsert_keeps_created_and_skips_unchanged() {
    // insert AS64500 ban at t=1 → inserted 1, config_rev 1; same row at t=2 → unchanged 1, config_rev 1, updated 1.0;
    // captcha at t=3 → updated 1, created 1.0, updated 3.0, config_rev 2; still one row (block group)
}
#[test] fn block_cap_and_allow_coexist_per_source() {
    // AS1 ban + AS1 allow (unlocked) + AS1 cap (locked) → 3 rows; index policies_one_per_kind not violated
}
#[test] fn delete_returns_zero_for_nothing_and_does_not_bump() { /* config_rev unchanged */ }
#[test] fn expired_rules_are_inactive_everywhere() {
    // rule expires_at 10: rules::active(now=11) empty, rules::count(now=11) 0; expire(11) returns it and bumps once
}
#[test] fn protect_is_one_transaction_and_replaces_the_mode() {
    // add(Asn 5, exempt) then add(Asn 5, captcha) → one locked row, effect cap; set_mode(9) → None
}
#[test] fn apply_protection_turns_ban_into_captcha() { /* AS7 ban → apply_protection([7], Captcha) == [7], effect captcha */ }
#[test] fn vpn_add_merges_modes() { /* stored {nordvpn: net}; add with {mullvad: exact} → both present */ }
#[test] fn canonical_text_matches_python() {
    // table of (input, expected) where expected comes from Python str(ip_network(x, strict=False)) /
    // str(ip_address(x)): "2001:DB8:0:0::/48" → "2001:db8::/48", "10.1.2.3/8" → "10.0.0.0/8",
    // "::ffff:1.2.3.4" (ip) → "1.2.3.4" (unmapped first), "2001:db8:0:1:0:0:0:1" → "2001:db8:0:1::1";
    // record the Python one-liner and its output in the task report
}
#[test] fn legacy_rows_read() {
    // fixture v0_quirks through Db::open: exemptions::asns contains 0; rules::list ok; protection::list ok
}
#[test] fn unparsable_asn_value_is_an_error_naming_the_id() { /* raw INSERT value 'x' → Err message contains id */ }
// tests/audit.rs
#[test] fn record_is_rolled_back_with_its_change() { /* record then Err from the write closure → no row */ }
#[test] fn legacy_details_are_returned_raw() { /* v0_quirks: proxy.name_learned row with {ip: name} shape readable */ }
```

- [ ] **Step 2: Run them and confirm they fail** · `cargo test -p asnb-store --test policies --test audit`
- [ ] **Step 3: Implement the modules.** SQL as in S-2.2 "Key SQL", with the no-op rule above. Filters are built
  from fixed fragments with `?` parameters only.
- [ ] **Step 4: Run them and confirm they pass** · same command, then `cargo test -p asnb-store`
- [ ] **Step 5: Commit** · `git commit -m "asnb-store: policies, rule facades and the audit log"`

---

### Task 3: `asnb-store` watch, cache, sessions, ASN names, retention, days

**Files:**
- Create: `crates/asnb-store/src/{watch,cache,sessions,asn_names,prune,day}.rs`
- Modify: `crates/asnb-store/src/lib.rs`
- Test: `crates/asnb-store/tests/tables.rs`, `crates/asnb-store/tests/day.rs`

**Interfaces:**
- Produces:
  - `day`:
    - `pub fn utc_day(epoch: f64) -> String` returns `YYYY-MM-DD`, using the civil-from-days algorithm (no new
      dependency).
    - `pub fn days_before(epoch: f64, n: u32) -> String`. It equals SQLite `date(epoch, 'unixepoch', '-n days')`.
  - `watch`:
    - `pub enum WatchStatus { Ban, Captcha, Clear }`. The stored text `frei` and any other unknown text read as
      `Clear`, and NULL reads as `None`.
    - `pub struct Watched { ip: String, note: String, last_status: Option<WatchStatus> }`.
    - `list(c)`, ordered by ip. `ips(c) -> Vec<IpAddr>` skips unparsable rows with a warning. `count(c) -> u64`.
    - `add(tx, &[(IpAddr, String)]) -> usize`. This fixes S-8.20: the IP is stored unmapped, and re-adding an IP only
      updates its note and keeps `last_status`.
    - `delete(tx, IpAddr) -> usize`. It removes every row whose stored text parses to the same unmapped address, so
      legacy `::ffff:` rows are matched too.
    - `set_status(tx, &BTreeMap<String, Option<Block>>)`: `None` is stored as `clear`.
  - `cache`:
    - `pub fn get<T: DeserializeOwned>(c, key: &str, max_age: f64, now: f64) -> Result<Option<T>, StoreError>`.
      `max_age = f64::INFINITY` means no limit. A value that does not parse gives `None` and a warning naming only
      the key.
    - `pub fn put<T: Serialize>(tx, key: &str, value: &T, now: f64) -> Result<(), StoreError>`.
    - Key helpers: `prefixes_key(asn)`, `ipinfo_key(ip)`, `holder_key(ip)`, `SPAMHAUS_KEY`, `vpn_key(provider)` and
      `asnsize_key(asn)`, exactly as in S-6.1.
  - `sessions`:
    - `create(tx, token_hash: &str, user: &str, now: f64, ttl: f64)` first deletes expired rows.
    - `user_for(c, token_hash, now) -> Option<String>`.
    - `delete(tx, token_hash) -> usize` and `delete_all(tx) -> usize`.
  - `asn_names`:
    - `pub struct AsnName { asn: u32, name: String, class: String, cc: String }`.
    - `replace_all(tx, &[AsnName])`, `info(c, asn) -> Option<AsnName>`, `infos(c, &[u32]) -> BTreeMap<u32, AsnName>`
      and `count(c) -> u64`.
    - `search(c, query: &str, limit: u32) -> Vec<AsnName>`. It is the local half of `sources.search_asn`: digits,
      with an optional `AS`, search by number; any other text searches by name. The user's `%` and `_` are escaped
      (`LIKE … ESCAPE '\'`). This is a fix: Python passed them as wildcards.
  - `prune`:
    - `pub struct Pruned { cache: usize, audit: usize, attack_ips: usize, sessions: usize }`.
    - `pub fn prune(tx, now: f64) -> Pruned`. It applies the S-6.2 rules: cache older than 7 days, audit beyond the
      newest 20,000, `attack_ips` with `day < days_before(now, 180)`. It also deletes expired sessions, which is new:
      Python only did that on sign-in.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn utc_day_matches_sqlite() {
    // for epochs [0, 951782400 (2000-02-29), 1765540000.5, 4102444799]: utc_day == SELECT date(?, 'unixepoch');
    // days_before(e, 180) == SELECT date(?, 'unixepoch', '-180 days')
}
#[test] fn re_adding_a_watched_ip_keeps_its_status() { /* add, set_status ban, add again with new note → Ban, new note */ }
#[test] fn legacy_watch_rows() { /* v0_quirks: 'frei' → Clear; delete(1.2.3.4) removes a '::ffff:1.2.3.4' row */ }
#[test] fn cache_respects_max_age_and_bad_json() { /* put at t=0; get max 10 at t=5 Some, at t=11 None; 'x' → None */ }
#[test] fn sessions_expire() { /* create ttl 10 at t=0; user_for at 9 Some, at 10 None; create at 20 removes it */ }
#[test] fn search_escapes_like_wildcards() { /* names "a%b", "axb": search "a%b" → only "a%b" */ }
#[test] fn search_by_number_puts_the_exact_match_first() { /* 13335 and 133350 → 13335 first */ }
#[test] fn prune_keeps_the_newest_20000_audit_rows() { /* 20005 rows → 5 deleted, max id kept */ }
```

- [ ] **Step 2: Run them and confirm they fail** · `cargo test -p asnb-store --test tables --test day`
- [ ] **Step 3: Implement the modules.**
- [ ] **Step 4: Run them and confirm they pass** · same command
- [ ] **Step 5: Commit** · `git commit -m "asnb-store: watch list, cache, sessions, ASN names and retention"`

---

### Task 4: `asnb-store` runs, applied state and plan snapshot

**Files:**
- Create: `crates/asnb-store/src/runs.rs`
- Test: `crates/asnb-store/tests/runs.rs`

**Interfaces:**
- Consumes: `policies::Block`, `watch::set_status`, `settings::{put, keys::APPLIED_REV}`.
- Produces (`asnb_store::runs`):
  - `KEEP: usize = 100`.
  - `pub enum RunKind { Plan, Apply }`. `pub enum RunStatus { Running, Ok, Failed, Blocked }`; unknown text reads as
    `Failed`. `pub enum Phase { Sources, Plan, Push, Verify }`. `pub enum Op { Add, Remove }` is stored as `+`/`-`.
  - `pub struct Run { id: i64, kind: RunKind, status: RunStatus, triggered_by: String, started_at: f64, finished_at: Option<f64>, summary: Option<serde_json::Value>, phase: Option<Phase>, progress: Option<f64> }`.
    A summary that does not parse reads as `None`, with a warning naming the run.
  - `create(tx, kind, user, now) -> i64` starts the run in phase `sources` with progress 0.
  - `append_log(tx, run_id, line: &str) -> i64` stores the next `seq`. The caller formats the line (time prefix,
    `clean`).
  - `set_phase(tx, run_id, Phase, Option<f64>)`.
  - `add_changes(tx, run_id, &[(Op, Block, String)])`.
  - `finish(tx, run_id, status, summary: &serde_json::Value, now)` with retention: runs beyond the newest `KEEP`, and
    their `run_log`, `run_changes` and `plan_snapshot` rows, are deleted.
  - `mark_interrupted(tx, now, line: &str) -> Vec<i64>`.
  - `list(c, limit) -> Vec<Run>`, newest first.
  - `get(c, id) -> Option<RunDetail { run: Run, log: Vec<String>, changes: Vec<(Op, Block, String)> }>`. At most 500
    changes, in insert order (`ORDER BY rowid`; a fix: the order was unspecified before).
  - `last_apply(c, finished_only: bool) -> Option<Run>`.
  - `pub struct Ranges { ban: Vec<String>, captcha: Vec<String> }`, each list sorted.
  - `applied(c) -> Ranges`, `applied_counts(c) -> (u64, u64)`, `exempt_index(c) -> Vec<(String, String)>`.
  - `commit_apply(tx, desired: &Ranges, exempt: &[(String, String)], watch: &BTreeMap<String, Option<Block>>, rev: i64)`.
  - `save_plan(tx, run_id, &Ranges)` keeps the snapshot of this run only, deleting all older rows (spec §7.2, U-6.9).
    `load_plan(c, run_id) -> Option<Ranges>`.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn run_lifecycle() { /* create → append_log ×3 (seq 0,1,2) → set_phase push 0.5 → finish ok → get: log 3 lines, phase None */ }
#[test] fn retention_keeps_100_runs_and_their_children() { /* 105 runs with log/changes/snapshot → ids 6..105 left, no orphans */ }
#[test] fn interrupted_runs_are_failed_with_a_log_line() { /* 2 running → both failed, last log line == given line */ }
#[test] fn commit_apply_replaces_everything_in_one_go() { /* applied, exempt_index, watch status, applied_rev */ }
#[test] fn plan_snapshot_keeps_only_the_latest() { /* save 1, save 2 → load_plan(1) None, load_plan(2) Some */ }
#[test] fn legacy_runs_read() { /* v5_full + v0_quirks: summary NULL → None; runs without "stopped" fine */ }
#[test] fn large_apply_is_fast() {
    // release only (gate on !cfg!(debug_assertions)): commit_apply 150_000 ranges + finish with 150_000 changes
    // on each of 3 runs beyond KEEP → each call under 2 s
}
```

- [ ] **Step 2: Run them and confirm they fail** · `cargo test -p asnb-store --test runs`
- [ ] **Step 3: Implement `runs.rs`.** Use one prepared statement per bulk insert inside the caller's transaction.
- [ ] **Step 4: Run them and confirm they pass** · `cargo test -p asnb-store --test runs && cargo test -p asnb-store --release --test runs large_apply_is_fast`
- [ ] **Step 5: Add `cargo test -p asnb-store --release --locked --test runs`** to the `rust` job in
  `.github/workflows/ci.yml`, next to the map test.
- [ ] **Step 6: Commit** · `git commit -m "asnb-store: runs, applied state and plan snapshot"`

---

### Task 5: `asnb-store` attacker history and the routing table file

**Files:**
- Create: `crates/asnb-store/src/attackers.rs`, `crates/asnb-store/src/routes.rs`
- Test: `crates/asnb-store/tests/attackers.rs`, `crates/asnb-store/tests/routes.rs`

**Interfaces:**
- Produces (`asnb_store::attackers`, SQL as in S-2.2 `attack_ips` and `app/attackers.py`, with `since_day` in place of
  `date('now', …)`):
  - `pub struct DayHit { day: String, ip: IpAddr, asn: Option<u32>, as_name: String, alerts: u64, scenarios: BTreeSet<String>, last_seen: f64 }`
  - `record(tx, &[DayHit])`: the Python upsert. Scenarios are the union with the stored ones, sorted, first 20.
  - `unresolved_ips(c, limit) -> Vec<String>`, `backfill(tx, ip: &str, asn: u32) -> usize`.
  - `active_asns(c, since_day, min_ips: u64, limit) -> Vec<(u32, u64)>`.
  - `pub struct AsnActivity { asn: u32, as_name: String, ips: u64, alerts: u64, last_seen: f64, first_day: String }`.
  - `report(c, since_day, limit) -> Vec<AsnActivity>`, ordered by ips and then alerts, descending.
  - `scenario_counts(c, since_day) -> BTreeMap<u32, BTreeMap<String, u64>>`.
  - `ips_of(c, asn, since_day, limit) -> Vec<(String, u64, f64, Vec<String>)>`: ip, alerts, last_seen and the first 5
    scenarios.
  - `first_day(c) -> Option<String>`.
- Produces (`asnb_store::routes`, file `DATA_DIR/routes.db`, schema S-2.4):
  - `pub struct RoutesBuilder`:
    - `begin(data_dir) -> Result<Self, StoreError>` creates `routes.db.new` with journal and sync off, and the table.
    - `insert(&mut self, prefix: &IpNet, asn: u32)` uses `INSERT OR IGNORE`, one prepared statement and batched
      commits.
    - `finish(self, plausible: impl FnOnce(u64, u64) -> Result<(), String>) -> Result<(u64, u64), StoreError>` builds
      the index and counts the **unique** IPv4 and IPv6 prefixes (fix D-11.23: Python counted lines). It passes the
      counts to `plausible`. On `Err(msg)` it removes the new file and returns `StoreError::Invalid(msg)`. Otherwise
      it closes, chmods 0600, renames atomically over `routes.db` and returns the counts.
    - Dropping without `finish` removes `routes.db.new`.
  - `pub struct Routes` holds a read-only connection and reopens it when `(ino, mtime_ns)` of `routes.db` changes.
    Its methods block, so the engine calls them on the blocking pool.
    - `open(data_dir) -> Routes`, which works even if the file is missing.
    - `exists(&self) -> bool`.
    - `prefixes(&self, asn) -> Result<Option<Vec<String>>>` (`None` when there is no file), sorted.
    - `prefixes_many(&self, &[u32]) -> Result<Option<BTreeMap<u32, Vec<String>>>>`, in chunks of 500.
    - `lookup(&self, ip: IpAddr) -> Result<Option<RouteHit { asns: Vec<u32>, prefix: Option<IpNet> }>>`. It unmaps
      the IP, tries every prefix length from /32 (/128) down to /8 (/16), and the longest match wins.
  - Freshness and plausibility belong to the engine (phase 3). This module stores and reads.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn record_accumulates_per_day_and_ip() { /* two records of 1 alert: alerts 2, scenarios union, last_seen max, asn kept */ }
#[test] fn report_uses_the_given_day_window() { /* rows on 2026-01-01 and 2026-01-09; since 2026-01-03 → only the second */ }
#[test] fn routes_build_swap_and_lookup() {
    // build {11.0.0.0/8 → 1, 11.0.0.0/16 → 2, 11.0.0.0/16 → 3}; lookup 11.0.1.1 → asns [2,3], prefix 11.0.0.0/16;
    // lookup ::ffff:11.0.1.1 same; prefixes(1) == ["11.0.0.0/8"]; a second build replaces it and an open Routes sees it
}
#[test] fn aborted_build_leaves_the_old_file() { /* drop builder → routes.db unchanged, no routes.db.new */ }
#[test] fn implausible_build_is_discarded_and_counts_are_unique() {
    // insert 11.0.0.0/16 → 1 and → 2, 2a00::/32 → 3; finish(|v4, v6| { assert (1, 1); Err("too small") })
    // → Err(Invalid("too small")), old routes.db unchanged, no routes.db.new
}
#[test] fn build_streams() {
    // release only: 1_600_000 generated prefixes inserted one by one, peak RSS growth under 64 MiB
    // (read VmHWM from /proc/self/status before and after; Linux only)
}
```

- [ ] **Step 2: Run them and confirm they fail** · `cargo test -p asnb-store --test attackers --test routes`
- [ ] **Step 3: Implement both modules.**
- [ ] **Step 4: Run them and confirm they pass** · same command, plus `--release` for `build_streams`. Add
  `--test routes` to the release step in CI.
- [ ] **Step 5: Commit** · `git commit -m "asnb-store: attacker history and the routing table file"`

---

### Task 6: `asnb-sources` HTTP client and `asnb_net::clean`

**Files:**
- Create: `crates/asnb-sources/src/{lib.rs,error.rs,http.rs}` (`lib.rs` replaces the placeholder),
  `crates/asnb-net/src/text.rs`
- Modify: `crates/asnb-sources/Cargo.toml`, workspace `Cargo.toml` (dependencies), `crates/asnb-net/src/lib.rs`
- Test: `crates/asnb-sources/tests/http.rs`, `crates/asnb-net/tests/text.rs`

**Interfaces:**
- Produces:
  - `asnb_net::clean(text: &str, limit: usize) -> String`. Every character in `[\x00-\x1f\x7f-\x9f​-‏‪-‮⁦-⁩]`
    becomes `?`. The result is cut to `limit` characters plus `…`, exactly as `app/sources.py:clean`.
  - `asnb_sources::SourceError`:
    - `Fetch { url: String, reason: String }` displays as `"{url}: {reason}"` (both cleaned, 120 characters each).
    - `Invalid(String)` holds the plain message.
  - `asnb_sources::http::Fetch { timeout: Duration, max_bytes: u64, attempts: u8 }`. `Default` is 60 s, 16 MiB and 3
    attempts.
  - `pub struct HttpClient`:
    - `HttpClient::new(user_agent: &str) -> Result<Self, SourceError>`.
    - `with_backoff(self, delays: Vec<Duration>) -> Self` exists for tests. The default is `[1 s, 4 s]`.
    - `async fn get_bytes(&self, url: &str, query: &[(&str, &str)], f: Fetch) -> Result<Vec<u8>, SourceError>`.
    - `get_text` decodes UTF-8 lossily. `get_json<T: DeserializeOwned>` parses with serde.
    - `async fn download(&self, url: &str, dest: &Path, f: Fetch) -> Result<u64, SourceError>` makes one attempt and
      streams to the file.
  - `pub fn redirect_target(current: &Url, location: &str) -> Result<Url, String>` is a pure function: the target
    must be `https` on the same host.
  - `DEFAULT_USER_AGENT`.

Behaviour (D-3.1, with the D-11.22 fix):
- No automatic redirects. At most 4 hops are followed through `redirect_target`. The errors read
  `"refused redirect to {scheme}://{host}"` and `"too many redirects"`.
- Connect and read inactivity timeout is `min(timeout, 30 s)`.
- The whole attempt (headers and body) runs under `tokio::time::timeout(timeout)`, giving
  `"no complete response within {timeout} s"`.
- The body is counted after decompression, giving `"response larger than {max_bytes / 2^20} MB"`. Gzip is accepted.
- An HTTP status ≥ 400 gives `"HTTP {code}"`. Invalid JSON gives `"invalid JSON"`.
- Retries happen on transport errors, timeouts, 5xx, 408, 429 and invalid JSON, after each backoff delay. There is no
  retry on any other 4xx. The final error is `Fetch { url, reason: last }`.

- [ ] **Step 1: Write the failing tests.** Test servers are axum or raw `tokio::net::TcpListener` on 127.0.0.1.

```rust
#[test] fn clean_matches_python() { /* "a\u{202e}b\nc" → "a?b?c"; 130 × 'x' with limit 120 → 120 × 'x' + "…"; "é" kept */ }
#[tokio::test] async fn dripping_headers_hit_the_deadline() { /* 1 byte / 500 ms; timeout 1 s → Err within 3 s, reason contains "within 1 s" */ }
#[tokio::test] async fn body_over_the_cap_is_refused() { /* 2 MiB body, max 1 MiB → "response larger than 1 MB" */ }
#[tokio::test] async fn gzip_bomb_is_measured_after_decompression() { /* 20 KB gzip of 32 MiB zeros, max 16 MiB → refused */ }
#[tokio::test] async fn redirect_to_http_or_another_host_is_refused() { /* Location http://127.0.0.1:<p>/x → "refused redirect to http://127.0.0.1" */ }
#[test] fn redirect_target_rules() { /* relative → joined https same host ok; https other host → Err; scheme-relative → resolved then checked */ }
#[tokio::test] async fn retries_5xx_but_not_404() { /* 500,500,200 → Ok and 3 hits; 404 → Err after 1 hit; backoff zero */ }
#[tokio::test] async fn download_streams_to_a_file() { /* 5 MiB body → file of 5 MiB; over the cap → Err and file removed */ }
```

- [ ] **Step 2: Run them and confirm they fail** · `cargo test -p asnb-net --test text && cargo test -p asnb-sources --test http`
- [ ] **Step 3: Implement.**
  - reqwest has its default features off. Turn on TLS through rustls with the `webpki-roots` trust store, plus gzip
    and streaming support.
  - Check `cargo tree -i openssl` (none) and `cargo deny check`.
- [ ] **Step 4: Run them and confirm they pass** · same commands, plus `cargo deny check`
- [ ] **Step 5: Commit** · `git commit -m "asnb-sources: HTTP client with deadlines, size cap and safe redirects"`

---

### Task 7: Source parsers with Python-made expectations

**Files:**
- Create: `crates/asnb-sources/src/{bgptools.rs,ripe.rs,spamhaus.rs}`, `scripts/rewrite/make_source_fixtures.py`,
  `crates/asnb-sources/tests/fixtures/<case>/{input.*,expected.json}`
- Modify: `crates/asnb-net/src/set.rs` (add `parse_strict`), `scripts/rewrite/README.md`, `.github/workflows/ci.yml`
  (drift step covers both fixture directories)
- Test: `crates/asnb-sources/tests/parsers.rs`, `crates/asnb-net/tests/set.rs`

**Interfaces:**
- Produces:
  - `asnb_net::parse_strict(s: &str) -> Option<IpNet>` behaves as Python `ip_network(s, strict=True)`: no stripping,
    and set host bits are rejected. It uses the same grammar as `parse_lenient`.
  - `bgptools`:
    - `TABLE_URL`, `NAMES_URL`.
    - `pub fn table_line(line: &str) -> Option<(IpNet, u32)>`, the accept rules of D-3.2.
    - `pub fn plausible(v4: u64, v6: u64) -> Result<(), String>` passes with at least 500,000 IPv4 and 100,000 IPv6
      unique prefixes. Otherwise it fails with `"implausible routing table ({v4} IPv4 and {v6} IPv6 prefixes)"`,
      with thousands separators as Python's `{:,}`. It is the argument for `RoutesBuilder::finish`.
    - `pub fn names_csv(text: &str) -> Result<Vec<AsnRow>, SourceError>` with
      `AsnRow { asn: u32, name: String, class: String, cc: String }`. Fewer than 10,000 rows gives
      `"bgp.tools asns.csv implausible ({n} rows)"`.
  - `ripe`:
    - `pub fn url(endpoint: &str) -> String`.
    - `pub fn announced_prefixes(asn, body: &Value) -> Result<Vec<String>, SourceError>`.
    - `pub fn network_info(body: &Value) -> IpInfo { asns: Vec<u32>, prefix: String }`.
    - `pub fn whois_holder(body: &Value) -> String`.
    - `pub fn search_complete(body: &Value, limit: usize) -> Vec<NameHit { asn: u32, name: String }>`.
    - `pub fn as_overview_holder(body: &Value) -> Option<String>`.
  - `spamhaus`: `URL`, `pub fn parse(text: &str) -> Result<Vec<DropEntry { asn: u32, name: String, cc: String }>, SourceError>`.
- `make_source_fixtures.py OUT` runs the Python functions on committed sample inputs and writes `expected.json` next
  to them:
  - for `routing._rows`, per input line the accepted `[prefix, asn]` or `null` (counts are not compared: Rust counts
    unique prefixes, D-11.23);
  - for `refresh_asn_names`, the rows (with `http_get` patched and the database write captured);
  - for `spamhaus_asndrop(use_cache=False)`;
  - for `asn_prefixes`, `ip_info`, `ip_holder` and the RIPE half of `search_asn` (routing patched to `None`, and
    `db.cache_get`/`cache_put`/`q1` patched).
  - Samples are hand-written, a few dozen lines each. They cover the tricky cases:
    - `Hits` missing, `true`, `"7"` or `4`;
    - a CIDR with host bits, a non-string CIDR, an ASN of `0`, `2^32`, `5.0` or `true`;
    - non-global networks, /7 and /15 prefixes;
    - a CSV row `as13335`, an ASN with 11 digits;
    - Spamhaus metadata lines;
    - RIPE `asns` given as strings.
  - The same determinism rules apply as for `make_store_fixtures.py`.

- [ ] **Step 1: Write the generator and the samples, and run it** · `python scripts/rewrite/make_source_fixtures.py crates/asnb-sources/tests/fixtures`
  · Expected: `expected.json` files written. Running it twice gives no diff.
- [ ] **Step 2: Write the failing tests** (`parsers.rs`: for each case, the Rust output equals `expected.json`; `set.rs`: `parse_strict` table checked against Python `ip_network(x, strict=True)` with the one-liner in the report)
- [ ] **Step 3: Run them and confirm they fail** · `cargo test -p asnb-sources --test parsers && cargo test -p asnb-net --test set`
- [ ] **Step 4: Implement the parsers and `parse_strict`.**
- [ ] **Step 5: Run them and confirm they pass** · same commands
- [ ] **Step 6: Extend the CI drift step** to also run `make_source_fixtures.py` and diff
  `crates/asnb-sources/tests/fixtures`, and document the generator in `scripts/rewrite/README.md`.
- [ ] **Step 7: Commit** · `git commit -m "asnb-sources: bgp.tools, RIPEstat and Spamhaus parsers checked against Python"`

---

### Task 8: VPN provider registry and parsers

**Files:**
- Create: `crates/asnb-sources/src/vpn.rs`, `crates/asnb-sources/src/vpn/{registry.rs,parse.rs,country.rs}`,
  `crates/asnb-sources/data/{continents.json,country_names.json}` (copied from `app/data/`)
- Modify: `scripts/rewrite/make_source_fixtures.py` (VPN cases), fixtures under `crates/asnb-sources/tests/fixtures/vpn/`
- Test: `crates/asnb-sources/tests/vpn_parse.rs`

**Interfaces:**
- Produces (`asnb_sources::vpn`):
  - `pub enum Format { NordVpn, Mullvad, Surfshark, Ivpn, Pia, AirVpn, ProtonVpn, Windscribe, IpVanish, Privado, Ovpn, Gluetun(&'static str /*file*/) }`
  - `pub struct Provider { id: &'static str, name: &'static str, note: &'static str, exit_asn: Option<u32>, host_suffix: Option<&'static str>, url: &'static str, timeout: Duration, format: Format }`.
    Notes and URLs are copied verbatim from `app/sources.py`.
  - `pub static PROVIDERS: [Provider; 20]`, in the registry order of D-3.6. `pub fn provider(id: &str) -> Option<&'static Provider>`.
  - `pub struct VpnEntry { cc: String, country: String, value: String }`.
  - `pub fn parse(p: &Provider, body: &[u8]) -> Result<Vec<(String, String, String)>, SourceError>`. It returns the raw
    rows of `fetch()`. A missing key or a wrong type gives `"{name}: unexpected server list format ({kind})"`.
  - `pub fn normalise(p: &Provider, rows: Vec<(String, String, String)>) -> Result<Vec<VpnEntry>, SourceError>` is the
    `entries()` step, with one fix:
    - Rows with an empty cc or value are dropped, the cc is upper-cased, and the country name and value are cleaned to
      60 and 255 characters.
    - Fix (D-11.21): a cc that is not two ASCII letters after trimming is dropped, not truncated to two characters.
    - The empty-list and 50,000-entry limits apply.
  - `pub fn ipvanish_names(zip: &[u8]) -> Result<Vec<String>, SourceError>`. It reads the central directory only: the
    end-of-central-directory record must exist and hold at most 20,000 entries, and nothing is decompressed.
  - `pub fn ipvanish_rows(names: &[String]) -> Vec<(String, String, String)>`.
  - `pub fn country_code(names: &[&str]) -> String` is Python `_cc`. `pub fn country_name(cc) -> Option<&'static str>`.
    `pub fn continent(cc) -> &'static str`.
  - Error kinds in messages are fixed words (`missing key`, `wrong type`, `not JSON`), not Python exception names.
- The generator adds one sample payload per provider: a realistic shape, a few servers and at least one odd row
  (empty value, IPv6, a lower-case cc). Its outputs are Python `fetch()` (with `http_get` patched) and
  `entries(fresh=True)` (with the cache patched). It also writes a `_cc` table of 40 names, including `"USA Austin"`,
  `"Korea (South)"`, `"Hong"` + `"Kong"`, and an 80-character hostile string.

- [ ] **Step 1: Extend the generator and the samples, and run it.** Expected: one `expected.json` per provider and one
  for `_cc`, with no diff on a second run.
- [ ] **Step 2: Write the failing tests**

```rust
#[test] fn every_provider_matches_python() {
    // for p in PROVIDERS: normalise(parse(sample)) == expected entries minus the rows whose Python cc is not two
    // ASCII letters (the D-11.21 fix; every sample has one such row, so the difference is exercised)
}
#[test] fn broken_payload_per_provider_is_a_format_error() { /* for p in PROVIDERS: parse(b"{}" or b"[1]") → Err "unexpected server list format" or "empty server list"; never Ok(non-empty) */ }
#[test] fn country_code_matches_python() { /* table from expected.json */ }
#[test] fn country_code_is_fast_on_hostile_input() { /* 10_000 calls with 80-char garbage under 200 ms (release) / 2 s (debug) */ }
#[test] fn ipvanish_zip_names() { /* zip built in the test with 3 names → names; EOCD count 20_001 → Err; no EOCD → Err */ }
#[test] fn registry_is_complete() { /* 20 ids in order: nordvpn, mullvad, surfshark, ivpn, pia, airvpn, protonvpn, windscribe, ipvanish, privado, ovpn, purevpn, expressvpn, cyberghost, torguard, privatevpn, vyprvpn, fastestvpn, vpnunlimited, vpnsecure */ }
```

- [ ] **Step 3: Run them and confirm they fail** · `cargo test -p asnb-sources --test vpn_parse`
- [ ] **Step 4: Implement.** The data files are included with `include_str!` and parsed once (`std::sync::LazyLock`).
- [ ] **Step 5: Run them and confirm they pass** · same command
- [ ] **Step 6: Commit** · `git commit -m "asnb-sources: the 20 VPN providers, checked against Python"`

---

### Task 9: `Sources` trait, `HttpSources`, `FakeSources`, VPN countries and IPs

**Files:**
- Create: `crates/asnb-sources/src/{sources.rs,real.rs,fake.rs}`, `crates/asnb-sources/src/vpn/resolve.rs`
- Test: `crates/asnb-sources/tests/{fake.rs,vpn_ips.rs}`

**Interfaces:**
- Produces:

```rust
pub trait Sources: Send + Sync {
    fn announced_prefixes(&self, asn: u32) -> BoxFuture<'_, Result<Vec<String>, SourceError>>;
    fn network_info(&self, ip: IpAddr) -> BoxFuture<'_, Result<IpInfo, SourceError>>;
    fn whois_holder(&self, ip: IpAddr) -> BoxFuture<'_, Result<String, SourceError>>;
    fn search_names<'a>(&'a self, query: &'a str) -> BoxFuture<'a, Result<Vec<NameHit>, SourceError>>;
    fn as_overview(&self, asn: u32) -> BoxFuture<'_, Result<Option<String>, SourceError>>;
    fn asn_names(&self) -> BoxFuture<'_, Result<Vec<AsnRow>, SourceError>>;
    fn spamhaus_asndrop(&self) -> BoxFuture<'_, Result<Vec<DropEntry>, SourceError>>;
    /// Normalised entries plus which list was used (IPVanish: "configs.ipvanish.com" or "gluetun fallback").
    fn vpn_servers(&self, provider: &'static Provider) -> BoxFuture<'_, Result<VpnList, SourceError>>;
    fn download_routing_table<'a>(&'a self, dest: &'a Path) -> BoxFuture<'a, Result<u64, SourceError>>;
    /// getaddrinfo; failures give an empty list (D-3.6).
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Vec<IpAddr>>;
}
pub struct VpnList { pub entries: Vec<VpnEntry>, pub source: Option<&'static str> }
```

  - `HttpSources::new(client: HttpClient)` uses the URLs and timeouts of D-3.2 to D-3.6:
    - routing table: 600 s and 256 MiB;
    - asns.csv: 120 s;
    - RIPE prefixes: 60 s; RIPE network-info, whois and search: 20 s;
    - Spamhaus: 60 s;
    - providers: their own timeout;
    - IPVanish: one attempt at 120 s and 16 MiB, falling back to gluetun with a `warn!` log.
  - `vpn::countries(entries: &[VpnEntry]) -> Vec<Country { code, name, servers: u32, continent }>`, sorted by name.
  - `vpn::ips(src: &dyn Sources, p: &Provider, entries: &[VpnEntry], code: &str) -> Result<Vec<String>, SourceError>`
    (D-3.6):
    - It keeps the global IPs.
    - For hostname providers it also resolves the matching hostnames: at most 3,000, with 16 at a time, the first 64
      addresses per host, global only, and 120 s in total.
    - Its errors use the Python texts.
    - The result is sorted.
  - `FakeSources::new(FakeData)`:
    - `FakeData` holds public fields for every method's answers: prefixes per ASN, IP info, holders, names, the
      Spamhaus list, VPN lists, routing-table lines and a DNS map.
    - `fail(method: &'static str, error: SourceError)` makes one method fail.
    - `calls(&self) -> Vec<String>` is the method-name log. Phase 3 uses it to assert that explain makes no calls.
    - It is deterministic: no clock, no randomness, sorted outputs.

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test] async fn fake_answers_and_logs_calls() { /* announced_prefixes(1) → data; calls == ["announced_prefixes"] */ }
#[tokio::test] async fn fake_failure_is_returned() { /* fail("spamhaus_asndrop", Invalid) → Err */ }
#[tokio::test] async fn vpn_ips_resolve_only_own_hostnames() {
    // surfshark entries [("DE","Germany","de-fra.prod.surfshark.com"), ("DE","Germany","evil.example"), ("DE","Germany","10.0.0.1"), ("DE","Germany","8.8.8.8")]
    // fake DNS: de-fra… → [1.2.3.4, 10.1.1.1] → ips == ["1.2.3.4", "8.8.8.8"]; evil.example never resolved (calls)
}
#[tokio::test] async fn vpn_ips_fail_when_dns_gives_nothing() { /* hostnames only, DNS empty → "DNS resolution failed for 1 hostnames (e.g. …) – does the container have DNS?" */ }
#[tokio::test] async fn too_many_hostnames() { /* 3001 → "implausible number of hostnames (3001)" */ }
#[test] fn countries_aggregate() { /* 3 entries in 2 countries → sorted by name, servers counted, continent from data */ }
```

- [ ] **Step 2: Run them and confirm they fail** · `cargo test -p asnb-sources --test fake --test vpn_ips`
- [ ] **Step 3: Implement.** `HttpSources` gets no live-network test in CI. Its wiring is covered by one test per
  method against a local server, with a `#[doc(hidden)]` constructor that takes a base URL map.
- [ ] **Step 4: Run them and confirm they pass** · `cargo test -p asnb-sources`
- [ ] **Step 5: Commit** · `git commit -m "asnb-sources: Sources trait, HTTP implementation and deterministic fake"`

---

### Task 10: `asnb-crowdsec` LAPI client and fake

**Files:**
- Create: `crates/asnb-crowdsec/src/{lib.rs,error.rs,client.rs,fake.rs,duration.rs}`
- Modify: `crates/asnb-crowdsec/Cargo.toml`
- Test: `crates/asnb-crowdsec/tests/{client.rs,fake.rs,duration.rs}`

**Interfaces:**
- Produces:

```rust
pub enum DecisionType { Ban, Captcha }
pub struct OwnDecision { pub id: i64, pub value: String, pub kind: DecisionType, pub until: f64 }
pub struct Alert { pub id: Option<i64>, pub scenario: String, pub simulated: bool, pub source: AlertSource,
                   pub start_at: Option<String>, pub created_at: Option<String> }
pub struct AlertSource { pub scope: String, pub value: Option<String>, pub ip: Option<String>,
                         pub as_number: Option<String>, pub as_name: Option<String> }
pub struct AlertQuery { pub since: Duration, pub until: Option<Duration>, pub limit: u32 }
pub trait Lapi: Send + Sync {
    fn test(&self) -> BoxFuture<'_, Result<(), LapiError>>;                 // login + GET /alerts?limit=1
    fn add<'a>(&'a self, values: &'a [String], kind: DecisionType, reason: &'a str, duration: Duration)
        -> BoxFuture<'a, Result<(), LapiError>>;                            // chunks of 500, D-4.2
    fn list_own<'a>(&'a self, reason: &'a str) -> BoxFuture<'a, Result<Vec<OwnDecision>, LapiError>>; // D-4.3
    fn delete_ids<'a>(&'a self, ids: &'a [i64]) -> BoxFuture<'a, Result<(), LapiError>>;    // 8 in parallel
    fn alerts(&self, q: AlertQuery) -> BoxFuture<'_, Result<Vec<Alert>, LapiError>>;       // D-4.5, lenient
    fn delete_by_scenario<'a>(&'a self, scenario: &'a str, origins: &'a [&'a str])
        -> BoxFuture<'a, Result<u64, LapiError>>;                           // D-4.6; adoption (spec §7.5)
}
```

  - `LapiClient::new(url: &str, machine_id: &str, password: &str, user_agent: &str) -> Result<Self, LapiError>`. The
    base is `url.trim_end_matches('/') + "/v1"`. Requests time out after 120 s, there are no redirects, and the pool
    holds 8 connections.
  - `LapiError` variants carry exactly the message texts of D-4.1: `Unreachable`, `LoginFailed(u16)`, `NoToken`,
    `Status { method, path, code, message }` (message cleaned, 200 characters), `InvalidJson { method, path }` and
    `Malformed(String)`, the last for a missing `id`, `value` or `type` in own decisions (D-11.16).
  - Token lifetime (D-11.14):
    - The lifetime is read from the login response's `expire` (RFC 3339). If that is missing or does not parse, the
      client falls back to 3000 s.
    - The client re-logs in 60 s before the token expires.
    - On a 401 it re-logs in and retries once.
    - Logins are serialised behind a `tokio::sync::Mutex`.
  - The alert JSON for `add` has the exact shape of D-4.2, and the timestamps are generated from the system clock in
    UTC (`%Y-%m-%dT%H:%M:%SZ`).
  - `alerts` is lenient: entries that are not objects are skipped, an `id` that is not an integer becomes `None`, and
    missing strings become empty.
  - `pub fn go_duration(s: &str) -> f64` follows D-4.3, using a hand-written scanner over the first 64 characters, not
    a regex dependency.
  - `FakeLapi::new()` keeps in-memory alerts and decisions with LAPI's semantics: own decisions are those with
    `source.scope == "asn-blocker"`; the `cscli` and `cscli-import` origins; ids from 1.
    - `push_alert(Alert)` adds an alert.
    - `fail_next(LapiError)` makes the next call fail.
    - `decisions()` is an inspection helper.
    - `set_now(f64)` sets the "until" arithmetic, so tests are deterministic.

- [ ] **Step 1: Write the failing tests.** `client.rs` runs against an axum server that plays LAPI.

```rust
#[test] fn go_duration_cases() { /* "167h59m58.5s" → 604798.5; "-1s" → -1; "1h30m" → 5400; "" → 0; "5µs" → 5e-6 */ }
#[tokio::test] async fn login_uses_expire_from_the_response() { /* expire now+120 s → second call after 61 s (tokio::time::pause) logs in again */ }
#[tokio::test] async fn relogin_once_on_401() { /* first GET 401, login, GET 200 → Ok; two 401s → Err Status 401 */ }
#[tokio::test] async fn login_errors_do_not_reflect_the_body() { /* 403 with body "secret" → message without "secret" */ }
#[tokio::test] async fn add_sends_chunks_of_500_in_the_documented_shape() { /* 1001 values → 3 POSTs; first body matches D-4.2 keys and values */ }
#[tokio::test] async fn list_own_filters_like_python() { /* foreign scope, other scenario, expired duration dropped; until = now + remaining */ }
#[tokio::test] async fn own_decision_without_id_is_malformed() { /* → LapiError::Malformed */ }
#[tokio::test] async fn html_instead_of_json_is_invalid_json() { /* 200 text/html → InvalidJson */ }
#[tokio::test] async fn slow_lapi_hits_the_deadline() { /* client built with 1 s timeout via #[doc(hidden)] ctor; server sleeps 5 s → Unreachable within 3 s */ }
#[tokio::test] async fn delete_by_scenario_sums_nb_deleted() { /* cscli 2 + cscli-import 3 → 5 */ }
// fake.rs: add → list_own → delete_ids → list_own shrinks; delete_by_scenario only touches given origins
```

- [ ] **Step 2: Run them and confirm they fail** · `cargo test -p asnb-crowdsec`
- [ ] **Step 3: Implement.** It uses the same reqwest configuration as `asnb-sources` (rustls, no default features).
- [ ] **Step 4: Run them and confirm they pass** · `cargo test -p asnb-crowdsec && cargo deny check`
- [ ] **Step 5: Commit** · `git commit -m "asnb-crowdsec: LAPI client with token lifetime and re-login, in-memory fake"`

---

### Task 11: LAPI integration test in CI and phase wrap-up

**Files:**
- Create: `crates/asnb-crowdsec/tests/lapi_live.rs`
- Modify: `.github/workflows/ci.yml` (job `lapi`), `docs/superpowers/plans/2026-12-12-rust-rewrite.md` (phase 2 row
  ticked)

**Interfaces:**
- Consumes: `LapiClient` (Task 10).

- [ ] **Step 1: Write the live tests** (each `#[ignore]`; each asserts that `CROWDSEC_LAPI_URL`, `CROWDSEC_MACHINE_ID`
  and `CROWDSEC_PASSWORD` are set, so a run with `--ignored` cannot pass by skipping)

```rust
#[tokio::test] #[ignore] async fn roundtrip() {
    // port of tests/test_lapi_integration.py::test_roundtrip: delete_by_scenario(reason, [cscli, cscli-import]) first;
    // add 192.0.2.0/24, 198.51.100.0/24, 2001:db8::/32 captcha 3600 s; list_own == those 3 (type captcha, until > now);
    // delete_ids([first]) → 2 left; delete_by_scenario(reason, ["cscli", "cscli-import"]) == 2; list_own == []
}
#[tokio::test] #[ignore] async fn alerts_carry_ids_and_sources() {
    // POST one detection alert as the Python test does (raw request through a #[doc(hidden)] helper);
    // alerts(since 1h) contains it with id Some(_), source.value "8.8.4.4", as_number "15169"
}
#[tokio::test] #[ignore] async fn token_from_a_real_login_has_a_lifetime() { /* login response expire parsed (not the 3000 s fallback) */ }
```

- [ ] **Step 2: Add steps to the `lapi` job** after the Python test. The toolchain comes from `rust-toolchain.toml`,
  and `Swatinem/rust-cache` is pinned as in the `rust` job. Run:
  `cargo test -p asnb-crowdsec --locked --test lapi_live -- --ignored | tee rust-out.txt && grep -q "3 passed" rust-out.txt`
- [ ] **Step 3: Run the local checks** · `cargo fmt --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked && cargo test -p asnb-net -p asnb-store --release --locked --test map --test runs --test routes && cargo deny check`
  · Expected: all clean.
- [ ] **Step 4: Push and confirm CI is green** on PR #131, including `lapi` with "3 passed" and the extended drift step.
- [ ] **Step 5: Write the phase 3 plan** (`docs/superpowers/plans/2026-12-12-rust-rewrite-phase3-engine.md`) in the
  same structure, based on the code as it then exists and on the roadmap's carry-forward list, and commit it.
