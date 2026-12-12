# Phase 1: Foundation – Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Rust workspace with CI, the network-math crate and the storage crate that opens and migrates every
database shape asn-blocker has ever written, proven against fixtures produced by the Python code.

**Architecture:** Workspace at the repository root with crates under `crates/`. `asnb-net` is pure computation.
`asnb-store` owns the SQLite file: it opens it, backs it up, runs migrations 1–5 exactly as the Python code does
(S-3.3) and the first Rust migration 6 (spec §7.2, §7.5, §7.6), and offers typed settings access. A Python script run
once against the current code generates the input databases and the expected results that the Rust tests compare
with.

**Tech Stack:** Rust 1.97, `ipnet`, `rusqlite` (feature `bundled`), `serde`/`serde_json`, `thiserror`, `rand`,
`clap`, `proptest`, `tempfile`; Python 3 with the repository's `requirements.txt` for the generator.

**Spec:** `docs/superpowers/specs/2026-12-12-rust-rewrite-design.md`; roadmap
`docs/superpowers/plans/2026-12-12-rust-rewrite.md` (its Global Constraints apply to every task here).

## Global Constraints

All of the roadmap's Global Constraints, plus for this phase:

- Crate names: `asnb-net`, `asnb-store`, `asnb-sources`, `asnb-crowdsec`, `asnb-engine`, `asnb-web`, binary crate
  `asn-blocker`. Phase 1 creates all seven; the four not filled in this phase contain only `//! <one-line purpose>`.
- Workspace version `1.0.0-dev`; `asn-blocker --version` prints `asn-blocker 1.0.0-dev`.
- `rustfmt.toml`: `max_width = 120` (the repository's line length).
- `migrate::LATEST = 6`.
- New settings keys introduced by step 6, with defaults: `server_secret` (64 hex chars, random), `max_ranges`
  (150000), `max_v4_addresses` (536870912 = 2^29), `max_v6_units` (68719476736 = 2^36 /48 units),
  `adopt_cscli_decisions` (false), `oidc_issuer` (null), `oidc_client_id` (""), `oidc_client_secret` (""),
  `oidc_scopes` ("openid profile email"), `oidc_username_claim` ("preferred_username"), `oidc_groups_claim`
  ("groups"), `oidc_allowed_groups` ([]), `oidc_allowed_users` ([]), `oidc_allow_any` (false),
  `oidc_local_fallback` (false).
- New table in step 6: `CREATE TABLE plan_snapshot (run_id INTEGER NOT NULL, type TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (run_id, type, value)) WITHOUT ROWID;`

## Review Focus

Pinned by tests in this phase (see the roadmap for the project-wide list):

1. A v0 database with legacy quirks migrates without losing rows → Task 5, fixture `v0_quirks`.
2. Two connections migrating at once apply each step once → Task 5, `concurrent_migration_applies_each_step_once`.
3. A failing backup stops before any step → Task 5, `failed_backup_stops_before_any_step`.
4. 200,000 prefixes go through `Coverage::from_ranges` in under 200 ms (release) → Task 3.
5. Prefix math never panics on any input (IPv4-mapped, `/0`, host bits, duplicates, mixed versions) → Task 2
   proptests.

---

### Task 1: Workspace, toolchain, lints and CI job

**Files:**
- Create: `Cargo.toml`, `rust-toolchain.toml`, `rustfmt.toml`, `deny.toml`, `crates/<each crate>/Cargo.toml`,
  `crates/<each library crate>/src/lib.rs`, `crates/asn-blocker/src/main.rs`, `crates/asn-blocker/tests/cli.rs`
- Modify: `.gitignore` (add `/target`), `.dockerignore` (add `target`), `.github/workflows/ci.yml` (new job `rust`)

**Interfaces:**
- Produces: the workspace every later task adds to; binary `asn-blocker` with clap parser `Cli` (subcommands are
  added in later phases).

- [ ] **Step 1: Write the failing test** `crates/asn-blocker/tests/cli.rs`

```rust
#[test]
fn prints_version() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_asn-blocker")).arg("--version").output().unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "asn-blocker 1.0.0-dev");
}
```

- [ ] **Step 2: Run it to make sure it fails**

Run: `cargo test -p asn-blocker --test cli` · Expected: build error (workspace does not exist yet), then after the
manifests exist: FAIL.

- [ ] **Step 3: Create the workspace**

Root `Cargo.toml`: `[workspace] members = ["crates/*"]`, `resolver = "3"`, `[workspace.package] version = "1.0.0-dev",
edition = "2024", rust-version = "1.97", license = "MIT"`. `[workspace.lints.clippy]`: `unwrap_used`, `expect_used`,
`panic`, `todo`, `unimplemented`, `dbg_macro` = `"deny"`; `[workspace.lints.rust] unsafe_code = "forbid"`. Every crate
has `[lints] workspace = true`; tests may `#![allow(clippy::unwrap_used, clippy::expect_used)]`. Shared dependency
versions in `[workspace.dependencies]`. `rust-toolchain.toml`: channel `1.97.0`, components `rustfmt`, `clippy`.
`main.rs`: clap derive `Cli` with `#[command(name = "asn-blocker", version)]`.
`deny.toml`: advisories (deny vulnerabilities and unmaintained), licenses (allow MIT, Apache-2.0,
Apache-2.0 WITH LLVM-exception, BSD-2-Clause, BSD-3-Clause, ISC, Unicode-3.0, Zlib, MPL-2.0, CC0-1.0, OpenSSL is
not on the list), bans (`openssl`, `openssl-sys`, `native-tls` denied; multiple versions = warn), sources (crates.io
only).

- [ ] **Step 4: Run the test and the checks**

Run: `cargo test --workspace && cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings`
Expected: `prints_version ... ok`, no fmt diff, no clippy warnings.

- [ ] **Step 5: Add the CI job**

`.github/workflows/ci.yml`, new job `rust` (runs on push and pull_request like the others): checkout (same pinned SHA
as the other jobs, `persist-credentials: false`), `Swatinem/rust-cache` and `EmbarkStudios/cargo-deny-action` pinned
by full commit SHA with the version as a comment (look the SHAs up with
`gh api repos/<owner>/<repo>/git/ref/tags/<tag>`), then `cargo fmt --check`, `cargo clippy --workspace --all-targets
--locked -- -D warnings`, `cargo test --workspace --locked`, `cargo deny check`. The toolchain comes from
`rust-toolchain.toml` via the runner's rustup. Do not make existing jobs depend on it.

- [ ] **Step 6: Commit**

```bash
git add Cargo.toml Cargo.lock rust-toolchain.toml rustfmt.toml deny.toml crates .gitignore .dockerignore .github/workflows/ci.yml
git commit -m "Rust workspace: seven crates, toolchain, lints, cargo-deny and CI job"
```

---

### Task 2: `asnb-net` prefix math and `is_global`

**Files:**
- Create: `crates/asnb-net/src/lib.rs` (re-exports), `crates/asnb-net/src/set.rs`, `crates/asnb-net/src/global.rs`
- Test: `crates/asnb-net/tests/set.rs`, `crates/asnb-net/tests/global.rs`

**Interfaces:**
- Produces (all `pub`, re-exported from the crate root; `ipnet::IpNet` is re-exported as `asnb_net::IpNet`):
  - `fn parse_lenient<'a>(values: impl IntoIterator<Item = &'a str>) -> Vec<IpNet>` – trims, zeroes host bits,
    bare IP → /32 or /128, invalid entries dropped (D-5).
  - `fn collapse(nets: impl IntoIterator<Item = IpNet>) -> Vec<IpNet>` – minimal CIDR cover of the union, all IPv4
    ascending then all IPv6 ascending.
  - `fn subtract(source: &[IpNet], exempt: &[IpNet]) -> Vec<IpNet>` – interval sweep per version, result collapsed.
  - `fn unmap(ip: IpAddr) -> IpAddr` – IPv4-mapped IPv6 → IPv4, everything else unchanged.
  - `fn containing<'a>(cidrs: &'a [IpNet], ip: IpAddr) -> Vec<&'a IpNet>` – nets containing `ip` as written or its
    unmapped form, in input order.
  - `fn is_global_addr(ip: IpAddr) -> bool` and `fn is_global_net(net: &IpNet) -> bool` – exactly D-3.8.
  - `fn v4_addresses(nets: &[IpNet]) -> u64` (sum of IPv4 sizes) and `fn v6_units(nets: &[IpNet]) -> u128`
    (sum of `max(1, size >> 80)`, i.e. /48 units) – D-1.7 `_space`.

- [ ] **Step 1: Write the failing tests** (ported from `tests/test_netset.py`, plus D-5 and D-3.8 cases)

```rust
use asnb_net::*;
fn n(s: &str) -> IpNet { s.parse().unwrap() }
fn size4(v: &[IpNet]) -> u64 { v4_addresses(v) }

#[test] fn subtract_carves_hole() {
    let r = subtract(&[n("10.0.0.0/16")], &[n("10.0.5.0/24")]);
    assert_eq!(size4(&r), 65536 - 256);
    assert!(r.iter().all(|x| !x.contains(&n("10.0.5.0/24")) && !n("10.0.5.0/24").contains(x)));
}
#[test] fn subtract_full_cover_and_disjoint() {
    assert!(subtract(&[n("10.0.0.0/24")], &[n("10.0.0.0/16")]).is_empty());
    assert_eq!(subtract(&[n("10.0.0.0/24")], &[n("192.168.0.0/16")]), vec![n("10.0.0.0/24")]);
}
#[test] fn subtract_mixed_versions_and_many_exemptions() {
    let mut ex: Vec<IpNet> = (0..256).step_by(2).map(|i| n(&format!("10.{i}.0.0/16"))).collect();
    ex.push(n("2001:db8:1::/48"));
    let r = subtract(&[n("10.0.0.0/8"), n("2001:db8::/32")], &ex);
    assert_eq!(size4(&r), (1u64 << 24) / 2);
    assert!(r.iter().all(|x| !x.contains(&n("2001:db8:1::/48")) && !n("2001:db8:1::/48").contains(x)));
}
#[test] fn subtract_exemption_starting_before_source() {
    assert!(subtract(&[n("10.0.1.0/24")], &[n("10.0.0.0/23")]).is_empty());
}
#[test] fn parse_lenient_zeroes_host_bits_and_drops_garbage() {
    assert_eq!(parse_lenient([" 5.9.1.1/16", "1.2.3.4", "2001:db8::1", "nope", "1.2.3.4/33"]),
               vec![n("5.9.0.0/16"), n("1.2.3.4/32"), n("2001:db8::1/128")]);
}
#[test] fn collapse_orders_v4_before_v6_and_merges() {
    assert_eq!(collapse([n("2001:db8::/33"), n("10.0.1.0/24"), n("10.0.0.0/24"), n("2001:db8:8000::/33")]),
               vec![n("10.0.0.0/23"), n("2001:db8::/32")]);
}
#[test] fn containing_treats_ipv4_mapped_as_ipv4() {
    let c = [n("10.0.0.0/8"), n("192.168.0.0/16")];
    assert_eq!(containing(&c, "10.1.2.3".parse().unwrap()), vec![&c[0]]);
    let d = [n("1.2.3.0/24")];
    assert_eq!(containing(&d, "::ffff:1.2.3.4".parse().unwrap()), vec![&d[0]]);
    assert!(containing(&d, "::ffff:1.2.4.4".parse().unwrap()).is_empty());
    let m = [n("::ffff:0:0/96")];
    assert_eq!(containing(&m, "::ffff:1.2.3.4".parse().unwrap()), vec![&m[0]]);
    assert!(containing(&m, "1.2.3.4".parse().unwrap()).is_empty());
}
#[test] fn space_units() {
    assert_eq!(v6_units(&[n("2001:db8::/32"), n("2001:db8:1:2::/64")]), (1u128 << 16) + 1);
}
```

`tests/global.rs`: a table test over every block and exception in D-3.8, e.g.
`assert!(!is_global_addr("100.64.0.1"))`, `assert!(is_global_addr("192.0.0.9"))`, `assert!(is_global_addr("224.0.0.1"))`,
`assert!(!is_global_addr("::ffff:10.0.0.1"))`, `assert!(is_global_addr("2001:3::1"))`, `assert!(is_global_addr("ff02::1"))`,
`assert!(is_global_net(&n("0.0.0.0/0")))`, `assert!(!is_global_net(&n("10.0.0.0/8")))`,
`assert!(is_global_net(&n("8.0.0.0/7")))`, `assert!(!is_global_net(&n("100.64.0.0/10")))`.

Plus proptests in `tests/set.rs`: for random lists of v4/v6 nets, (a) no panic, (b) `subtract(s, e)` is disjoint from
every `e`, (c) `v4_addresses(subtract(s,e)) + v4_addresses(intersection) == v4_addresses(collapse(s))` where the
intersection is computed by brute force on /24-granular inputs, (d) `collapse` is idempotent.

- [ ] **Step 2: Run them to make sure they fail** · `cargo test -p asnb-net` · Expected: unresolved imports.

- [ ] **Step 3: Implement** `set.rs` and `global.rs` with the signatures above. Intervals as `(u128, u128)` per
version; range → minimal CIDRs by the standard largest-aligned-block loop. `is_global_*` from constant tables
copied from D-3.8.

- [ ] **Step 4: Run the tests** · `cargo test -p asnb-net` · Expected: all pass.

- [ ] **Step 5: Commit** · `git commit -m "asnb-net: prefix math and global-address rules"`

---

### Task 3: `asnb-net` map coverage

**Files:**
- Create: `crates/asnb-net/src/map.rs`
- Test: `crates/asnb-net/tests/map.rs`

**Interfaces:**
- Produces (in `asnb_net::map`):
  - `pub const RESERVED_V4: [(u8, u8, u8); 9]` – `(a, b, prefix_len)`: `(0,0,8), (10,0,8), (100,64,10), (127,0,8),
    (169,254,16), (172,16,12), (192,168,16), (198,18,15), (224,0,3)` (U-2).
  - `pub fn hilbert_d2xy(d: u16) -> (u8, u8)` and `pub fn hilbert_xy2d(x: u8, y: u8) -> u16` – order 8, the
    formulation of `app/static/atlas.js` (`d2xy`/`xy2d`).
  - `pub struct Coverage` with `pub fn from_ranges(ban: &[IpNet], captcha: &[IpNet]) -> Coverage`,
    `pub fn ban(&self, block: u16) -> f32`, `pub fn captcha(&self, block: u16) -> f32` (0.0–1.0),
    `pub fn ban_addresses(&self) -> u64`, `pub fn captcha_addresses(&self) -> u64`, `pub fn v6_ranges(&self) -> usize`,
    `pub fn to_bytes(&self) -> Vec<u8>` – 131,072 bytes: 65,536 ban bytes then 65,536 captcha bytes in block order
    (`block = a*256 + b`), each `round(min(1, fraction) * 255)`.
  - `pub fn is_reserved_block(block: u16) -> bool`.

- [ ] **Step 1: Write the failing tests**

```rust
use asnb_net::{map::*, IpNet};
fn n(s: &str) -> IpNet { s.parse().unwrap() }
#[test] fn hilbert_corners() {
    assert_eq!(hilbert_d2xy(0), (0, 0));
    assert_eq!(hilbert_d2xy(u16::MAX), (255, 0));
    for d in [1u16, 777, 40000, 65534] { let (x, y) = hilbert_d2xy(d); assert_eq!(hilbert_xy2d(x, y), d); }
}
#[test] fn coverage_rules() {
    let c = Coverage::from_ranges(&[n("1.0.0.0/8"), n("2.3.0.0/24")], &[n("2.3.0.0/17"), n("2001:db8::/32")]);
    assert_eq!(c.ban(256), 1.0);                       // 1.0.0.0/16, covered by a /8
    assert!((c.ban(2 * 256 + 3) - 256.0 / 65536.0).abs() < 1e-6);
    assert_eq!(c.captcha(2 * 256 + 3), 0.5);
    assert_eq!(c.ban_addresses(), (1 << 24) + 256);
    assert_eq!(c.v6_ranges(), 1);
    let b = c.to_bytes();
    assert_eq!(b.len(), 131_072);
    assert_eq!(b[256], 255);
    assert_eq!(b[65_536 + 2 * 256 + 3], 128);
}
#[test] fn reserved_blocks() {
    assert!(is_reserved_block(10 * 256)); assert!(is_reserved_block(100 * 256 + 127));
    assert!(!is_reserved_block(100 * 256 + 128)); assert!(is_reserved_block(255 * 256 + 255));
}
#[test] fn coverage_of_200k_prefixes_under_200ms() {
    let nets: Vec<IpNet> = (0..200_000u32).map(|i| n(&format!("{}.{}.{}.0/24", 1 + i / 65_536, (i / 256) % 256, i % 256))).collect();
    let t = std::time::Instant::now();
    let c = Coverage::from_ranges(&nets, &[]);
    assert!(c.ban_addresses() > 0);
    if !cfg!(debug_assertions) { assert!(t.elapsed().as_millis() < 200, "{:?}", t.elapsed()); }
}
```

- [ ] **Step 2: Run them to make sure they fail** · `cargo test -p asnb-net --test map` · Expected: unresolved
module `map`.
- [ ] **Step 3: Implement `map.rs`.** A prefix ≤ /16 sets every covered block to 1.0; a longer prefix adds
`2^(32-len) / 65536` to its block, capped at 1.0. Store fractions as `f32` in two `Box<[f32; 65536]>`.
- [ ] **Step 4: Run** · `cargo test -p asnb-net --release` · Expected: all pass.
- [ ] **Step 5: Commit** · `git commit -m "asnb-net: IPv4 map coverage on a Hilbert curve"`

---

### Task 4: Migration fixtures from the Python code

**Files:**
- Create: `scripts/rewrite/make_store_fixtures.py`, `scripts/rewrite/README.md` (how to re-run it)
- Create (generated, committed): `crates/asnb-store/tests/fixtures/<name>/input.sql`, optional
  `crates/asnb-store/tests/fixtures/<name>/config.json`, `crates/asnb-store/tests/fixtures/<name>/expected-v5.json`

**Interfaces:**
- Produces: for each fixture an input database as SQL (`sqlite3` `iterdump` output, starts with the
  `PRAGMA user_version=<n>;` line), and the **canonical dump** of the database after the Python migrator
  (`app.db.init()`) brought it to version 5. Canonical dump format (used by Task 5 on the Rust side, keep it exact):

```json
{"user_version": 5,
 "tables": {"<table>": {"columns": ["<name>", "..."], "rows": [["<values in column order>"]],
                        "sql": "<CREATE TABLE sql with runs of whitespace collapsed to one space>"}},
 "indexes": {"<index name>": "<sql with runs of whitespace collapsed to one space>"},
 "backups": ["<file names in DATA_DIR ending in .bak, sorted>"]}
```

Tables: every row of `sqlite_master` with `type='table'` (including `sqlite_sequence`), sorted by name; rows from
`SELECT * FROM t ORDER BY 1, 2, …, n` (all columns); values as JSON (INTEGER → int, REAL → float, TEXT → string,
NULL → null); `sql` is the table's `sqlite_master.sql` (added in the final review, M1: column names alone do not show
a changed type, constraint or `WITHOUT ROWID`). Indexes: `type='index' AND sql IS NOT NULL`. JSON written with
`sort_keys=True`, `indent=1`.

- [ ] **Step 1: Write the generator.** It runs with `DATA_DIR` set to a temporary directory per fixture, builds the
input with raw `sqlite3` (shapes from S-3.2; DDL for old shapes taken from `app.db.BASE_SCHEMA` minus the tables that
shape did not have, as `tests/test_architecture.py` does), writes `input.sql`, then imports `app.db`, points
`db.DB_FILE` at the file, runs `db.init()` and writes `expected-v5.json`. Fixtures:

| Name | Shape | Contents that must survive |
|---|---|---|
| `fresh` | no file | – (expected = empty v5 schema) |
| `v0_020` | 0.2.0: BASE without `protected`, `attack_ips`; `asn_rules` without `expires_at` | 3 ASN rules (ban, captcha), ASN + CIDR exemptions, 2 VPN countries, `spamhaus_asndrop` `"ban"`, 2 runs with multi-line `log`, audit rows, sessions, cache rows |
| `v0_quirks` | 0.4.0–0.7.2: `protected` without `mode` | everything of `v0_020` plus: settings stored as JSON `null` (`public_url`, `attackers_auto`), `watch_ips.last_status = 'frei'`, an audit row `settings.put` whose detail holds an unmasked `notify_url` `https://ntfy.example/secret-topic`, an audit row `proxy.names_learned`, ASN exemption `'0'`, a run with an empty log, a run with `summary = NULL` |
| `v0_073` | 0.7.3 fresh: `protected.mode` with inline CHECK, `attack_ips`, `asn_rules.expires_at` | rows in every table incl. `attack_ips`, a protected ASN with mode `captcha` |
| `v0_075_altered` | 0.7.5 upgraded from 0.7.2: `protected.mode` added by `ALTER TABLE … DEFAULT 'exempt'` without CHECK | protected rows of both modes, an `asn_rules` row with `expires_at` set |
| `v2` | user_version 2 (a migration crashed after step 2): `v0_020` input with `app.db.MIGRATIONS` steps 1–2 applied by the generator | everything of `v0_020` |
| `v3` | 0.7.7 (user_version 3) | as in `test_migration_to_policies_keeps_every_rule_and_a_backup`, plus `spamhaus_asndrop` `'null'` |
| `v4` | 0.7.8 (user_version 4, `runs.log` still present) | policies of every source, runs with logs, `run_changes`, `applied` |
| `v5_full` | current (user_version 5), populated through `app.store.*` and `app.db` functions | at least one row in every table, `crowdsec_mode` `"docker"` with `docker_container`, `local_password_hash` with `auth_mode` `"proxy"` (dead secret), `decision_hours` 96 with `interval_hours` 48, an `applied` state of 3 ranges |
| `v5_over_caps` | user_version 5 | `applied` with 150,100 ban ranges (generated /24s) |
| `prototype` | no database, `config.json` as in S-3.6 with one valid ASN, one VPN entry, one exempt ASN, one manual exempt, `widen_vpn_ips: true` | the imported policies and `vpn_modes` |

- [ ] **Step 2: Run it** · `python3 -m venv /tmp/venv && /tmp/venv/bin/pip install --no-deps -r requirements.txt &&
/tmp/venv/bin/python scripts/rewrite/make_store_fixtures.py crates/asnb-store/tests/fixtures` · Expected: one
directory per fixture with `input.sql` (except `fresh`, `prototype`) and `expected-v5.json`; `git status` shows no
change under `app/` or `tests/`.

- [ ] **Step 3: Check the outputs by eye**: `v0_quirks/expected-v5.json` still contains the unmasked URL (Python does
not mask), the `frei` status, the `'0'` exemption as a policy; `v3`'s Spamhaus key is gone; `v5_full` has `"backups": []` (nothing pending), `v3` has
`["asn-blocker.db.schema-v3.bak"]` and every v0 fixture has `[]` (Python makes no backup at version 0).

- [ ] **Step 4: Commit** · `git add scripts/rewrite crates/asnb-store/tests/fixtures && git commit -m "Migration fixtures generated from the Python migrator"`

---

### Task 5: `asnb-store` open and migrations 1–5

**Files:**
- Create: `crates/asnb-store/src/lib.rs`, `src/db.rs`, `src/migrate.rs`, `src/migrate/legacy.rs` (steps 1–5 and the
  prototype import), `src/error.rs`, `src/dump.rs` (canonical dump, `pub` so tests and phase 6 can use it)
- Test: `crates/asnb-store/tests/migrate_legacy.rs`

**Interfaces:**
- Consumes: fixtures from Task 4.
- Produces:
  - `pub struct Db` – `pub fn open(data_dir: &Path) -> Result<Db, StoreError>` (umask 077 for created files, opens
    `asn-blocker.db`, `journal_mode=WAL`, `busy_timeout=5000`, `foreign_keys=ON`, runs `migrate::run(.., LATEST)`,
    chmod 0600, prototype import, returns the report via `Db::migration_report(&self) -> &MigrationReport`);
    `pub async fn read<T: Send + 'static>(&self, f: impl FnOnce(&rusqlite::Connection) -> Result<T, StoreError> + Send + 'static) -> Result<T, StoreError>`;
    `pub async fn write<T: Send + 'static>(&self, f: impl FnOnce(&rusqlite::Transaction) -> Result<T, StoreError> + Send + 'static) -> Result<T, StoreError>`
    (one writer connection behind a `Mutex`, `BEGIN IMMEDIATE`, commit on `Ok`; reads on a pool of 4 connections;
    both via `spawn_blocking`); `pub fn blocking_write(...)` with the same shape for the CLI. Added in the final
    review: each read closure runs in one deferred transaction (M6), `pub fn blocking_read(...)` (M6),
    `pub fn close(self) -> Result<(), StoreError>` (checkpoint TRUNCATE, all connections closed; I2), `data_dir` made
    absolute before use (M10); `run` refuses a `db_file` that is not the file open on `conn` (M6).
  - `pub mod migrate` – `pub const LATEST: u32 = 6;`
    `pub fn run(conn: &mut Connection, db_file: &Path, target: u32) -> Result<MigrationReport, StoreError>`;
    `pub struct MigrationReport { pub from: u32, pub to: u32, pub backups: Vec<PathBuf>, pub notes: Vec<String> }`
    (backups in the order taken; an upgrade from below 5 to 6 also takes `schema-v5.bak` before step 6 – final
    review I1).
  - `pub enum StoreError` (thiserror) with at least `Sqlite(rusqlite::Error)`, `Io { path: PathBuf, source: io::Error }`,
    `NewerSchema { found: u32, known: u32 }`, `Json(serde_json::Error)`, `Invalid(String)` (final review added
    `Database { path, source }` for errors while opening (M3), `Backup { database, path, source }`, `Closed`).
  - `pub fn dump::canonical(conn: &Connection, data_dir: &Path) -> serde_json::Value` – the Task 4 format.

- [ ] **Step 1: Write the failing tests**

```rust
// one test per fixture: load input.sql (and config.json) into a temp DATA_DIR, run to 5, compare dumps
fn migrate_fixture_to_v5(name: &str) { /* load, migrate::run(&mut c, &file, 5), then: */
    // assert_eq!(dump::canonical(&c, dir), expected-v5.json parsed)
}
#[test] fn fresh() { migrate_fixture_to_v5("fresh") }
#[test] fn v0_020() { migrate_fixture_to_v5("v0_020") }
#[test] fn v0_quirks() { migrate_fixture_to_v5("v0_quirks") }
#[test] fn v0_073() { migrate_fixture_to_v5("v0_073") }
#[test] fn v0_075_altered() { migrate_fixture_to_v5("v0_075_altered") }
#[test] fn v2() { migrate_fixture_to_v5("v2") }
#[test] fn v3() { migrate_fixture_to_v5("v3") }
#[test] fn v4() { migrate_fixture_to_v5("v4") }
#[test] fn v5_full() { migrate_fixture_to_v5("v5_full") }
#[test] fn prototype() { migrate_fixture_to_v5("prototype") }

#[test] fn version_zero_gets_a_backup_too() {
    // v0_020 migrated by Rust: backups == ["asn-blocker.db.schema-v0.bak"] (fix of S-8.2; differs from Python,
    // so compare everything except "backups" in migrate_fixture_to_v5 and assert this separately)
}
#[test] fn newer_schema_is_refused() {
    // user_version 7 → Err(StoreError::NewerSchema { found: 7, known: 6 }), file unchanged, no .bak written
}
#[test] fn concurrent_migration_applies_each_step_once() {
    // two connections on the same v3 file, run(.., 5) on two threads; both Ok; v3 rows appear exactly once in policies
}
#[test] fn failed_backup_stops_before_any_step() {
    // v3 fixture; make the backup target path a directory (so VACUUM INTO fails); run → Err(Io/Sqlite) naming the
    // .bak path; user_version still 3
}
#[test] fn prototype_with_invalid_action_does_not_stop_start() {
    // config.json with action "drop" and one entry without "asn": valid entries imported, invalid ones skipped,
    // report.notes names both (fix of S-8.14), migrated_v1 = true
}
```

- [ ] **Step 2: Run them to make sure they fail** · `cargo test -p asnb-store` · Expected: unresolved items.

- [ ] **Step 3: Implement `migrate.rs` + `legacy.rs`** as S-3.1, S-3.3, S-3.5 and S-3.6 describe: backup first when a
step is pending (`VACUUM INTO`, existing file deleted first, also at version 0 when the file already has tables; a
brand-new file gets none), each step in `BEGIN IMMEDIATE` with a
re-check of `user_version`, step 1 is `BASE_SCHEMA` copied from `app/db.py`, steps 2–5 as specified (step 4 inserts in
rowid order with `INSERT OR IGNORE`; step 5 splits on `\n` with `seq` from 0). The prototype import differs from
Python only in skipping invalid entries (with a note) instead of failing.

- [ ] **Step 4: Run** · `cargo test -p asnb-store --test migrate_legacy` · Expected: all pass.

- [ ] **Step 5: Commit** · `git commit -m "asnb-store: open the database and migrate every released schema to v5"`

---

### Task 6: `asnb-store` settings

**Files:**
- Create: `crates/asnb-store/src/settings.rs`
- Test: `crates/asnb-store/tests/settings.rs`

**Interfaces:**
- Produces (in `asnb_store::settings`):
  - `pub struct Key<T> { pub name: &'static str, default: fn() -> T }` with `pub const fn new(name, default: fn() -> T)`.
  - `pub mod keys` – one `pub const` per key of S-4 (except the legacy `spamhaus_asndrop` and `docker_container`)
    plus the step-6 keys from this plan's Global Constraints. Nullable keys are `Key<Option<T>>`. Example:
    `pub const INTERVAL_HOURS: Key<u32>` default 48, `pub const PUBLIC_URL: Key<Option<String>>` default `None`,
    `pub const TRUSTED_PROXIES: Key<Vec<String>>` default empty, `pub const VPN_MODES: Key<BTreeMap<String, VpnMode>>`.
  - `pub fn get<T: DeserializeOwned>(c: &Connection, key: &Key<T>) -> Result<T, StoreError>` – row present: decode the
    JSON (a stored `null` for a non-`Option` type is a decode error → returns the default and logs a warning once);
    row absent: the default.
  - `pub fn put<T: Serialize>(tx: &Transaction, key: &Key<T>, value: &T) -> Result<bool, StoreError>` – writes
    `serde_json::to_string(value)`; returns `false` and writes nothing when the stored value is already equal
    (fix of H-8.19).
  - `pub fn bump_rev(tx: &Transaction) -> Result<i64, StoreError>` – `config_rev += 1`, returns the new value.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn absent_key_gives_default_and_stored_null_stays_null() {
    // fresh db: get(INTERVAL_HOURS) == 48; put PUBLIC_URL None → row value is the text "null"; get → None
}
#[test] fn put_unchanged_value_is_a_no_op() {
    // put(INTERVAL_HOURS, 48) on a fresh db → true (row written); again → false
}
#[test] fn reads_python_encoded_values() {
    // rows written as Python json.dumps would: '"scrypt$..."', '1765540000.123456', '{"nordvpn": "net"}', '["10.9.9.9/32", "gerbil"]'
    // → decode to the expected Rust values
}
#[test] fn bump_rev_counts_up() { /* 0 → 1 → 2 */ }
```

- [ ] **Step 2: Run to fail** · `cargo test -p asnb-store --test settings`
- [ ] **Step 3: Implement `settings.rs`.**
- [ ] **Step 4: Run to pass** · same command.
- [ ] **Step 5: Commit** · `git commit -m "asnb-store: typed settings with Python-compatible JSON"`

---

### Task 7: Migration step 6

**Files:**
- Create: `crates/asnb-store/src/migrate/v6.rs`
- Modify: `crates/asnb-store/src/migrate.rs` (register step 6)
- Test: `crates/asnb-store/tests/migrate_v6.rs`

**Interfaces:**
- Consumes: Task 5 (`migrate::run`), Task 6 (`settings::keys`), fixtures `v0_quirks`, `v5_full`, `v5_over_caps`.
- Produces: databases at `user_version = 6`; `MigrationReport.notes` lines for every user-visible change (they are
  printed by `migrate --dry-run` in phase 4 and logged on first start).

Step 6 does, in one transaction:
1. `crowdsec_mode` `"docker"` → JSON `null`; delete `docker_container`; set `adopt_cscli_decisions` `true`. Note:
   `"CrowdSec was connected through the Docker socket, which 1.0 no longer supports. Set up the LAPI connection in Settings → CrowdSec."`
2. Insert `server_secret` (32 random bytes, lower-case hex) and the OIDC keys with their defaults only where absent.
3. `CREATE TABLE plan_snapshot …` (Global Constraints).
4. In `audit_log.detail`: replace the path of every `http(s)://host[:port]/path` value under the key `notify_url` with
   `/***` (S-8.4); rename action `proxy.names_learned` to `proxy.name_learned` (S-8.5).
5. If `auth_mode` is not `"local"`: delete `local_password_hash` and `local_user` (S-8.16).
6. If `decision_hours < 3 × interval_hours`: set `decision_hours = 3 × interval_hours`, with a note (D-11.5).
7. Caps: from `applied`, compute `ranges = count(*)`, `v4 = v4_addresses`, `v6 = v6_units` (via `asnb-net`); for each
   above its default cap, store `max_* = (value * 11).div_ceil(10)` (integer arithmetic, no float rounding), with a note naming old and new limit (spec §7.6).

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn v5_full_to_v6() {
    // crowdsec_mode null, docker_container absent, adopt_cscli_decisions true; server_secret 64 hex chars;
    // local_password_hash/local_user absent (auth_mode proxy); decision_hours 144 (3 × 48); plan_snapshot exists;
    // every other table and row equal to expected-v5.json (compare canonical dumps minus the changed settings);
    // report.notes contains the Docker and the decision_hours note; backups contains "asn-blocker.db.schema-v5.bak"
}
#[test] fn v0_quirks_audit_is_cleaned() {
    // no audit detail contains "secret-topic"; the URL reads "https://ntfy.example/***"; no action "proxy.names_learned"
}
#[test] fn caps_are_raised_to_the_applied_state() {
    // v5_over_caps: max_ranges == 165110 (ceil(150100 × 1.1)); max_v4_addresses unchanged default; one note
}
#[test] fn step6_is_not_run_twice() { /* run(…, 6) twice: second report from == to == 6, server_secret unchanged */ }
#[test] fn fresh_database_ends_at_latest() { /* Db::open on an empty dir → user_version 6, no notes, no backup */ }
```

- [ ] **Step 2: Run to fail** · `cargo test -p asnb-store --test migrate_v6`
- [ ] **Step 3: Implement `v6.rs`.** URL masking with a small parser (scheme, host, optional port), not a regex over
the whole JSON; detail JSON is parsed, edited and re-serialised.
- [ ] **Step 4: Run all store tests** · `cargo test -p asnb-store` · Expected: all pass, including Task 5's.
- [ ] **Step 5: Commit** · `git commit -m "asnb-store: migration 6 for the Rust version"`

---

### Task 8: Phase wrap-up

- [ ] **Step 1:** `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace && cargo deny check` · Expected: clean.
- [ ] **Step 2:** Push the branch; open the draft PR to `main` (title "asn-blocker 1.0: rewrite in Rust (work in progress)", body links the spec and the roadmap and says it is not to be merged automatically); confirm the `rust` CI job is green.
- [ ] **Step 3:** Write the phase 2 plan (`docs/superpowers/plans/2026-12-12-rust-rewrite-phase2-data.md`) with the same structure, based on the code as it now exists, and commit it.
