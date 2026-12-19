# Phase 3: Engine – Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `asnb-engine` computes the desired state and explains any IP through the same code path, runs plan and
apply against CrowdSec with the sanity checks, schedules everything in separate tasks, and covers attackers,
self-protection, notifications and live-update events. The §9 fixes are included, and golden files from the Python
engine pin equivalence.

**Architecture:** Evaluation is split in two: `gather` does all I/O and produces a serialisable `Inputs` value, then
`evaluate(&Inputs)` is a pure function. It returns the ranges plus a list of *contributions*: which policy added or
removed which networks, and why. Explain is `evaluate` on inputs gathered from local data only (routing table, cache
table, SSH files), and then a lookup of one IP in its contributions and final ranges. This makes "Check IP" agree
with the run by construction, and it never touches the network. The run pipeline, preview, scheduler and background
loads sit on top of `Engine`, which holds `Db`, `Routes`, `Arc<dyn Sources>`, a factory for `Arc<dyn Lapi>`,
`Arc<dyn Notifier>`, `Env` (clock, randomness, SSH-session paths) and `Events`.

**Tech Stack:** Rust 1.97, tokio (sync, time, rt, macros), serde/serde_json, thiserror, tracing, reqwest (rustls, the
same features as asnb-sources) for the notifier, futures-core. Python 3 with `requirements.txt` for the golden-file
generator.

**Spec:** `docs/superpowers/specs/2026-12-12-rust-rewrite-design.md` (§5.3, §7.5, §7.6, §9, §11.1). Roadmap:
`docs/superpowers/plans/2026-12-12-rust-rewrite.md`. Behaviour reference: inventory 02 (D-1, D-2, D-6 to D-9, D-10,
D-11), and the Python code under `app/` (`engine.py`, `policy.py`, `attackers.py`, `selfprotect.py`, `notify.py`,
`events.py`, `routing.py`).

## Global Constraints

All of the roadmap's Global Constraints and phase 2's (no clock reads in the store, `&Transaction` writes, at most one
`config_rev` bump per call, audit rows inside the transaction, `asnb_net::clean` on outside text, deadlines on every
network call, object-safe `BoxFuture` traits, typed errors, `cargo deny` clean), plus:

- **No `SystemTime::now()`, `Instant::now()` or `rand` outside `env.rs`.** Everything reads time through
  `Env::now()` (f64 epoch seconds) and randomness through `Env::random()` (uniform in [0, 1)). Tests use
  `Env::manual(t)` with `set_now`/`advance` and a seeded sequence. `tokio::time` is used only for sleeping and
  deadlines; tests that need it use `tokio::time::pause` with fakes only (no real sockets, see phase 2 R7).
- **Log and message texts are the exact strings of D-1.12, D-2.4, D-6, D-7 and D-8.3** unless a §9 fix changes them.
  Each such change is listed in `crates/asnb-engine/tests/golden/MANIFEST.md`.
- **Run log lines** are `"HH:MM:SS " + clean(msg, 600)`, with local time from `Env` (UTC offset from the `TZ`
  environment variable, as Python's `time.strftime` used it; the offset is read once at start).
- **The engine never holds the store's write connection across an `.await`.** Each store call is one
  `Db::write`/`Db::read` closure.
- **Tests are combined, not one per assertion.** A test function builds one fixture and checks every invariant that
  needs that fixture. Each task names its test functions; an implementer adds more only for a case with a different
  fixture. Per file, slow or shared setup goes into one `fn fixture() -> …` helper in `tests/common/mod.rs`.
- **Efficiency rule for implementers:** focused tests while iterating; then `cargo fmt --check`,
  `cargo clippy --workspace --all-targets --locked -- -D warnings` and `cargo test -p asnb-engine --locked` once each
  before committing. A task that changes another crate also runs that crate's tests once. No workspace-wide test run
  and no `cargo deny`, except where a task adds a dependency.

## Review Focus

1. **A self-protection hole.** An SSH session IP, a protected IP or ASN, or a non-public range must never end up in
   ban or captcha, whatever the rule mix (Spamhaus, CIDR rules, a capped ASN inside a ban). A broken subtract must
   abort the run. → Task 2: `protection_holds_for_every_rule_mix` and `broken_subtract_aborts`.
2. **Upgrading with a long-lived CrowdSec state.** Decisions from Docker mode (origin `cscli`, own reason) must be
   adopted once. Renewals must not delete the old decision. A partial push must heal on the next run. → Task 5:
   `apply_lifecycle`.
3. **LAPI down while the user previews.** Plan runs and the preview must fall back to the local applied state, show
   that an apply would stop, and never write to CrowdSec. → Task 5: `plan_and_preview_without_lapi`.
4. **Attackers after a CrowdSec reset or a busy week.** An id restart must not freeze collection. More than one page
   of alerts must not lose the older ones. → Task 6: `collection_pages_and_survives_reset`.
5. **A scheduler that never stops.** A slow routing download must not delay a due run. A failing run must notify once,
   not hourly. Expired rules must trigger an apply. → Task 8: `scheduler_cadence`.

---

### Task 1: Engine foundation: env, events, notifier, data lookup

**Files:**
- Create: `crates/asnb-engine/src/{lib.rs,env.rs,events.rs,error.rs,lookup.rs,notify.rs,notify/http.rs,notify/fake.rs}`
- Modify: `crates/asnb-engine/Cargo.toml`, root `Cargo.toml` (workspace deps if new)
- Test: `crates/asnb-engine/tests/{common/mod.rs,foundation.rs,notify_http.rs}`

**Interfaces:**
- Consumes: `asnb_store::{Db, routes::Routes, cache, settings, asn_names}`, `asnb_sources::{Sources, FakeSources,
  VpnList, vpn::Provider}`.
- Produces:
  - `env::Env` (Clone): `Env::system(utmp: PathBuf, sessions: PathBuf)`, `Env::manual(now: f64)`,
    `now() -> f64`, `random() -> f64`, `set_now(f64)`, `advance(f64)`, `push_random(&[f64])` (manual only;
    when empty, `random()` returns 0.5), `local_hms(t: f64) -> String`, `utmp_path()`, `sessions_path()`.
  - `events::Events` (Clone): `subscribe() -> watch::Receiver<u64>`, `changed()`, `run_state(Option<RunState>)`,
    `current_run() -> Option<RunState>`, `broadcast() -> broadcast::Receiver<Event>`.
    `enum Event { RunLog { run_id: i64, line: String }, RunPhase(RunState), RunFinished { run_id: i64 },
    ConfigChanged { rev: i64 }, LoadFinished { what: Load, ok: bool } }`, `enum Load { Routing, AsnNames,
    Attackers, Vpn }`. `RunState { id: i64, kind: RunKind, phase: Phase, progress: Option<f64> }`.
  - `notify::{Notifier, Message, Level, NotifyError, NotifyConfig, Deduper}`: `trait Notifier: Send + Sync {
    fn send(&self, cfg: &NotifyConfig, m: &Message) -> BoxFuture<'_, Result<(), NotifyError>>; }`.
    `Message { title, message, level, link: Link }` with `enum Link { Run(i64), Page(&'static str) }`.
    `NotifyConfig::load(c: &Connection) -> Result<Option<NotifyConfig>, StoreError>` (None when the URL is empty).
    `notify::send_logged(n: &dyn Notifier, cfg, m)` logs a warning on error and never returns it.
    `notify::http::HttpNotifier::new(user_agent)`, `notify::fake::FakeNotifier` (`sent() -> Vec<Message>`,
    `fail_next(NotifyError)`). `Deduper::new()`, `should_send(key: &str, failing: bool, now: f64) -> bool`.
  - `lookup::Lookup` (Clone): `new(db, routes, sources, env)`, and the D-3.4 order "fresh local table → cache →
    RIPEstat", with `Mode::{Fresh, Cached, LocalOnly}`:
    - `prefixes_many(asns: &[u32], mode) -> Result<BTreeMap<u32, Vec<String>>, LookupError>`;
    - `ip_info(ip, mode) -> Result<IpInfo, LookupError>`;
    - `holder(ip) -> Result<String, LookupError>`;
    - `spamhaus(mode) -> Result<Vec<DropEntry>, LookupError>`;
    - `vpn_list(provider, mode) -> Result<VpnList, LookupError>`;
    - `routing_status() -> RoutingStatus { fresh: bool, prefixes: i64, updated: Option<f64> }`.
    `LocalOnly` never calls `Sources`. A missing value gives `LookupError::NotLoaded(what)`. `Fresh` bypasses the
    RIPE and Spamhaus caches, and VPN lists use the cache if it is younger than 1 h (D-11.36 ruling below).
    `LookupError` wraps `SourceError` and `StoreError`, and its text is the SourceError's text.

- [ ] **Step 1: Tests** (`tests/foundation.rs`):
  - `env_and_events`:
    - the manual clock advances;
    - `local_hms` with `TZ=UTC` gives `"00:00:05"` for t=5;
    - `push_random` values come back in order;
    - `changed()` bumps the watch revision;
    - `run_state(Some)`, then `run_state(None)`, updates `current_run` and emits `RunPhase`/`RunFinished` on the
      broadcast.
  - `lookup_order`: uses FakeSources and a `Routes` built with `RoutesBuilder` holding 3 prefixes, with
    `routes_updated` set to fresh or stale.
    - With a fresh table, `prefixes_many` makes no `announced_prefixes` call (checked via `FakeSources::calls`).
    - With a stale table, it calls RIPE, writes `prefixes:{asn}`, and a second `Cached` call does not fetch again.
    - `Fresh` fetches again.
    - `LocalOnly` with a stale table and no cache gives `NotLoaded`.
    - `ip_info` and `spamhaus` work the same way, with TTLs of 24 h and 6 h from D-3.7.
    - `vpn_list(Fresh)` with a 30-minute-old cache does not fetch; with a 2-hour-old cache it fetches.
  - `notify_dedup_and_fake`:
    - `should_send("run failed", true, t)` is true once, then false at t+3600 and true at t+86401;
    - `should_send(k, false, …)` after a failure is true once (recovery), then false;
    - `send_logged` with `fail_next` does not error;
    - `NotifyConfig::load` returns None for an empty URL.
- [ ] **Step 2: Tests** (`tests/notify_http.rs`, a local axum server on 127.0.0.1):
  - `formats_and_errors` checks the ntfy, gotify and webhook request shapes exactly as D-8.2: headers, body,
    priority, tags, Click link `{public_url}/#/runs/7` and `{public_url}/#/attackers`, and the token headers.
  - It also checks:
    - 403 → `"ntfy server answered HTTP 403 – check the access token and the topic's permissions"`;
    - a closed port → `"ntfy server not reachable: connect"`;
    - a 15 s deadline (tested with a 1 s override via `#[doc(hidden)] with_timeout`);
    - no redirect is followed.
  - `target_safety`:
    - `169.254.1.1` and `ff02::1` give `"… resolves to …, which is not allowed as a notification target"`;
    - an unresolvable host gives `"… cannot be resolved"`;
    - `localhost` is allowed;
    - the request goes to the first resolved address with the original `Host`.
  - The resolver is `Sources::resolve`-shaped: `HttpNotifier::with_resolver(Arc<dyn Fn(&str) -> BoxFuture<'_,
    Vec<IpAddr>> + Send + Sync>)`, so the test maps a name to 127.0.0.1.
- [ ] **Step 3: Implement.**
  - `HttpNotifier` pins the address with `reqwest::ClientBuilder::resolve(host, SocketAddr)`, building one client
    per send, so TLS SNI and verification use the host name (D-8.4).
  - The notify token, the URL path and the query never appear in an error or a log line.
- [ ] **Step 4: Verify** as the efficiency rule says, then commit `asnb-engine: env, events, notifier and data lookup`.

### Task 2: Evaluate and explain (one code path)

**Files:**
- Create: `crates/asnb-engine/src/{inputs.rs,gather.rs,evaluate.rs,explain.rs}`
- Test: `crates/asnb-engine/tests/evaluate.rs`

**Interfaces:**
- Consumes: Task 1 `Lookup`, `Env`. Store: `policies::{list, Filter}`, `settings::keys::{INCLUDE_IPV6, VPN_MODES}`.
  `asnb_net::{collapse, subtract, containing, parse_lenient, unmap, is_global_addr}`.
- Produces:
  - `inputs::Inputs` (`Serialize + Deserialize + PartialEq`):
    `{ now: f64, include_ipv6: bool, vpn_modes: BTreeMap<String, VpnMode>, policies: Vec<Policy>,
    prefixes: BTreeMap<u32, Vec<String>>, vpn: BTreeMap<String, VpnIps>, spamhaus: Option<Vec<DropEntry>>,
    sessions: Vec<Session>, routing: RoutingStatus, asn_names: BTreeMap<u32, String>, problems: Vec<String> }`.
    `VpnIps { name: String, by_country: BTreeMap<String, Vec<String>> }` holds only the selected countries.
    `Session { ip: IpAddr, user: String, line: String, since: i64 }`. `Policy` is the store type (derive serde there
    if missing).
  - `gather::gather(engine_parts, mode: Mode) -> Result<Inputs, EngineError>`:
    - In `Fresh` and `Cached` mode, missing data is an error (`SourceError` text, fail closed as in D-2.4).
    - In `LocalOnly` mode (explain), missing data goes into `inputs.problems` (e.g. `"AS64500: prefixes not loaded
      yet"`), and the policy contributes nothing.
    - Unknown provider: `"Unknown VPN provider {id} – remove it under VPN exemptions"`.
    - Vanished country: `"{name} {CC}: no server IPs found – the provider no longer lists this country; remove it
      under VPN exemptions"`. This is D-11.35; the UI link comes in phase 5.
  - `evaluate::evaluate(i: &Inputs, log: &mut dyn FnMut(String)) -> Result<Evaluation, EvalError>`:
    - It is pure and emits the D-1.12 lines in D-2.4 order.
    - `Evaluation { ranges: Ranges, exempt: Vec<(String, String)>, contributions: Vec<Contribution>, guard:
      Vec<(IpNet, String)> }`.
    - `Contribution { policy_id: Option<i64>, kind: Kind, effect: Effect, label: String, nets: Vec<IpNet>,
      dropped: Vec<(IpNet, Drop)> }`.
    - `enum Kind { AsnRule, Spamhaus, CidrRule, ExemptAsn, Manual, SelfProtection, Vpn, NonPublic, Guard,
      ProtectedAsn, CappedAsn }`.
    - `enum Drop { Implausible, Ipv6Off, ProtectedAsn, CappedToCaptcha }`.
    - `EvalError::{VpnSpace(String), SelfProtectionViolated(String)}` with the D-2.4 texts.
  - `explain::explain(i: &Inputs, e: &Evaluation, ip: IpAddr) -> Explanation`:
    - `Explanation { ip, decision: Option<Decision>, implicit: Vec<String>, matches: Vec<Match>, problems,
      capped: bool }`, with `Decision::{Allow, Ban, Captcha}`.
    - `Match { policy: Policy, via: String, wins: bool, dropped: Option<Drop> }`.
- [ ] **Step 1: Tests** (`tests/evaluate.rs`, one shared `fixture()` = the test_engine + test_policy fixtures of
  D-10 as `Inputs`):
  - `engine_fixture_ranges`: every D-10 `test_engine.py` apply assertion that is about ranges (VPN exact carve,
    exempt ASN, manual exemption, no captcha under ban, no IPv6, poisoned prefixes dropped with an "implausibly
    large" line, exempt `0.0.0.0/0` ignored with an "exempt AS3" line, protection of `::ffff:11.0.1.5`).
  - `policy_fixture_explain`: every D-10 `test_policy.py` explain assertion (matches order, `wins`, `capped`,
    implicit SSH label, locked first, Spamhaus via `"AS9 on the list"`, expired rule ignored, explicit captcha beats
    Spamhaus).
  - `evaluation_and_explanation_agree`: for the 8 D-10 IPs, plus `4.0.0.1` with a ban ASN announcing `4.0.0.0/7`
    (D-11.2a) and an IP in a Spamhaus ASN's /16 that is more specifically announced by another ASN (D-11.2b),
    `explain(..).decision` (allow → None) equals `status_of(ip, ranges)`. When the decision is allow by an implicit
    reason only, no block match has `wins` (D-11.1).
  - `protection_holds_for_every_rule_mix`: for every combination of {Spamhaus ban, CIDR ban over the session IP,
    capped ASN inside a ban ASN, IPv6 on}, no guard IP, protected ASN prefix or NON_PUBLIC address is in ban or
    captcha, and the capped set holds no ban.
  - `broken_subtract_aborts`: `evaluate_with(i, subtract = |a, _| a.to_vec())` (a `#[doc(hidden)]` seam) gives
    `SelfProtectionViolated("Self-protection violated: 11.0.9.9 (SSH session root@pts/0) would be hit by ban – run
    aborted")`.
  - `fail_closed_and_limits`:
    - an exempt ASN without prefixes gives `"Exempt AS7: no prefixes"`;
    - a protected ASN without prefixes gives `"Self-protection AS7: no prefixes"`;
    - the VPN space cap message is as in D-2.4;
    - an unknown provider and a vanished country give the D-11.35 texts;
    - an expired Spamhaus list policy is inactive (D-11.29);
    - expired rules do not count (D-11.9).
  - `local_only_explain_does_no_io`: `gather(LocalOnly)` with FakeSources, where every method is set to `fail`,
    returns `problems` and does not call the fake (`calls()` empty). With the data cached, the explanation matches
    `Cached`.
- [ ] **Step 2: Implement.**
  - `explain` derives `decision` from the final ranges and the exempt set, so it agrees with evaluate by
    construction. Matches come from the contributions containing the IP.
  - Winner rules are those of D-2.7 step 6, except D-11.1: with an implicit-only allow there is no winner.
  - A match carries `dropped` when its networks were removed (protected ASN, IPv6 off, implausible) and then never
    wins.
- [ ] **Step 3: Verify, then commit** `asnb-engine: evaluate and explain through one code path`.

### Task 3: Golden files from the Python engine

**Files:**
- Create: `scripts/rewrite/make_engine_golden.py`, `crates/asnb-engine/tests/golden/{*.json,MANIFEST.md}`,
  `crates/asnb-engine/tests/golden.rs`
- Modify: `.github/workflows/ci.yml` (drift step covers `crates/asnb-engine/tests/golden`), `scripts/rewrite/README.md`

**Interfaces:**
- Consumes: Task 2 `Inputs`, `evaluate`, `explain`.
- Produces: one JSON file per case: `{ "inputs": Inputs, "ranges": {ban, captcha}, "exempt": [[cidr, label]],
  "log": [line], "explain": {ip: {decision, implicit, matches: [[source, value, effect, locked, via, wins]],
  capped}} }`.

- [ ] **Step 1: Write the generator.** It runs `app.policy.evaluate` and `app.policy.explain` against a temporary
  database (`DATA_DIR` set to a temp dir, `app.db.init()`), with the policies inserted through `app.store`.
  - `app.sources.prefixes_many`, `asn_prefixes`, `ip_info`, `spamhaus_asndrop`, `asn_name`, `PROVIDERS[...].ips`,
    `app.selfprotect.ssh_sessions` and `app.routing.fresh/status` are monkeypatched to read from the case's
    `inputs`.
  - Cases:
    - `engine` and `policy` (the D-10 fixtures);
    - `selfprotect` (D-10 test_selfprotect fixture);
    - `demo` (the seed data of `tests/ui/server.py`);
    - `edge`: Spamhaus plus a capped ASN; IPv6 on with a v6 ban; a CIDR captcha inside a ban; MOAS; a non-public
      CIDR rule; an empty config.
  - Explain IPs per case are listed in the generator.
  - Output is sorted JSON with `indent=1`, so it is byte-stable. It runs under the phase 2 venv; CI uses Python 3.15.
- [ ] **Step 2: Write `tests/golden.rs::golden_cases`.** For each file it runs `evaluate(inputs)` and `explain` for
  each IP and compares ranges, exempt, log and explain. Differences listed in `MANIFEST.md` are allowed, each by
  case, field and reason (§9 ref): D-11.1 `wins`, D-11.2a/b, and D-11.35 message texts if a case hits them. Any
  other difference fails with a readable diff of the first mismatch.
- [ ] **Step 3: Extend the CI drift step** to regenerate and `git diff --exit-code` the golden directory.
- [ ] **Step 4: Verify, then commit** `asnb-engine: golden files from the Python engine`.

### Task 4: Run decisions (pure): diff, lifetimes, sanity

**Files:**
- Create: `crates/asnb-engine/src/{diff.rs,sanity.rs}`
- Test: `crates/asnb-engine/tests/decide.rs`

**Interfaces:**
- Consumes: `asnb_store::runs::Ranges`, `asnb_crowdsec::OwnDecision`, `asnb_net::{v4_addresses, v6_units}`.
- Produces:
  - `diff::diff(desired: &[String], current: &[OwnDecision], refresh_before: f64) -> Diff { add: Vec<String>,
    delete: Vec<i64>, refreshed: usize, new: BTreeSet<String>, removed: BTreeSet<String> }` (D-1.4).
  - `diff::lifetimes(values: &[String], base: f64, interval: f64, env: &Env) -> Vec<(u64, Vec<String>)>`:
    - each value gets its own lifetime (D-11.6), `int(base − spread × random())`, rounded down to a whole hour when
      `spread ≥ 3600`;
    - values with equal lifetimes are grouped, in descending lifetime order, keeping the input order within a group.
  - `sanity::Caps { max_ranges: u64, max_v4: u64, max_v6_units: u64 }` (from settings, §7.6).
  - `sanity::check(desired: &Ranges, prev: &Ranges, percent: u32, caps: &Caps, rules_exist: bool, confirmed:
    Option<&Confirmed>) -> Vec<String>`, with `Confirmed { run_id: i64, ban: u64, captcha: u64, v4: u64, v6: u64 }`
    read from the confirmed run's summary (missing `v4`/`v6` = not compared).
- [ ] **Step 1: Tests** (`tests/decide.rs`):
  - `diff_and_lifetimes`:
    - the D-1.4 pin;
    - the D-1.5 pins, adapted to per-value lifetimes: `lifetimes(3 values, 7d, 2d, random 0, 0.5, 1)` lifetimes
      are `[7d, 6d12h, 6d]`, grouped in that order, and `lifetimes(5, 4d, 2d)` is one group of 4d;
    - 1000 values with default settings give more than 10 distinct lifetimes, all in (144 h, 168 h].
  - `sanity_rules`: every D-1.7 message text, plus the §9 fixes:
    - D-11.3: a confirmed run still fails the hard caps and the zero check, and a confirmed run whose address space
      drifted by more than 5 % is not accepted (`"IPv4 address space changed from … to … since the run you
      confirmed"`);
    - D-11.4: an IPv4 grows-from-0 message counts addresses (`"… grows from 0 to {n} addresses"`);
    - the zero check counts active ASN rules and CIDR block rules only (D-11.9);
    - the first run only applies the hard caps and the zero check.
- [ ] **Step 2: Implement**, with no I/O.
- [ ] **Step 3: Verify, then commit** `asnb-engine: diff, per-decision lifetimes and sanity checks`.

### Task 5: Runs: plan, apply, preview, apply the preview, adoption

**Files:**
- Create: `crates/asnb-engine/src/{engine.rs,run.rs,preview.rs}`
- Modify: `crates/asnb-crowdsec/src/{client.rs,fake.rs}` (`OwnDecision.kind: Option<DecisionType>`)
- Test: `crates/asnb-engine/tests/runs.rs`

**Interfaces:**
- Consumes: Tasks 1, 2 and 4; `asnb_crowdsec::Lapi`; store `runs::*`, `watch::*`, `settings`, `audit`.
- Produces:
  - `engine::Engine` (Clone, `Arc` inside): `Engine::new(EngineParts { db, routes, sources, lapi: LapiFactory,
    notifier, env, events, user_agent })`, where `type LapiFactory = Arc<dyn Fn(&LapiConfig) -> Result<Arc<dyn
    Lapi>, LapiError> + Send + Sync>`.
  - `start_run(kind: RunKind, user: &str, confirm: Option<i64>, from_plan: Option<i64>) -> Result<i64,
    StartError>`. It returns the run id at once and runs the work in a spawned task. `StartError::{Busy,
    NotSetUp, NotLatestBlocked, PlanOutdated}` carry the D-1.1 texts, and `PlanOutdated` says `"The configuration
    changed since this preview – start a new preview"`.
  - `is_running() -> bool`, `wait_idle()` (tests).
  - `preview() -> Result<Preview, EngineError>`, with `Preview { rev, ban: Counts, captcha: Counts, would_stop:
    Vec<String> }`.
  - `explain(ip) -> Result<CheckIp, EngineError>`, using LocalOnly gather. Its output has the shape of D-2.7
    `check_ip`, and `vpn_near` reads cached lists only.
  - `startup()` marks interrupted runs (`runs::mark_interrupted`).
- [ ] **Step 1: Tests** (`tests/runs.rs`, one `fixture()` = the test_engine fixture with FakeSources, FakeLapi and
  FakeNotifier):
  - `apply_lifecycle`:
    - The first apply gives `ok`, and the LAPI values equal the applied values.
    - A second identical apply makes no add or delete calls.
    - Removing the exemption changes both counts.
    - Moving AS2 captcha → ban puts all adds before any delete.
    - After `env.advance` into the refresh window, the apply renews without deletes.
    - A source error gives `failed`, LAPI is unchanged, and one "run failed" notification is sent.
    - The same failure again within 24 h sends no notification; success afterwards sends nothing, it only clears
      the dedup state.
    - Watch IPs work, including `::ffff:11.0.9.9` reported as written.
    - An extra own decision is reported by verify (D-11.11) and deleted on the next run.
    - An own decision of unknown type is deleted as extra (carry-forward T10).
    - Adoption: with `adopt_cscli_decisions` set and two FakeLapi decisions of origin `cscli`, the run adds the full
      state, then deletes both, logs `"Adopted 2 decisions from the Docker-socket mode"`, audits `crowdsec.adopt
      {deleted: 2}`, and clears the flag (§7.5).
    - A partial push (fake fails the second add) gives `failed`; the next apply heals.
  - `blocked_and_confirm`:
    - Deleting AS2 gives `blocked`, LAPI is unchanged, the summary has ≥ 2 reasons including "Range count", and
      there is one "run stopped" notification.
    - Confirming the latest blocked run gives `ok` with "review of run #{id}".
    - Confirming an older run gives `NotLatestBlocked`.
    - A drifted confirmation gives `blocked` with "since the run you confirmed".
    - Starting while running gives `Busy` and the first run's id is unaffected (D-11.12).
  - `plan_and_preview_without_lapi`:
    - With FakeLapi failing every call, a plan run is `ok` against the local applied state, logs `"LAPI not
      reachable – planned against the last applied state"`, and records `would_stop` in the summary when sanity
      would stop it (D-11.7). It writes nothing to LAPI.
    - The preview gives counts and `would_stop`.
    - The preview cache is reused while the inputs are unchanged. It is recomputed after a rule change, a new SSH
      session file, an `env.advance` beyond the VPN cache age, or a finished apply (D-11.8).
  - `apply_the_preview`:
    - A plan run stores its plan (`save_plan`).
    - `start_run(Apply, from_plan: Some(id))` with an unchanged `config_rev` pushes exactly the stored ranges.
    - With a changed rev it returns `PlanOutdated` (U-6.9).
    - A plan and an apply within one hour use the same VPN list (FakeSources call count; D-11.36).
  - `check_ip`: the D-10 `check_ip` assertions (`11.0.6.200` → ban, `vpn_near` NO unselected; `::ffff:10.20.30.4`
    unmapped). It agrees with the applied state and does no network calls.
- [ ] **Step 2: Implement.**
  - The pipeline is D-1.3 with these changes:
    - the run id comes from `start_run`;
    - plan runs fall back to the local state on any `LapiError` and run sanity in report-only mode;
    - lifetimes come from Task 4;
    - verify reports both missing and extra;
    - `commit_apply` also records `v4`/`v6` in the summary for D-11.3 confirmations;
    - `applied_rev = rev`, but only when no policy changed during the run (H-8.19 / D-11.31: compare `config_rev`
      at the end).
  - Every log line goes through `Events`.
  - Notifications use `Deduper` keys `run.failed` and `run.stopped` (D-11.13).
- [ ] **Step 3: Verify, then commit** `asnb-engine: runs, preview and confirmation`. Also run
  `cargo test -p asnb-crowdsec --locked` once.

### Task 6: Attackers

**Files:**
- Create: `crates/asnb-engine/src/attackers.rs`
- Modify: `crates/asnb-crowdsec/src/fake.rs` (`alerts` honours `since`, `until`, `limit`, newest first)
- Test: `crates/asnb-engine/tests/attackers.rs`

**Interfaces:**
- Consumes: Task 1 (`Lookup`, `Notifier`, `Deduper`), Task 5 `Engine`; store `attackers::*`, `rules::upsert`,
  `cache`, `asn_names`, `settings`.
- Produces:
  - `Engine::collect_attackers() -> Result<u64, EngineError>`;
  - `Engine::attackers_report(days: u32) -> Result<Report, EngineError>`;
  - `Engine::attacker_ips(asn, days)`;
  - `Engine::set_auto(mode: Option<AttackersAuto>, days: u32, user) -> Result<usize, EngineError>`;
  - `Engine::take_auto_added() -> Vec<u32>`;
  - `Engine::recommended_count()`.
  - `Report`/`Row`/`Recommendation` mirror D-6.2/D-6.3 as serde types.
- [ ] **Step 1: Tests** (`tests/attackers.rs`, one `fixture()` with the D-10 test_attackers alerts):
  - `collection_counts_only_local_detections`:
    - CAPI, manual, own, simulated and private alerts are skipped and 2 are counted;
    - the first collection asks for 168 h;
    - collecting again gives 0;
    - a new alert gives 1 with merged scenarios;
    - the later window is 2 h;
    - a missing ASN is looked up once per IP.
    - D-11.18: a later alert for the same (day, ip) fills a NULL ASN.
    - Budget exhausted → backfill on the next collection.
  - `collection_pages_and_survives_reset`:
    - 12,000 new alerts with page size 5000 are all counted (D-11.17: page with `until` = age of the oldest alert
      seen until an id ≤ the stored id or an empty page);
    - with a stored id above the newest alert id (reset), all are collected and the stored id is set to the new
      maximum.
  - `report_and_recommend`:
    - every D-10 recommendation, ordering, `recommended == 2`, `ips_of`, and the 7/30-day windows;
    - the report treats an expired rule as no rule (D-11.20).
  - `auto_rules_and_notifications`:
    - every D-10 automatic-rule assertion (off by default, recommended, captcha, not re-added after 1 day, re-added
      after 31 days, `MAX_AUTO`);
    - the "keeps attacking" notification is sent once, and only with a URL configured;
    - the auto-rule notification text is as in D-8.3.
- [ ] **Step 2: Implement** per D-6 with the D-11.17, D-11.18 and D-11.20 fixes.
- [ ] **Step 3: Verify, then commit** `asnb-engine: attackers collection, report and automatic rules`. Also run
  `cargo test -p asnb-crowdsec --locked` once.

### Task 7: Self-protection

**Files:**
- Create: `crates/asnb-engine/src/{selfprotect.rs,selfprotect/utmp.rs,selfprotect/logind.rs}`
- Test: `crates/asnb-engine/tests/selfprotect.rs`

**Interfaces:**
- Consumes: Task 1 `Env` paths, Task 2 `Session`, store `protection::*`, `rules::apply_protection`, `audit`.
- Produces:
  - `selfprotect::sessions(env: &Env) -> (Vec<Session>, String)` (status `"ok"`, `"not mounted"` or
    `"not readable: …"`);
  - `utmp::parse(bytes: &[u8]) -> Vec<Session>`;
  - `logind::parse_dir(path) -> Result<Vec<Session>, io::Error>`;
  - `Engine::protect_ip(ip, note, with_asn: Option<ProtectMode>, user) -> Result<Protected, EngineError>`, with
    `Protected { ip, asns: Vec<(u32, String)>, removed: Vec<u32>, downgraded: Vec<u32> }`;
  - `Engine::protect_overview(client_ip: Option<IpAddr>) -> Result<ProtectView, EngineError>` (D-7.2
    `GET /api/protect` shape).
- [ ] **Step 1: Tests** (`tests/selfprotect.rs`):
  - `session_sources`: every D-10 test_selfprotect parsing assertion (utmp layout 384 bytes, kinds, v6-only, missing
    or directory → not mounted, logind rules, merge and dedup order).
  - `protect_ip_is_one_transaction` (H-8.24):
    - with `ip_info` failing, nothing is saved and the error is returned;
    - with it working, the IP, the ASN protection, the rule removal or downgrade and one audit row land together;
    - `::ffff:` input is stored unmapped;
    - a non-global IP is refused for `with_asn`.
- [ ] **Step 2: Implement.** SSH sessions feed `gather` (Task 2) through `selfprotect::sessions`. Wire that call
  here, replacing any placeholder Task 2 used.
- [ ] **Step 3: Verify, then commit** `asnb-engine: SSH sessions and protect in one transaction`.

### Task 8: Scheduler and background loads

**Files:**
- Create: `crates/asnb-engine/src/{scheduler.rs,routing.rs,names.rs}`
- Test: `crates/asnb-engine/tests/scheduler.rs`

**Interfaces:**
- Consumes: Tasks 1–7; store `routes::RoutesBuilder`, `prune`, `rules::expire`, `asn_names::replace_all`;
  `asnb_sources::bgptools::{table_line, plausible}` (or the names the crate exports).
- Produces:
  - `Engine::spawn_scheduler() -> SchedulerHandle` (`stop()`, `tick_now()` for tests);
  - `Engine::refresh_routing(user: Option<&str>) -> Result<(), RefreshError>`, with `RefreshError::{Running,
    TooSoon}` for D-3.2's 409/429;
  - `Engine::next_run() -> Option<f64>`.
  - Each background load (routing, ASN names, attackers) runs in its own task and emits `Event::LoadFinished`
    (D-11.25).
- [ ] **Step 1: Tests** (`tests/scheduler.rs`, paused tokio time and the manual Env):
  - `scheduler_cadence`:
    - no run before the first manual apply;
    - due after `interval_hours` following ok or blocked, and 1 h after failed;
    - an expiring rule triggers an apply on the same tick and audits `asn.expired`;
    - auto rules trigger an apply;
    - a routing download that never finishes (fake blocks) does not delay a due run;
    - a run that needs a fresh table waits for the load in progress instead of starting a second one;
    - prune runs on the first tick and then daily;
    - attackers collection is hourly with a 15-minute retry;
    - ASN names are weekly with a retry after 1 day;
    - a failing scheduled run notifies once in 24 h (D-11.13).
  - `routing_refresh`:
    - the D-10 test_routing assertions, with lowered plausibility via `#[doc(hidden)]`;
    - lines split like Python's `splitlines()` (`\r\n`, a lone `\r`, `\x0b`, `\x0c`, `\x1c-\x1e`, `\x85`,
      ` `, ` `); this is the carry-forward from phase 2 T7;
    - plausibility counts unique prefixes (D-11.23);
    - a manual refresh while one runs gives `Running`, and within 600 s of the last try gives `TooSoon`;
    - a failure keeps the old table and stores the error;
    - `LoadFinished { Routing, ok }` is emitted.
- [ ] **Step 2: Implement** per §5.3. One run task holds the run lock; each load has its own `tokio::sync::Mutex`;
  the timer task ticks every 30 s.
- [ ] **Step 3: Verify, then commit** `asnb-engine: scheduler with separate background loads`.

### Task 9: Phase wrap-up

**Files:**
- Modify: `docs/superpowers/plans/2026-12-12-rust-rewrite.md` (phase 3 row ticked; carry-forwards for phase 4 added),
  `.github/workflows/ci.yml` (only if a release-mode test was added)

- [ ] **Step 1:** Push and confirm CI is green on PR #131, including the extended drift step.
- [ ] **Step 2:** Write the phase 4 plan (`docs/superpowers/plans/2026-12-12-rust-rewrite-phase4-web.md`) in the same
  structure, from the code as it then exists and the roadmap's carry-forward list, and commit it.

## Rulings made while writing this plan

- **D-11.36:** apply runs reuse a VPN list younger than 1 h instead of always downloading again. Plan, preview and
  apply then see the same list within one hour. The full validation still runs on every download.
- **D-11.6:** each decision gets its own lifetime, rounded to whole hours and grouped into one `add` call per
  lifetime, because LAPI takes one duration per call in our client. With the defaults this gives at most 25 groups.
- **Explain** uses `LocalOnly` inputs: the current configuration with locally available data. Policies whose data is
  not loaded yet are listed under `problems` rather than fetched (D-11.27).
- **Unknown own decision types** (phase 2 T10 carry-forward) are deleted as extra, because they carry our reason
  and source scope.
