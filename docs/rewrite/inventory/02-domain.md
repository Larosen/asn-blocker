# 02 – Domain behaviour specification (asn-blocker 0.7.15, Python, `main` @ 351af30)

Purpose: everything an engineer needs to reimplement the domain logic in Rust without reading the Python. HTTP routing,
auth/sessions and the UI are covered only where they carry domain behaviour. Line references are `file:line` in the
Python repo. "Must" = behaviour pinned by a test or a documented safety promise; "currently" = observed behaviour that
the port may choose to fix (see §11).

Conventions used below

- Times are Unix epoch seconds as floats (`time.time()`), stored as REAL. Durations in seconds unless stated.
- "settings key `x`" = row in the `settings` table, value JSON-encoded; missing key = default from §0.2.
- `clean(s, n)` = replace every char matching `[\x00-\x1f\x7f-\x9f​-‏‪-‮⁦-⁩]` with `?`,
  then if longer than `n` chars, truncate to `n` chars and append `…` (U+2026). Default `n` = 120.
- "global" = Python `ipaddress` `is_global` semantics (exact table in §3.8). The port must replicate it; Rust std has
  no stable equivalent.
- CIDR strings are always canonical (`ipaddress.ip_network(...)` string form: network address with host bits zeroed,
  IPv6 compressed lower-case). IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is "unmapped" to IPv4 in most places (noted).

---

## 0. Constants and settings

### 0.1 Constants

| Name | Value | Where | Meaning |
|---|---|---|---|
| `REASONS` | `{"ban": "asn-blocker ban", "captcha": "asn-blocker captcha"}` | engine.py:18 | CrowdSec scenario/reason per decision type; iteration order ban, then captcha everywhere |
| `MAX_V4_ADDRESSES` | 2^29 (536,870,912) | engine.py:22 | hard cap blocked IPv4 addresses (~12.5 % of IPv4) |
| `MAX_V6_48S` | 2^36 | engine.py:23 | hard cap blocked IPv6 /48 units |
| `MAX_RANGES` | 150,000 | engine.py:24 | hard cap total ranges (ban + captcha) |
| `DELETE_BATCH` | 200 | engine.py:25 | decision IDs per delete step (progress granularity) |
| `CONFIRM_TOLERANCE` | 5 (%) | engine.py:42 | allowed drift vs. reviewed blocked run |
| `BATCH` | 500 | crowdsec.py:16 | decisions per `POST /alerts` |
| `DELETE_PARALLEL` | 8 | crowdsec.py:17 | parallel `DELETE /decisions/{id}`; also HTTP pool size |
| `ALERT_LIMIT` | 5000 | crowdsec.py:18 | alerts per attackers collection |
| `MANUAL_ORIGINS` | `("cscli", "cscli-import")` | crowdsec.py:19 | origins the cleanup endpoint deletes |
| `OWN_SOURCE` | `"asn-blocker"` | crowdsec.py:49 | `alert.source.scope` of alerts this app creates |
| `NON_PUBLIC` | see §2.4 | policy.py:19 | always exempt |
| `MIN_PREFIXLEN` | `{4: 8, 6: 16}` | policy.py:24, routing.py:27 | shorter prefixes are "implausible" |
| `MAX_VPN_EXEMPT` | `{4: 2^24 addresses, 6: 2^24 /64 units}` | policy.py:28 | VPN exemption space cap |
| `RANK` | `allow 3, cap 2, ban 1, captcha 0` | store/policies.py:19 | precedence |
| routing `REFRESH` | 86,400 | routing.py:22 | table refresh cadence |
| routing `MAX_AGE` | 259,200 (3 d) | routing.py:23 | older table is not used |
| routing `MAX_BYTES` | 256 MiB | routing.py:24 | download cap |
| routing `MIN_PREFIXES` | `{4: 500,000, 6: 100,000}` | routing.py:25 | plausibility of a new table |
| routing `MIN_PEERS` | 5 | routing.py:26 | min bgp.tools `Hits` |
| sources `MAX_BYTES` | 16 MiB | sources.py:37 | default response cap (after decompression) |
| `PREFIX_TTL` | 21,600 (6 h) | sources.py:26 | RIPE prefix cache + Spamhaus cache |
| `PROVIDER_TTL` | 3,600 | sources.py:27 | VPN list cache |
| `MAX_ENTRIES` | 50,000 | sources.py:281 | VPN list entries cap |
| `MAX_HOSTNAMES` | 3,000 | sources.py:282 | hostnames per provider+country |
| attackers `MAX_LOOKUPS` | 200 | attackers.py:23 | ASN lookups per collection |
| attackers `LOOKUP_BUDGET` | 20 s | attackers.py:24 | time budget for lookups (+ backfill) |
| attackers `MIN_IPS` | 5 | attackers.py:25 | distinct attacking IPs before a recommendation |
| attackers `LARGE` | 2^22 IPv4 addresses | attackers.py:26 | "large network" → captcha |
| attackers `WINDOWS` | (7, 30, 90) days | attackers.py:27 | report windows |
| `NOTIFY_AGAIN` | 30 d | attackers.py:28 | re-notify same ASN |
| `AUTO_MODES` | ("captcha", "recommended") | attackers.py:29 | |
| `AUTO_DAYS` | (7, 30, 90) | attackers.py:30 | |
| `MAX_AUTO` | 10 | attackers.py:31 | automatic rules per collection |
| runs `KEEP` | 100 | store/runs.py:10 | runs kept |
| notify `TEST_VALID` | 1,800 s | notify.py:32 | a successful test unlocks "save" this long |
| SSE `TICK/KEEPALIVE/MAX_AGE/RECHECK` | 0.5 s / 15 s / 3600 s / 30 s | api/events.py:13-16 | |

### 0.2 Domain settings keys (defaults, db.py:222-255)

| Key | Default | Notes |
|---|---|---|
| `crowdsec_mode` | null | `"lapi"` \| `"docker"`; null = not set up (scheduler idle, apply refused) |
| `lapi_url` | `"http://crowdsec:8080"` | |
| `lapi_machine_id` | `""` | |
| `lapi_password` | `""` | never returned to the UI |
| `docker_container` | `"crowdsec"` | legacy mode only |
| `interval_hours` | 48 | API range 6..336 |
| `decision_hours` | 168 | API range 24..26,280 and must be ≥ 2 × interval (422 "Decision duration must be at least twice the interval") |
| `include_ipv6` | false | changing it bumps `config_rev` |
| `vpn_modes` | `{}` | provider id → `"exact"` \| `"net"`; missing = exact |
| `sanity_percent` | 30 | API range 5..100 |
| `notify_url` / `notify_format` / `notify_token` / `public_url` | `""` / `"ntfy"` / `""` / null | §8 |
| `config_rev` / `applied_rev` | 0 / 0 | "pending changes" = `config_rev != applied_rev` |
| `attackers_last_id` / `attackers_updated` / `attackers_error` | 0 / null / null | §6 |
| `attackers_notified` / `attackers_auto` / `attackers_auto_days` / `attackers_auto_added` | `{}` / null / 30 / `{}` | §6 |
| `routes_updated` / `routes_count` / `routes_tried` / `routes_error` | null / 0 / null / null | §3.2 |
| `asn_names_updated` | (absent → treated as 0) | §3.3 |

Every write to the policy set bumps `config_rev` by 1 in the same transaction and emits a live-update event (§9.2).

---

## 1. Run pipeline

### 1.1 Triggers

1. `POST /api/runs {"kind": "plan"|"apply", "confirm": <run id>|null}` (api/runs.py:20). Checks, in order:
   - a run is in progress → 409 "A run is already in progress";
   - `kind == apply` and `crowdsec_mode` unset → 409 "CrowdSec connection is not set up yet";
   - `confirm` given: must be the **latest apply run** (`ORDER BY id DESC LIMIT 1` over `kind='apply'`, any
     status), with `status == "blocked"`, and `kind == apply`; otherwise 409 "Only the latest stopped run can be
     confirmed". Then `confirmed = (run_id, summary_of_that_run or {})`.
   - No `force` field exists in the API (extra fields ignored; test asserts `force: true` is ignored).
   - Starts the run in a background thread and returns `{"ok": true}` immediately (no run id). If the run raises
     `Busy` (race), it is swallowed silently. For apply, audits `run.apply` with detail `{"confirmed_run": id}` or
     null.
2. The scheduler (§1.11), user `"scheduler"`, always `kind="apply"`, never `confirmed`.
3. `engine.run(..., force=True)` exists only for tests (skips the sanity check entirely).

### 1.2 Locking

- One process-wide non-blocking mutex for runs (engine.py:26, 166). Second concurrent attempt → `Busy("A run is
  already in progress")`. `is_running()` = mutex held. Plan and apply share it.
- Preview (§1.10) has its own non-blocking mutex.
- Attackers collection has its own non-blocking mutex (§6); routing refresh its own (§3.2).
- The scheduler executes runs synchronously in its own loop thread (so a long run delays the other scheduler tasks).

### 1.3 Step by step (`engine.run(kind, user, force=False, confirmed=None)`, engine.py:163-269)

0. Acquire run mutex or raise `Busy`.
1. `run_id = runs.create(kind, user)`: insert `runs(kind, status="running", triggered_by=user, started_at=now,
   phase="sources", progress=0.0)`; emit run state `{id, kind, phase: "sources", progress: 0.0}`.
2. Define `log(msg)`: `msg = clean(msg, 600)`; write to the process log at INFO with `run_id`; append row
   `run_log(run_id, seq, "HH:MM:SS msg")` (local container time, `time.strftime('%H:%M:%S')`), seq from 0; each line
   emits a live-update event.
3. `status = "failed"`, `summary = {}`, `rev = config_rev` (captured at start).
4. **Build**: `desired, exempt = policy.evaluate(log, fresh=(kind == "apply"))` (§2.4). `fresh=True` (apply) means:
   VPN lists re-downloaded, RIPEstat prefix cache bypassed (`use_cache=False`), Spamhaus cache bypassed. The local
   routing table (if fresh) is always used first regardless. Plan runs use caches.
5. `phase("plan")` (progress null). `summary = {"ban": len(desired.ban), "captcha": len(desired.captcha)}`.
6. **Backend**: `backend = crowdsec.backend()`. This only *constructs* a client; it raises only if `crowdsec_mode`
   is unset (or Docker container lookup fails). On that error: apply → re-raise (run fails); plan → `backend = None`.
   An unreachable LAPI is NOT caught here – it fails at the first `list()` call, also for plan runs.
7. `refresh_before = now + interval_hours * 3600 * 2`.
8. For `t` in (ban, captcha):
   - `current = backend.list(REASONS[t])` → `[{id, value, type, until}]` (only this app's decisions, §4.3), or if
     `backend is None`: `[{"id": None, "value": v, "until": +inf} for v in applied_values(t)]` (local applied state).
   - `add, delete, refresh = diff(desired[t], current, refresh_before)` (§1.4).
   - `removed = {current values} − desired[t]`; `new = set(add) − {current values}` (refreshes excluded).
   - `plan[t] = (add, delete)`; `summary[t_added] = len(new)`, `summary[t_removed] = len(removed)`,
     `summary[t_refreshed] = refresh`.
   - changes rows `(run_id, "+", t, v)` for `sorted(new)` then `(run_id, "-", t, v)` for `sorted(removed)` (string
     sort).
   - log `"Plan {t}: +{len(new)} new, -{len(removed)} removed, {refresh} refreshed"`.
9. Insert all change rows (`run_changes`) – for plan and apply, also when the run later stops.
10. **Watch IPs**: for each watched IP (as stored, may be IPv4-mapped): `watch[ip] = status_of(ip, desired)` (§2.7,
    uses unmapping); if hit, log `"WARNING watch IP {ip} would be affected: {ban|captcha}"`.
    `summary["watch_hits"] = [ips with a hit]` (insertion order of `watch_ips` SELECT, unspecified order).
11. If `kind == apply`:
    1. `_sanity(desired, force, confirmed[1] if confirmed else None)` (§1.7) – may raise `Blocked`.
    2. If confirmed: log `"Confirmed by {user} after review of run #{confirmed_id}"`.
    3. log `"Pushing changes to CrowdSec"`.
    4. Steps: for t in (ban, captcha): `("add", t, add[i:i+500])` chunks; then for t in (ban, captcha):
       `("delete", t, delete_ids[i:i+200])` chunks. **All adds of both types precede all deletes.**
    5. `durations = lifetimes(len(steps), decision_hours*3600, interval_hours*3600)` – one lifetime per step (delete
       steps consume one too, unused).
    6. For each step i: `phase("push", i / len(steps))`; add → `backend.add(chunk, t, REASONS[t], duration_i)`;
       delete → `backend.delete_ids(chunk)`.
    7. `phase("verify")`. For t in (ban, captcha): `active = {values of backend.list(reason)}`;
       `missing = desired[t] − active`; `extra = active − desired[t]`; `summary[t_active] = len(active)`; log
       `"  {t}: {len(active)} active"` + `", MISSING {n}"` if missing + `", EXTRA {n}"` if extra. If missing →
       raise `CrowdSecError("{n} {t} ranges missing after import")`. Extra is only logged.
    8. `runs.commit_apply(desired, exempt, watch, rev)` in ONE transaction: replace table `applied(type, value)` with
       desired; replace `exempt_index(cidr, label)` with the exempt list (§2.4 return value); for each watched IP set
       `last_status` to `ban`/`captcha`/`"clear"`; set `applied_rev = rev` (config_rev at run start).
    9. If `watch_hits`: notification "asn-blocker: watch IP affected" (§8.3).
12. `status = "ok"`; log `"Done"`.
13. Exceptions:
    - `Blocked(reasons)` → `status = "blocked"`, `summary["stopped"] = reasons` (list), log `"STOPPED: {r}"` per
      reason, then `"CrowdSec unchanged – confirm in the UI to apply anyway."`; notification "run stopped". (Only
      apply runs can be blocked.)
    - `SourceError` or `CrowdSecError` → log `"ERROR: {e}"`; apply only: notification "run failed".
    - any other exception → log `"ERROR (unexpected): {repr(e)}"`, process log with traceback; apply only:
      notification "run failed" with `"Unexpected error: {repr(e)}"`.
14. `runs.finish(run_id, status, summary)`: set status, `finished_at`, `summary` JSON, `phase=NULL`,
    `progress=NULL`; prune to newest 100 runs (delete their `run_changes`, `run_log`, `runs` rows); emit run state
    cleared. Return `run_id`. Release mutex.

Consequences that must hold:
- Any error before step 11.6 leaves CrowdSec untouched (test).
- A failure during push or verify leaves CrowdSec partially changed and the local `applied` table at the previous
  state; the next run diffs against the real LAPI state and self-heals.
- Runs record their changes even when blocked or plan.

### 1.4 Diff and renewal (`diff(desired, current, refresh_before)`, engine.py:72-92)

```
by_value = group current by value
for v in desired (in order):
    newest = max(until of by_value[v]) or None
    if newest is None:            add.append(v)                 # new range
    elif newest < refresh_before: add.append(v); refresh += 1   # renewal: new decision, old one left to expire
for v, ds in by_value: if v not in desired: delete += all ids of ds
return add, delete, refresh
```
- Renewal never deletes the old decision (it expires by itself). Only unwanted ranges are deleted, with **all**
  their decisions.
- Renewal threshold: a range is renewed when its newest decision expires within `2 × interval`.
- Test pin: `diff(["a","c"], [a@9e12 id1, a@8e12 id2, b@9e12 id3, c@100 id4], 1000)` → `(["c"], [3], 1)`.

### 1.5 Lifetimes (`lifetimes(n, base, interval, rnd=random)`, engine.py:95-99)

`spread = max(0, min(0.2 × base, base − 3 × interval))`; each of the n values = `int(base − spread × rnd())`, rnd
uniform in [0, 1). Defaults (168 h, 48 h): spread = 24 h → lifetimes in (144 h, 168 h]. Tests:
`lifetimes(3, 7d, 2d, rnd = 0, 0.5, 1)` = `[7d, int(6.5d), 6d]`; `lifetimes(5, 4d, 2d)` = all 4d (no room).
Decision duration is sent as `"{int}s"`.

There is **no scheduling jitter**; spreading is only via decision lifetimes, per 500-range batch.

### 1.6 Ban ↔ captcha moves

A range that moves type is added under the new reason first and deleted under the old reason afterwards (all adds
precede all deletes), so it is never unprotected (test `test_additions_happen_before_any_deletion`).

### 1.7 Sanity check (`_sanity(desired, force, confirmed)`, engine.py:117-156)

Only for apply runs. Exact algorithm:

1. `force` → return.
2. `new = len(ban) + len(captcha)`.
3. If `confirmed` (summary dict of the reviewed blocked run) is given:
   `changed = ["{t} ranges changed from {c:,} to {n:,} since the run you confirmed" for t in (ban, captcha)
   if |len(desired[t]) − confirmed.get(t,0)| > max(confirmed.get(t,0), 1) × 5 / 100]`.
   If `changed` is empty → **return (accept; all other checks are skipped, including hard caps)**.
4. `prev = count(applied ban) + count(applied captcha)` (local applied table, not LAPI).
5. Reasons, appended in this order:
   - `new > 150000` → `"{new:,} ranges would be pushed, more than the limit of 150,000"`
   - `v4, v6 = _space(all desired)` where v4 = Σ IPv4 addresses, v6 = Σ `max(1, num_addresses >> 80)` (/48 units).
   - `v4 > 2^29` → `"{v4:,} IPv4 addresses would be blocked ({v4/2^32:.1%} of IPv4), more than the limit of 536,870,912"`
   - `v6 > 2^36` → `"{v6:,} IPv6 /48 networks would be blocked, more than the limit of 68,719,476,736"`
   - `new == 0 and (count of unlocked ASN ban/captcha policies incl. expired ones > 0 or Spamhaus list enabled)` →
     `"Rules exist, but 0 ranges computed"`
   - if `prev > 0`: `pv4, pv6 = _space(applied values)`, `limit = sanity_percent`; for (label, before, after) in
     (("IPv4 address space", pv4, v4), ("IPv6 address space", pv6, v6)):
     - `before > 0 and |after − before| / before × 100 > limit` →
       `"Blocked {label} changes by {pct:.0f} % ({before:,} -> {after:,}), limit {limit} %"`
     - `before == 0 and after > 2^24` → `"Blocked {label} grows from 0 to {after:,} /48 networks (IPv6 newly enabled)"`
       (same text also for IPv4, see §11)
   - if `prev > 0`: `pct = |new − prev| / prev × 100 > limit` →
     `"Range count changes by {pct:.0f} % ({prev:,} -> {new:,}), limit {limit} %"`
6. If any reason: raise `Blocked(changed + reasons)` (message = reasons joined by `"; "`). A confirmed run whose
   result drifted beyond tolerance is accepted if it trips no check itself.

On the first run (`prev == 0`) only the hard caps and the zero check apply.

### 1.8 Failure / retry matrix

| Failure | Effect |
|---|---|
| Source fetch error (after 3 HTTP attempts) / implausible data / fail-closed exemption | `SourceError` → run `failed`, CrowdSec unchanged, apply → "run failed" notification |
| CrowdSec not set up (apply) / LAPI unreachable / HTTP ≥300 / missing after verify | `CrowdSecError` → `failed` (+ notification for apply) |
| Sanity | `blocked`, notification "run stopped"; scheduler retries after a full interval (and stops again) |
| Self-protection violated (final guard) | `SourceError` → `failed` |
| Restart during a run | On startup every `running` run is set `failed`, `finished_at=now`, phase/progress NULL, and a log line `"HH:MM:SS ERROR: interrupted by a restart"` appended (store/runs.py:60-66) |
| Scheduler after failure | next apply 1 h after the failed run's `started_at` (§1.11) |

No per-request retries for LAPI calls; whole-run retry only via the scheduler.

### 1.9 What a run records

- `runs` row: `id, kind (plan|apply), status (running|ok|blocked|failed), triggered_by (username | "scheduler"),
  started_at, finished_at, summary (JSON), phase (sources|plan|push|verify|NULL), progress (0..1|NULL)`.
- `summary` keys: `ban`, `captcha` (desired counts), `ban_added`, `ban_removed`, `ban_refreshed`, `captcha_added`,
  `captcha_removed`, `captcha_refreshed`, `watch_hits` (list of IP strings), apply-ok: `ban_active`,
  `captcha_active`; blocked: `stopped` (list of reason strings). Missing keys when the run failed early (e.g. `{}`
  when build failed).
- `run_log(run_id, seq, line)`, append-only, line = `"HH:MM:SS " + clean(msg, 600)`.
- `run_changes(run_id, op '+'|'-', type, value)`; API returns at most 500 per run.
- Applied state (only on successful apply): `applied`, `exempt_index`, `watch_ips.last_status`, `applied_rev`.
- Audit: `run.apply` by the API; `asn.expired` by the scheduler (§2.3.1).

Exact log line catalogue (used by tests as substrings): see §1.12.

### 1.10 Preview (`GET /api/preview`, engine.py:276-298)

- Cache key `(config_rev, routes_updated, id of last finished apply run)`; if unchanged return the cached result.
- If the preview mutex is held → `{"busy": true}`.
- Compute `policy.evaluate(no-op log, fresh=False)`; `SourceError` → `{"error": str(e)}` (not cached). Other
  exceptions propagate (500).
- Result `{"rev": config_rev, "ban": {"total", "add", "remove"}, "captcha": {...}}` where `add = |desired − applied|`,
  `remove = |applied − desired|` against the local `applied` table (never LAPI). Never writes to CrowdSec.

### 1.11 Scheduler (engine.py:360-408), one daemon thread, loop every 30 s

```
last_prune = last_attackers = 0; release = False
loop:
  try:
    release = bool(expire_rules()) or release          # §2.3.1, ASN rule expirations only
    due = next_due()
    if due and (release or due <= now) and not is_running():
        release = False; run("apply", "scheduler")      # synchronous
    if now - last_prune > 86400: db.prune(); last_prune = now           # first loop prunes
    if crowdsec_mode and now - (attackers_updated or 0) > 3600 and now - last_attackers > 900:
        last_attackers = now; attackers.collect()  (CrowdSecError/SourceError → warning log)
    if attackers.take_added(): release = True           # automatic rules → apply on the next loop
    if routing.due(): routing.refresh()  (RoutingError → warning log)   # synchronous, up to 600 s
    if now - (asn_names_updated or 0) > 7*86400:
        try refresh_asn_names()  (info log "ASN name list updated: %d entries")
        except SourceError: warning; asn_names_updated = now - 6*86400  # retry in 1 day
  except Busy: pass
  except Exception: log exception "Scheduler error"
  sleep 30
```
`next_due()`: last finished apply run (`kind='apply' AND status != 'running'`, newest id); `None` if none or
`crowdsec_mode` unset (so the scheduler never runs before the first manual apply). `wait = interval_hours × 3600` if
last status ∈ {ok, blocked}, else 3600. `due = last.started_at + wait`. Also shown as `next_run` in the overview.

`db.prune()`: delete `cache` rows older than 7 days; keep newest 20,000 audit rows (`id <= max(id) − 20000`
deleted); delete `attack_ips` with `day < date('now','-180 days')`.

### 1.12 Run log line catalogue (exact text; two leading spaces where shown)

```
Collecting exemptions
  {provider name} {CC}: {n} server IPs[ (as network)]
  WARNING {what}: ignored implausibly large prefixes {up to 5 CIDRs joined ", "}   what = "AS{n}" | "exempt AS{n}" | "protected AS{n}"
  Exempt AS{asn}: {len(raw prefixes)} prefixes
  Self-protection: {len(guard)} IPs, {n} ASNs never blocked, {m} ASNs at most captcha
Collecting ASN ranges – local routing table ({count:,} prefixes, {age_h:.0f} h old)
Collecting ASN ranges – from RIPEstat (no current local routing table)
  Spamhaus ASN-DROP: {len(list)} ASNs, {added} of them additional
  AS{asn} is protected (self-protection) – rule ignored
  AS{asn} is protected against bans – captcha instead
  AS{asn} {rule name or ASN-name-list name} -> {ban|captcha}: {n} prefixes      (not for Spamhaus-only ASNs)
  Spamhaus ASN-DROP -> {effect}: {a} ASNs, {p} prefixes
Carving out exemptions
  {n} ranges in networks protected against bans: captcha instead of ban
  ban: {b} ranges, captcha: {c} ranges, {e} exempt networks        e = len(collapse(all exempt nets))
Plan ban: +{new} new, -{removed} removed, {refreshed} refreshed
Plan captcha: …
WARNING watch IP {ip} would be affected: {ban|captcha}
Confirmed by {user} after review of run #{id}
Pushing changes to CrowdSec
  ban: {n} active[, MISSING {m}][, EXTRA {k}]
  captcha: …
Done
STOPPED: {reason}
CrowdSec unchanged – confirm in the UI to apply anyway.
ERROR: {message}
ERROR (unexpected): {repr}
ERROR: interrupted by a restart
```
Order of the per-ASN lines: protected/captcha-instead lines appear in set iteration order (unspecified), per-ASN
prefix lines in ascending ASN order. The "Collecting ASN ranges" age is `(now − routes_updated)/3600`.

---

## 2. Policy model

### 2.1 Policy record (table `policies`, store/policies.py)

`id, source, value, effect, locked (0/1), name, note, origin, created, updated, expires_at (NULL = permanent)`.

- `source ∈ {asn, cidr, ip, vpn, list}`; `effect ∈ {ban, captcha, cap, allow}` (anything else → ValueError).
- Uniqueness: one policy per `(source, value, locked, kind)` where kind = `"block"` for ban/captcha, else the effect.
  So per value: at most one block policy, one cap, one allow – separately for locked and unlocked.
- `upsert(rows)`: for each row find existing `(source, value, locked, effects-of-kind)`; if found UPDATE `effect,
  name, note, origin (default "manual"), updated=now, expires_at` (keeps id and created); else INSERT with
  `created=updated=now`. Always bumps `config_rev` (even for an empty row list).
- `delete(source, value, effects?, locked?)` bumps only if something was deleted. `set_effect` likewise.
- "Active" = `expires_at IS NULL OR expires_at > now`. Expired policies stop counting immediately, even before the
  scheduler deletes them.
- `value` normalisation: asn → decimal string; cidr → canonical network (host bits zeroed); ip → canonical address
  (for protection: IPv4-mapped unmapped); vpn → `"{provider_id}:{CC}"`; list → `"spamhaus-asndrop"`.
- `origin` values: `manual` (default, also API and import), `attackers` (automatic rules), `import` (legacy
  prototype migration).

### 2.2 Policy types

| Concept | source / effect / locked | Created by | Notes |
|---|---|---|---|
| ASN rule "Block" / "Captcha" | asn / ban\|captcha / 0 | `PUT /api/asns` (list ≤5000), import, automatic rules | optional `expires_at` (0 < x < 4102444800); name defaults to ASN-name-list name |
| Exempt ASN | asn / allow / 0 | `POST /api/exemptions {kind: asn}` | value accepts `AS13335` / `13335`, 1..2^32−1, ASCII digits only |
| Exempt network | cidr / allow / 0 | `POST /api/exemptions {kind: cidr}` | prefix must be ≥ /8 (IPv4) or ≥ /16 (IPv6), else 422 "… is too large for an exemption (at most /8)" |
| VPN exemption | vpn / allow / 0 | `PUT /api/vpn/{provider}` `{countries: [CC ≤300], mode: exact\|net}` | replaces the provider's country set; mode stored in `vpn_modes` |
| Protected IP | ip / allow / 1 | `POST /api/protect`, CLI `protect` | one locked policy per IP |
| Protected ASN "never blocked" | asn / allow / 1 | protect with `with_asn`, `asn_mode=exempt`; `PUT /api/protect/asn/{asn}` | one locked policy per ASN (switching mode deletes + re-creates) |
| Protected ASN "at most captcha" | asn / cap / 1 | protect with `with_asn`, `asn_mode=captcha` (default) | |
| Spamhaus ASN-DROP | list / ban\|captcha / 0, value `spamhaus-asndrop`, name "Spamhaus ASN-DROP" | `PUT /api/settings spamhaus_asndrop` | null deletes it |
| Watched IP | **not a policy**: table `watch_ips(ip PK, note, last_status)` | `POST /api/watch` | stored as `str(ip_address)` (mapped form kept) |
| Model-only (no API/UI) | cidr ban/captcha, ip allow unlocked, cidr allow locked, cap unlocked, locked vpn | evaluate handles them | keep for import compatibility |

### 2.3 Semantics per type

#### 2.3.1 ASN rules and expiry
- Action ban or captcha per ASN; replacing the action keeps the row (one block policy).
- `expires_at`: rule counts while `expires_at > now`. `expire_rules()` (scheduler, every 30 s): delete **all**
  policies with `expires_at <= now` (any source), bump rev; for removed ASN block rules: audit `("scheduler",
  "asn.expired", [{asn, action}])`, info log `"Rules expired: AS1, AS2"`, return their ASNs. A non-empty return sets
  the scheduler's `release` flag → apply on the same loop iteration if a schedule exists (`next_due() != None`).
- Settings-level guards on writes (`PUT /api/asns`, import):
  - ASN protected "never blocked" → 422 `"Self-protection: AS{a}, … is protected and cannot be blocked"`.
  - ban rule for ASN protected "at most captcha" → 422 `"Self-protection: AS{a} is protected against bans – use Captcha"`.
  - Own network: for ASNs **not already having a rule**, if the browser's client IP (§7.3) is global and
    `ip_info(client_ip).asns` contains one of them and `?confirm_own=1` is not given → 409 with detail
    `{"code": "own_asn", "asns": [sorted hits], "ip": client_ip, "message": "AS{first} is the network you are
    connected from ({ip}). Blocking it can lock you out of this page."}`. Lookup failure → no guard.
- Protecting an ASN (API or CLI) also rewrites existing rules (`apply_protection`): mode exempt → delete the ASN's
  block rule; mode captcha → ban→captcha (captcha rules unchanged).

#### 2.3.2 VPN exemptions
- Per provider, a set of ISO-2 country codes (validated `[A-Z]{2}`, upper-cased, deduplicated) and a mode:
  `exact` (each server IP as /32 or /128) or `net` (each server IP widened to its /24 or /64).
- A selected (provider, country) with no server IPs, or an unknown provider id, fails the run (fail closed:
  `"{name} {CC}: no server IPs found"`, `"Unknown VPN provider {id}"`).

#### 2.3.3 Protection (locked policies)
- Protected IPs are guard IPs: exempt from everything and re-checked after carving (§2.4 step 9).
- Protected ASNs "never blocked": their rules are dropped from evaluation and all their prefixes exempted. Fail
  closed: an ASN without prefixes aborts the run.
- Protected ASNs "at most captcha": all their prefixes form the "capped" set: bans inside become captchas, captchas
  stay. Fail closed likewise.
- Active SSH sessions (§7) are guard IPs too (not stored).

#### 2.3.4 Spamhaus list
- When enabled with effect E, every ASN on Spamhaus ASN-DROP that has **no explicit ASN rule** gets action E (an
  explicit rule always wins, both in evaluate and explain; test). Protected ASNs still drop / cap it.

#### 2.3.5 Watched IPs
- Checked on every run against the desired state; hits logged, recorded in `summary.watch_hits`, notified on apply,
  and `last_status` stored on successful apply (`ban` | `captcha` | `clear`).

#### 2.3.6 Automatic rules from attackers – §6.4.

### 2.4 `evaluate(log, fresh)` – desired state (policy.py:84-191)

Inputs: `include_ipv6`, `vpn_modes`, all **active** policies grouped by `(source, effect, locked)`.

1. log "Collecting exemptions". `exempt = []` of `(network, label)`.
2. **VPN**: from policies `(vpn, allow, 0)` + `(vpn, allow, 1)`, split value at the first `:` into provider/cc.
   For each provider (sorted by id): if `fresh` and provider known → `entries(fresh=True)` (re-download, full
   validation). `widen = vpn_modes[provider] == "net"`. For each cc (sorted): `ips = provider.ips(cc)` (§3.6) →
   networks (/32,/128 or /24,/64 with host bits zeroed) labelled `"VPN {name} {cc}"`; log line.
3. **VPN space cap**: collapse all `VPN …` networks; IPv4 addresses > 2^24 or IPv6 Σ`max(1, n >> 64)` > 2^24 →
   `SourceError("VPN exemptions would cover {n:,} {IPv4 addresses|IPv6 /64 networks} (limit 16,777,216) – a server
   list looks broken or manipulated; run stopped, CrowdSec unchanged")`.
4. **Exempt ASNs** `(asn, allow, 0)`, ascending: `prefixes_many(asns, use_cache=not fresh)`; empty list →
   `SourceError("Exempt AS{asn}: no prefixes")`; else `plausible()` filter → label `"Exempt AS{asn}"`. (Exempt
   prefixes are not filtered by IPv6 setting or globality.)
5. **Manual**: `(cidr, allow, 0)` + `(ip, allow, 0)` → label `"Manual"` or `"Manual: {note}"`. `(cidr, allow, 1)` →
   `"Self-protection"` / `"Self-protection: {note}"`. Unparseable values silently dropped (`parse`, strict=False).
6. `NON_PUBLIC` → label `"Non-public range"`:
   `0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24,
   192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/3, ::/8, 100::/64, 2001:db8::/32,
   fc00::/7, fe80::/10, ff00::/8`.
7. **Guard IPs** `guard_ips()` → `{canonical_ip_cidr: label}`: first locked IP allow policies (canonical: IPv4-mapped
   → IPv4; as /32 or /128) labelled `"Self-protection"`/`"Self-protection: {note}"`; then SSH sessions (§7),
   `setdefault` label `"SSH session {user}@{line}"`. Added to `exempt`.
8. **Protected / capped ASNs**: `prot = sorted (asn, allow, 1)`, `capped = sorted (asn, cap, 1) + (asn, cap, 0)`.
   `prefixes_many(prot + capped)`; any empty → `SourceError("Self-protection AS{asn}: no prefixes")`; `plausible()`
   (`"protected AS{asn}"`); capped ASNs → `capped_nets`, others → exempt label `"Self-protection AS{asn}"`. log
   Self-protection summary.
9. log "Collecting ASN ranges – …" (routing status).
10. **Rules** `{asn: {name, action}}` from `(asn, ban, 0)` + `(asn, captcha, 0)`.
11. **Spamhaus**: if the list policy exists (effect E; note: read without the active filter): `drop =
    spamhaus_asndrop(use_cache=not fresh)`; ASNs not in rules → `{name: asname, action: E, spamhaus: true}`; log.
12. Rules ∩ prot → delete rule, log "… rule ignored". Rules ∩ capped with action ban → action captcha, log.
13. `raw = {ban: [], captcha: []}`; add `(cidr, ban|captcha, 0)` networks to `raw[effect]` (not IPv6-filtered).
14. `prefixes_many(rule ASNs, use_cache=not fresh)`; per ASN ascending: parse, drop IPv6 unless `include_ipv6`,
    `plausible()` ("AS{asn}"), append to `raw[action]`; log per non-Spamhaus ASN; Spamhaus summary line. An ASN with
    no prefixes simply contributes nothing (no error).
15. log "Carving out exemptions". `ex = [all exempt networks]`:
    ```
    ban        = subtract(raw.ban, ex + capped_nets)
    downgraded = subtract(raw.ban, ex + ban)            if capped_nets else []   # = raw.ban ∩ capped − ex
    captcha    = subtract(raw.captcha + downgraded, ex + ban)                     # never captcha under a ban
    ```
    log downgraded count if any; log totals.
16. `ranges = {"ban": [str], "captcha": [str]}` (each collapsed: IPv4 ascending then IPv6 ascending).
17. **Final guard check**: for every guard IP: if `status_of(network_address, ranges)` is not None →
    `SourceError("Self-protection violated: {ip} ({label}) would be hit by {ban|captcha} – run aborted")`.
18. Return `(ranges, [(str(net), label) for every exempt entry])` (uncollapsed, duplicates possible; becomes
    `exempt_index`).

`plausible(nets, what, log)`: drop nets with prefixlen < 8 (v4) / 16 (v6), warn with the first 5.

Ban and captcha results are disjoint; nothing in `ex` is in either; the capped set never contains ban.

### 2.5 Precedence

Per address: **allow (never blocked) > cap (at most captcha) > ban > captcha**. Implicit allow: non-public ranges,
active SSH sessions, guard IPs. "cap" alone (no block covering the address) yields nothing.

### 2.6 `status_of(ip, ranges)`

Returns `"ban"` if any ban CIDR contains the IP (as written or unmapped IPv4), else `"captcha"` likewise, else None.

### 2.7 Explain and check IP

#### `policy.explain(ip)` (policy.py:214-276)
1. Parse; unmap IPv4-mapped.
2. `origin = ip_info(a)` if global else `{asns: [], prefix: ""}`; SourceError → `problems = [str(e)]`.
3. For every **active** policy p (listing order `source, value`):
   - cidr/ip: first of `[p.value]` containing a (`strict=False`).
   - asn: first CIDR of `asn_prefixes(asn)` (routing table → RIPE cache 6 h → RIPE fetch) containing a. No
     `plausible()` filter, no global filter.
   - vpn: networks from `_vpn_networks(provider, cc, mode == net)` (cached list, 1 h TTL, fetches if stale).
   - list: `drop = {asn of spamhaus_asndrop()}` (6 h cache); `ruled` = ASNs with an unlocked ban/captcha rule;
     `hit = sorted(origin.asns ∩ (drop − ruled))`; via = `"AS{hit[0]} on the list"`.
   - SourceError/ValueError → `problems.append("{source} {value}: {e}")`.
   - If via and effect ∈ {ban, captcha} and a is IPv6 and not include_ipv6 and source != cidr → no match.
   - Match = policy dict + `via`.
4. `implicit`: `"Non-public range"` if a ∈ NON_PUBLIC or not global; plus every SSH-session guard label containing a.
5. Decision: implicit or allow present → `allow`; elif ban present → `captcha` if cap present else `ban`; elif
   captcha → `captcha`; else None.
6. Winner: allow → first match after sorting by `(effect != allow, not locked)` (locked allow first; see §11 for the
   case without an allow match); ban/captcha → `max` by RANK among ban/captcha matches (first wins ties); else none.
7. `wins` flag per match; matches sorted by `(−RANK, not locked)` (stable).
8. Return `{decision, implicit, matches, problems, capped: decision == captcha and ban and cap present}`.

Invariant (test `test_evaluation_and_explanation_agree`): for typical inputs, `status_of(ip, evaluate())` equals
explain's decision with allow → None.

#### `GET /api/check/{ip}` → `engine.check_ip(ip)` (engine.py:307-328)
- Invalid IP → 422 "Not a valid IP address". `ip = unmap(ip)` (response `ip` is the IPv4 form).
- `applied = {type: [cidr]}` from the last successful apply.
- `status = status_of(ip, applied)`; `ranges = {t: [containing applied CIDRs]}` (only non-empty types).
- `exempt = sorted unique labels of exempt_index entries containing ip`, or `["Manual"]` if none but a *current*
  manual cidr exemption contains it.
- `asns = []`, `global = is_global`.
- If global: `info = ip_info(ip)` → `prefix`; for each ASN `{asn, name, rule: current action or null, class}`;
  SourceError → `lookup_error`. `vpn_near` = up to 10 `{provider, name, country, selected, mode}` for every provider
  whose **cached** list (any age; never fetched) has a server IP in the same /24 (IPv6 /64) as ip, countries sorted
  per provider, providers in registry order; `mode` default `"exact"`.
- `explain` = `policy.explain` with matches reduced to keys `id, source, value, effect, locked, name, note, origin,
  expires_at, via, wins`.

Other read-only views: `GET /api/ranges/{ban|captcha}.txt` = applied values ordered by text, one per line with
trailing `\n`. Overview `me = {ip: client_ip, status: status_of(client_ip, applied)}` if the client IP parses.

---

## 3. External data sources

### 3.1 HTTP client (sources.py:47-116)

- User-Agent: env `USER_AGENT` or `"asn-blocker (+https://github.com/larosen/asn-blocker)"`. Sent on all source
  fetches and notifications.
- Per attempt: client with per-operation timeout `min(timeout, 30)` s, redirects not followed automatically; up to 4
  hops; a redirect is followed only to `https` on the **same host**, else error `"refused redirect to
  {scheme}://{host}"`; after 4 → `"too many redirects"`. 4xx/5xx → error. Body streamed: abort if cumulative size >
  `max_bytes` (`"response larger than {MB} MB"`, measured after decompression) or wall time > `timeout`
  (`"no complete response within {timeout} s"`).
- The attempt runs in a separate thread joined for `timeout + 5` s; if still alive the connection is closed and
  `"no complete response within {timeout} s"` raised (hard deadline even against servers dripping header bytes; test
  requires < 10 s for timeout 1).
- `http_get(url, params, timeout=60, as_text=False, max_bytes=16 MiB)`: **3 attempts, no delay**, retry on any HTTP
  error or JSON/decoding ValueError; returns parsed JSON or UTF-8 text (invalid bytes replaced). Final failure →
  `SourceError("{clean(url)}: {clean(last_error)}")`.
- `download(url, path, timeout=600, max_bytes)`: single attempt, streamed to a file, errors → SourceError.

### 3.2 bgp.tools routing table (routing.py)

- URL `https://bgp.tools/table.jsonl`, `download(timeout=600, max_bytes=256 MiB)`.
- Format: one JSON object per line `{"CIDR": "5.9.0.0/16", "ASN": 24940, "Hits": 3000}`.
- Accept a line only if: valid JSON object; `CIDR` parses as a network **strictly** (host bits set → reject);
  `ASN` is a JSON integer (not bool/string) with `0 < ASN < 2^32`; prefixlen ≥ 8 (v4) / 16 (v6); network
  `is_global` (network-level semantics: rejected only if network and broadcast address lie in one private block, see
  §3.8); `Hits` (missing → treated as 5) – if it is an int and < 5, reject. Malformed lines are skipped silently.
- Counts per IP version are of accepted **lines** (duplicates counted). Plausible only if v4 ≥ 500,000 and v6 ≥
  100,000, else `RoutingError("implausible routing table ({v4:,} IPv4 and {v6:,} IPv6 prefixes)")`.
- Storage: separate SQLite file `DATA_DIR/routes.db`, table `routes(prefix TEXT, asn INTEGER, PRIMARY KEY(prefix,
  asn)) WITHOUT ROWID`, index on `asn`; `INSERT OR IGNORE`. Built as `routes.db.new` (journal off, sync off), raw
  download at `routes.jsonl.part`; chmod 0600; atomic rename over `routes.db`; both temp files always removed.
  Readers keep a per-thread read-only connection and reopen it when the file's (inode, mtime) changes.
- Settings: at start `routes_tried = now`; on success `routes_updated = now`, `routes_count = v4 + v6`,
  `routes_error = null`; on failure `routes_error = clean(error, 300)` and the old table stays in use.
- Single refresh at a time (non-blocking lock; second → `RoutingError("a refresh is already in progress")`).
- `fresh()` = `routes_updated` set and `now − routes_updated < 3 d` and `routes_count > 0` and file exists.
- `due()` = `now − (routes_updated or 0) > 86400` and `now − (routes_tried or 0) > 3600` (daily, retry hourly).
- Manual refresh `POST /api/routing/refresh`: 409 if refreshing, 429 if `routes_tried` < 600 s ago, else sets
  `routes_tried`, refreshes in background, audit `routing.refresh`.
- Queries (only when fresh, else None → RIPEstat fallback):
  - `prefixes(asn)` → sorted (string) list of prefixes.
  - `prefixes_many(asns)` → `{asn: sorted list}` (chunks of 500 parameters).
  - `lookup(ip)`: unmap; candidates = the IP's network at every prefix length from max (32/128) down to 8/16;
    select rows whose prefix is a candidate; none → `{asns: [], prefix: ""}`; else longest prefix wins, `asns` =
    sorted ASNs announcing exactly that prefix (MOAS → several).
- Status for UI: `{updated, prefixes, source: URL, error, active: fresh(), refreshing}`.

### 3.3 bgp.tools ASN names (search, names, classes)

- `https://bgp.tools/asns.csv`, `http_get(timeout=120, as_text=True)`. CSV header `asn,name,class,cc`; asn like
  `AS13335` (case-insensitive prefix removed), must be 1–10 ASCII digits and < 2^32. < 10,000 rows →
  `SourceError("bgp.tools asns.csv implausible ({n} rows)")`. Replaces table `asn_names(asn, name, class, cc)` in
  one transaction, sets `asn_names_updated`. Weekly; failed → retry after 1 day.
- `class` is bgp.tools' type (e.g. `Content`, `Eyeball`, `Carrier`, `Transit` …) used by attackers (§6.3).
- `search_asn(q, limit=25)`: digits (optional `AS`) → local `asn = n OR asn LIKE 'n%'`, exact first; if no rows and
  no local list → RIPE `as-overview` holder. Text → local `name LIKE %q%` ordered by prefix-match, length, asn; if no
  local list → RIPE `searchcomplete` (category "ASNs", value/description/label). A query that parses as an IP is
  handled by the API instead: non-global → 422; `ip_info` → one row per ASN with `via {ip, prefix}`; no ASN →
  `[{asn: null, rule: null, via: {ip, prefix: null, holder: ip_holder(ip) or ""}}]`.

### 3.4 RIPEstat (fallback; `https://stat.ripe.net/data/{endpoint}/data.json?resource=…&sourceapp=asn-blocker`)

| Use | Endpoint, resource, timeout | Parsing | Cache |
|---|---|---|---|
| prefixes of an ASN (no fresh table) | `announced-prefixes`, `AS{n}`, 60 s | `data.prefixes` must be a list (else `SourceError("AS{n}: invalid response from RIPEstat")`); unique sorted `prefix` strings | `prefixes:{asn}`, 6 h (bypassed when `use_cache=False`; always written) |
| `prefixes_many` without table | same, max 4 concurrent | | |
| ASN of an IP (no fresh table) | `network-info`, IP, 20 s | `asns` filtered to 1–10 digit ints in (0, 2^32); `prefix[:64]` | `ipinfo:{ip}`, 24 h |
| holder of unrouted IP | `whois`, IP, 20 s | `records` (list of lists of `{key, value}`); first non-empty among keys organization, orgname, org-name, descr, netname (case-insensitive), value[:200] | `holder:{ip}`, 24 h |
| name search fallback | `searchcomplete`, q, 20 s / `as-overview`, `AS{n}`, 20 s | see §3.3 | none |

Lookup order everywhere: fresh local table → cache → RIPEstat.

### 3.5 Spamhaus ASN-DROP

`https://www.spamhaus.org/drop/asndrop.json`, `http_get(timeout=60, as_text=True)`, NDJSON. Each line parsed; keep
objects whose `asn` is a JSON int (not bool) with 0 < asn < 2^32 → `{asn, name: asname or "", cc: cc or ""}`; other
lines (metadata) skipped. 0 entries or > 20,000 → `SourceError("Spamhaus ASN-DROP: implausible list ({n} entries)")`.
Cache key `spamhaus_asndrop`, 6 h (bypassed by apply runs).

### 3.6 VPN provider lists

Common (`Provider`, sources.py:285-336):
- `entries(fresh=False)`: cache key `vpn:{id}`, TTL 1 h unless `fresh`. `fetch()` returns `[(cc, country_name,
  ip_or_hostname)]`; rows with empty cc or value dropped; each stored as `[clean(cc, 2).upper(), clean(name, 60),
  clean(value, 255)]`. Parse errors (missing keys/wrong types) → `SourceError("{name}: unexpected server list format
  ({ExceptionType})")`; empty → `"{name}: empty server list"`; > 50,000 → `"{name}: implausible server list ({n}
  entries)"`. Cache written only on success.
- `countries()`: aggregate by cc → `{code, name (first seen), servers (count), continent (from continents.json,
  ISO2 → EU/AS/NA/SA/AF/OC/AN, "" if unknown)}`, sorted by name.
- `ips(code)`: values of that cc → global IPs (`str(ip_address)`), plus, **only for providers with
  `host_suffix`**: lower-cased non-IP values matching `[a-z0-9.-]{1,253}` and ending with the suffix. > 3,000
  hostnames → `SourceError("{name} {code}: implausible number of hostnames ({n})")`. Resolve with 16 parallel
  workers, overall 120 s (`"… DNS resolution took longer than 120 s"`); each host → its getaddrinfo addresses, first
  64, global only; resolution failure → no addresses. Hostnames present but zero IPs in total →
  `SourceError("{name} {code}: DNS resolution failed for {n} hostnames (e.g. {first}) – does the container have DNS?")`.
  Returns lexicographically sorted strings.
- `_cc(*names)` (free-text country → ISO2): for each candidate name: take first 80 chars, remove `\s*\([^)]{0,40}\)`,
  trim, lower-case, split on whitespace, first 5 words; try the longest word-prefix first against
  `country_names.json["codes"]` (lower-case name → ISO2, 276 entries). First hit wins; else "". Must be fast on
  hostile input (test). `COUNTRY_NAMES` = ISO2 → English name (250 entries).

Registry (order matters for `vpn_near` and UI):

| id | Name | Source URL (GET) | Parsing → (cc, country name, value) |
|---|---|---|---|
| nordvpn | NordVPN (exit_asn 207137) | `https://api.nordvpn.com/v1/servers?limit=20000&fields[servers.station]=&fields[servers.ips.ip.ip]=&fields[servers.locations.country.code]=&fields[servers.locations.country.name]=` timeout 180 | per server: `loc = locations[0].country`; values `station` and every `ips[].ip.ip` |
| mullvad | Mullvad | `https://api.mullvad.net/www/relays/all/` | list; `country_code`, `country_name`, values `ipv4_addr_in`, `ipv6_addr_in` |
| surfshark | Surfshark, host_suffix `.surfshark.com` | `https://api.surfshark.com/v4/server/clusters/generic` | list; `countryCode`, `country`, `connectionName` (hostname) |
| ivpn | IVPN | `https://api.ivpn.net/v5/servers.json` | for proto in `wireguard`, `openvpn`: groups `country_code`, `country`, `hosts[].host` |
| pia | Private Internet Access | `https://serverlist.piaservers.net/vpninfo/servers/v6` (text; JSON is the first line, rest is a signature) | `regions[]`: `country`, region `name` (used as country name), every `servers.{group}[].ip` |
| airvpn | AirVPN | `https://airvpn.org/api/status/` | `servers[]`: `country_code`, `country_name`, every key starting with `ip_v4_in` or `ip_v6_in` with a truthy value |
| protonvpn | Proton VPN | `https://raw.githubusercontent.com/tn3w/ProtonVPN-IPs/master/protonvpn_logicals.json` | `LogicalServers[]`: `ExitCountry` (upper), name from COUNTRY_NAMES, `Servers[].ExitIP` |
| windscribe | Windscribe | `https://assets.windscribe.com/serverlist/mob-v2/1/0` | `data[]`: `country_code` upper, name from COUNTRY_NAMES (else cc), `groups[].nodes[]` values `ip`, `ip2`, `ip3` |
| ipvanish | IPVanish, host_suffix `.ipvanish.com` | zip `https://configs.ipvanish.com/openvpn/v2.6.0-0/configs.zip` (single attempt, 120 s, 16 MiB; only the central directory is read; End-Of-Central-Directory `PK\x05\x06` must exist and its entry count (bytes +10..+12 LE) ≤ 20,000) | file names matching `ipvanish-([A-Z]{2})-.*-([a-z0-9]+-[a-z]\d+)\.ovpn$` → (cc, COUNTRY_NAMES or cc, `{group2}.ipvanish.com`). If no match or any SourceError → warning log and **fallback to gluetun file `ipvanish`**; `source` attribute records `"configs.ipvanish.com"` or `"gluetun fallback"` |
| privado | PrivadoVPN | `https://privadovpn.com/apps/servers_export.json` | `servers[]`: `_cc(country)`, COUNTRY_NAMES, `ip` |
| ovpn | OVPN | `https://www.ovpn.com/v2/api/client/entry` | `datacenters[]`: `country` upper, `country_name`, `servers[].ip` |
| purevpn, expressvpn, cyberghost, torguard, privatevpn, vyprvpn, fastestvpn, vpnunlimited, vpnsecure | PureVPN, ExpressVPN, CyberGhost, TorGuard, PrivateVPN, VyprVPN, FastestVPN, VPN Unlimited, VPNSecure | gluetun: `https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/{file}.json`, file = id except `vpn unlimited` (space → `%20`) | `servers[]`: `name = country or region or ""`; `cc = _cc(name, "{name} {city}")`; name = COUNTRY_NAMES[cc] or name; values `ips[]` |

Each provider also has a UI `note` string (sources.py) and default timeout 60 s unless stated.

### 3.7 Cache table summary (`cache(key, value JSON, fetched_at)`; pruned after 7 days)

| key | TTL on read | writer |
|---|---|---|
| `prefixes:{asn}` | 6 h (UI stats read up to 7 d) | RIPE announced-prefixes |
| `ipinfo:{ip}` | 24 h | RIPE network-info |
| `holder:{ip}` | 24 h | RIPE whois |
| `spamhaus_asndrop` | 6 h | Spamhaus |
| `vpn:{provider}` | 1 h (check-IP neighbour scan: unlimited) | provider fetch |
| `asnsize:{asn}` | 7 d | attackers size fetch (§6.2) |

### 3.8 "Global" semantics to replicate (Python 3.13; Docker image runs 3.15)

Address `is_global`:
- IPv4: false if in `100.64.0.0/10`, or in any of `0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16,
  172.16.0.0/12, 192.0.0.0/24, 192.0.0.170/31, 192.0.2.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24,
  203.0.113.0/24, 240.0.0.0/4, 255.255.255.255/32` except `192.0.0.9/32` and `192.0.0.10/32`. Multicast
  `224.0.0.0/4` **is** global by this definition.
- IPv6: IPv4-mapped → result of the IPv4 address. Otherwise false if in `::1/128, ::/128, ::ffff:0:0/96,
  64:ff9b:1::/48, 100::/64, 2001::/23, 2001:db8::/32, 2002::/16, 3fff::/20, fc00::/7, fe80::/10` except
  `2001:1::1/128, 2001:1::2/128, 2001:3::/32, 2001:4:112::/48, 2001:20::/28, 2001:30::/28`. `ff02::1` is global.

Network `is_global` (routing table filter): private iff network address AND broadcast address both lie in the same
private block and neither lies in an exception; IPv4 additionally non-global iff both ends in `100.64.0.0/10`. So
`0.0.0.0/0` counts as global (dropped there only by the /8 minimum).

---

## 4. CrowdSec LAPI client (crowdsec.py)

### 4.1 Connection and auth
- `base = lapi_url.rstrip("/") + "/v1"`. One HTTP client per `backend()` call (i.e. per run / per collection),
  timeout 120 s, no redirects, pool of 8 connections.
- Login: `POST {base}/watchers/login` JSON `{"machine_id": …, "password": …, "scenarios": []}`.
  - transport error → `CrowdSecError("LAPI not reachable ({base}): {ExceptionType}")`
  - status != 200 → `CrowdSecError("LAPI login failed (HTTP {code}) – check machine ID and password")` (body never
    reflected)
  - no `token` in JSON → `CrowdSecError("LAPI login answered without a token – is this really a CrowdSec LAPI?")`
  - token assumed valid for 3000 s (the response's `expire` is ignored); re-login before any request once
    `now ≥ exp − 60`. Login is serialised by a mutex (parallel deletes share one login). No re-login on a 401.
- Request: header `Authorization: Bearer {token}`; transport error → `CrowdSecError("LAPI not reachable:
  {ExceptionType}")`; status ≥ 300 → `CrowdSecError("LAPI {METHOD} {path} -> HTTP {code}[: {json.message[:200]}]")`;
  empty body → None; invalid JSON → `CrowdSecError("LAPI {METHOD} {path}: invalid JSON response")`.
- `test()` (settings save): drop token, login, `GET /alerts?limit=1`, returns `"Connected"`.

### 4.2 Writing decisions – `add(values, type, reason, duration_s)`
Per chunk of ≤ 500 values: `POST {base}/alerts` with a JSON **array of one alert**:
```json
{"scenario": "asn-blocker ban", "scenario_hash": "", "scenario_version": "",
 "message": "asn-blocker ban: 500 ranges", "events": [], "events_count": 500,
 "capacity": 0, "leakspeed": "0", "simulated": false,
 "start_at": "2026-12-12T10:00:00Z", "stop_at": "…same…", "created_at": "…same…",
 "source": {"scope": "asn-blocker", "value": "asn-blocker ban"},
 "decisions": [{"duration": "604800s", "origin": "cscli-import", "scenario": "asn-blocker ban",
                "scope": "Range", "type": "ban", "value": "11.0.0.0/16"}, …]}
```
Timestamps UTC `%Y-%m-%dT%H:%M:%SZ`. Response ignored. IPv6 ranges use the same `scope: "Range"`.

### 4.3 Listing own decisions – `list(reason)`
`GET {base}/alerts?scenario={reason}&has_active_decision=true&limit=0` (upstream: `limit=0` = all; `scenario`
matches the alert scenario or any decision's scenario exactly; `has_active_decision=true` = any decision with
until ≥ now). Client-side filter: for every alert whose `source.scope == "asn-blocker"`, every decision with
`decision.scenario == reason` and `go_duration(decision.duration) > 0` →
`{id, value, type, until: now + remaining}`. A missing `id`/`value`/`type` raises an unexpected error.
`go_duration(s)`: sum of all matches of `(-?[0-9]{1,12}(?:\.[0-9]{1,9})?)(h|ms|m|s|us|µs|ns)` in the first 64 chars
(h=3600, m=60, s=1, ms=1e-3, us/µs=1e-6, ns=1e-9); `"167h59m58.5s"` → 604,798.5; `"-1s"` → −1 (expired).

Own decisions are identified by alert `source.scope`, not by origin (origin `cscli-import` is shared with real
cscli imports).

### 4.4 Deleting – `delete_ids(ids)`
`DELETE {base}/decisions/{id}` one per ID, 8 in parallel; first error propagates. Only IDs returned by `list()` are
ever deleted (only this app's decisions).

### 4.5 Alerts for the attackers feature – `alerts(since_hours=168, limit=5000)`
`GET {base}/alerts?since={h}h&include_capi=false&limit=5000` → list (null → []). Upstream order: newest first.

### 4.6 Cleanup endpoint (decisions of other tools)
`POST /api/crowdsec/cleanup {"reason": 3..200 chars}`:
- `reason.strip().casefold()` equal to a casefolded own reason → 422 "Decisions owned by asn-blocker are managed
  through runs".
- `delete_scenario(reason)`: for origin in (`cscli`, `cscli-import`): `DELETE {base}/decisions?scenario={reason}&origin={origin}`
  (upstream: exact scenario and origin match) → sum of `nbDeleted` (int). CrowdSecError → 502. Audit
  `crowdsec.cleanup {reason, deleted}`. Response `{"deleted": n}`.

### 4.7 Saving the connection (`PUT /api/crowdsec`)
`{mode: lapi|docker, lapi_url (pattern ^https?://(host|[ipv6])(:port)?/?$), machine_id ≤128, password ≤512 (empty =
keep), container}`. Stored password reused only if URL and machine ID are unchanged, else 422 "Enter the machine
password (required when URL or machine ID change)". LAPI URL host must not resolve to link-local/multicast/
unspecified (same check as notifications, §8.4; unresolvable passes) → 422. Connection test must succeed (error →
422 with the CrowdSecError text). Then all fields stored; audit `crowdsec.put`.

### 4.8 Legacy Docker-socket mode (to be dropped)
`docker exec` into the CrowdSec container: list via `cscli decisions list --scenario R -l 0 -o json` (own = decision
origin `cscli-import`), add via a temp file copied to `/tmp` + `cscli decisions import -i … --format values --scope
range --type T --duration Ns -R R --batch 500`, delete via `cscli decisions delete --id N`, alerts via `cscli alerts
list --since Nh -l L -o json`, cleanup via `cscli decisions delete --scenario R --origin O`. Migration note:
decisions created in Docker mode are not recognised as own by LAPI mode (their alert source scope is not
`asn-blocker`); they would only expire.

---

## 5. Network set math (netset.py)

- `parse(values)`: each value stripped, parsed as network with `strict=False` (host bits zeroed: `"5.9.1.1/16"` →
  `5.9.0.0/16`; a bare IP → /32 or /128); invalid entries silently dropped.
- `collapse(nets)`: merge/aggregate per version (Python `collapse_addresses`: minimal CIDR cover of the union),
  return IPv4 sorted ascending, then IPv6 sorted ascending.
- `subtract(source, exempt)`: per IP version: convert both to sorted merged integer intervals `[start, end]`
  (adjacent or overlapping merged: next.start ≤ prev.end + 1); one linear sweep: for each source interval walk the
  exempt intervals overlapping it, emit the gaps; convert every gap back to minimal CIDRs (`summarize_address_range`)
  and `collapse` the result. Complexity O(n + m) after sorting. Must handle: hole in the middle, full cover → empty,
  disjoint → unchanged, exemption starting before the source, many exemptions, mixed versions.
- `unmap(ip)`: IPv4-mapped IPv6 → IPv4 address.
- `contains(cidrs, ip)`: the CIDRs (each parsed strictly) that contain the address as written **or** its unmapped
  form. (`::ffff:1.2.3.4` matches `1.2.3.0/24` and `::ffff:0:0/96`; plain `1.2.3.4` does not match `::ffff:0:0/96`.)
- No size limits in netset itself; limits live in the callers (plausible, sanity, VPN cap).

---

## 6. Attackers

### 6.1 Collection (`attackers.collect(backend=None)`, attackers.py:56-120)
Source: CrowdSec alerts via LAPI (§4.5). Trigger: scheduler (hourly, ≥ 15 min apart after failures) or
`POST /api/attackers/refresh` (global 30 s throttle → 429 "Updated a moment ago – please wait a few seconds";
CrowdSecError → 502; returns `{"ok": true, "new_alerts": n}`).

1. Non-blocking lock; if held return 0.
2. `last_id = attackers_last_id or 0`; `hours = 168` if never collected else `clamp(int((now − attackers_updated)/3600) + 2, 2, 168)`.
3. `alerts = backend.alerts(hours)`; CrowdSecError → store `attackers_error = str(e)` and re-raise.
4. `deadline = monotonic + 20 s`. For each alert (non-list response → none):
   - `aid = int(id or 0)` (unparseable → skip). `newest = max(newest, aid)` **before** filtering.
   - skip if `aid <= last_id`, `simulated` truthy, `source.scope.lower() != "ip"`, or `scenario` not fully matching
     `[A-Za-z0-9_.-]{1,64}/[A-Za-z0-9_.-]{1,128}` (excludes CAPI "update : +15000/-0 IPs", manual "manual 'ban' from
     'localhost'", and this app's own alerts).
   - `ip = source.value or source.ip`, parsed, unmapped, must be global, else skip.
   - `asn = source.as_number` if 1–10 digits and 0 < n < 2^32 else None; `name = clean(source.as_name, 120)`.
   - asn None → lookup `ip_info(ip).asns[0]` if this IP not yet looked up, < 200 lookups so far and before deadline;
     SourceError → None (memoised per IP).
   - `day, ts` = UTC date (`YYYY-MM-DD`) and epoch of `start_at` or `created_at` (ISO 8601, `Z` allowed; naive →
     UTC; unparseable → now).
   - aggregate per `(day, ip)`: `asn`/`name` from the **first** alert of that key, `alerts += 1`, scenario set,
     `last = max(ts)`; `counted += 1`.
5. One transaction: per key upsert `attack_ips(day, ip, asn, as_name, alerts, scenarios JSON, last_seen)`:
   on conflict `alerts += new`, `scenarios = sorted(old ∪ new)[:20]`, `last_seen = max`, `asn = coalesce(new, old)`,
   `as_name = new if non-empty else old`. Then `attackers_last_id = newest`, `attackers_updated = now`,
   `attackers_error = null`.
6. `_backfill(deadline)`: up to 200 distinct IPs with `asn IS NULL`, while before the (same) deadline: `ip_info` →
   set asn on all NULL rows of that IP.
7. `_fetch_sizes(limit=30)`: ASNs with ≥ 2 distinct IPs in the last 30 days (top 30 by IPs) lacking an `asnsize:{asn}`
   cache entry (7 d): `asn_prefixes(asn)` → collapsed IPv4 address total → cache. Errors skipped.
8. `auto_rules()` (§6.4), then `_notify_new()` (§6.5). Info log `"Attackers: {n} new alerts from {m} IPs"` if any.
   Return `counted`.

Retention: `attack_ips` rows older than 180 days pruned daily (§1.11). Table PK `(day, ip)`, index `(asn, day)`.

### 6.2 Report (`report(days=7, limit=100)`, `GET /api/attackers?days=`)
- `days ∉ {7, 30, 90}` → 7. Window `day >= date('now', '-{days-1} days')` (UTC dates).
- Per ASN (asn not null): `ips = count(distinct ip)`, `alerts = sum`, `last_seen = max`, `first_day = min(day)`,
  `as_name = max(as_name)`; ordered by ips desc, alerts desc; limit 100.
- Scenario top 3 per ASN: count of (day, ip) rows naming each scenario → `[{name, n}]`.
- Enrichment: `name` = asn_names name or the alert's as_name; `class`, `cc` from asn_names (or "");
  `size = asnsize cache or null`; `rule` = current action (ban/captcha) of an unlocked ASN rule (expiry ignored);
  `protected` = ASN is locked-allow protected or an unlocked exempt ASN; `capped` = ASN locked-cap protected.
- Response `{days, rows, history_since: min(day) overall, updated, error, recommended: number of rows with kind
  recommend}` + API adds `auto: {mode, days}`.
- `GET /api/attackers/{asn}?days=` → per IP `{ip, alerts (sum), last_seen, scenarios (sorted union, first 5)}`,
  ordered by alerts desc, limit 500.
- `recommended_count()` (overview) cached by `(attackers_updated, config_rev, UTC date)`.

### 6.3 Recommendation (`_recommend(row, days)`)
`top` = text after the last `/` of the most common scenario; `why = "{ips} attacking IPs in {days} days" +
(", mostly {top}" if top)`. First match wins:
1. has rule → `{kind: "active", action: rule, reason: "Already a rule"}`
2. protected → `{kind: "protected", reason: "Protected or exempted – never blocked"}`
3. `"eyeball"` in lower(class) → `{kind: "watch", reason: "Consumer network – blocking it would hit real visitors; " + why}`
4. `ips < 5` → `{kind: "watch", reason: why}`
5. capped → `{kind: "recommend", action: "captcha", reason: why + "; protected against bans – at most captcha"}`
6. `size >= 2^22` → recommend captcha, `why + "; large network with legitimate services"`
7. `"carrier"` or `"transit"` in lower(class) → recommend captcha, `why + "; transit network"`
8. else → `{kind: "recommend", action: "ban", reason: why}`

### 6.4 Automatic rules (`auto_rules(now)`)
- Settings: `attackers_auto ∈ {null, "captcha", "recommended"}`, `attackers_auto_days ∈ {7, 30, 90}` (default 30).
  `PUT /api/attackers/auto {mode, days}` (invalid → 422) saves both, audits, then immediately runs `auto_rules()` and
  returns `{"ok": true, "added": n}`.
- Off → return []. `life = days × 86400`. `done = {asn: t in attackers_auto_added if now − t < life}`.
- Candidates: rows of `report(7)` (always the 7-day window) with kind `recommend`, ASN not in `done`, first 10.
- None → store pruned `done`, return [].
- Else in one transaction: upsert ASN rules `{asn, name, origin "attackers", expires_at: now + life, action:
  "captcha" if mode captcha else recommended action, note: "automatic: " + reason}`; `attackers_auto_added |= {asn: now}`;
  `attackers_notified |= {asn: now}`. Audit `("automatic", "attackers.auto", [{asn, action, expires_at}])`; info
  log per rule; notification (§8.3); append to the in-memory `added` list → scheduler applies at once (§1.11).
- A removed automatic rule is not re-added while `now − added_at < life`; after that (or after natural expiry) it is
  re-added if still recommended. API guards (own network, protection) are not applied (protection is respected by
  the recommendation logic).

### 6.5 "Keeps attacking" notification (`_notify_new`)
Only if `notify_url` set (otherwise returns without touching `attackers_notified`). `seen` = notified within 30 d.
New = `report(7)` recommend rows not in seen. If any: one notification (§8.3) for up to 10 lines + "… and N more";
record them in seen. Store pruned seen.

---

## 7. Self-protection

### 7.1 SSH session detection (`selfprotect.ssh_sessions(path, sessions_dir)`)
Sources (read on every evaluate / explain / protect view – not cached):
- **utmp** at env `HOST_UTMP` (default `/host/utmp`), only if it is a regular file (Docker creates an empty
  directory when the host has none → "not mounted"). Records of 384 bytes, glibc x86_64/aarch64 layout
  `<h xx i 32s 4s 32s 256s h h i i i 4i 20x>`: `ut_type` i16 (+2 pad), pid i32, line[32], id[4], user[32],
  host[256], exit (2×i16), session i32, tv_sec i32, tv_usec i32, addr_v6 16 bytes, 20 unused. Trailing partial
  record ignored. Keep only `ut_type == 7` (USER_PROCESS). The IP comes **only from `ut_addr_v6`** (never `ut_host`,
  which local tools can forge): if bytes 4..16 not all zero → IPv6 from the 16 bytes (network order as stored),
  IPv4-mapped → IPv4; elif first 4 bytes non-zero → IPv4 from those bytes; else none. Non-global → skip.
  Session `{ip, user, line, since: tv_sec}`; strings = bytes up to first NUL, UTF-8 with replacement.
- **systemd-logind** at env `HOST_SESSIONS` (default `/host/sessions`, mount of `/run/systemd/sessions`) if it is a
  directory: files in lexicographic name order, skip non-files and `*.ref`; parse `KEY=VALUE` lines (split at first
  `=`; lines without `=` ignored); unreadable file → skip. `REMOTE_HOST` stripped of `[ ]`, must parse as an IP
  (hostnames ignored), unmapped, global; skip if `STATE == closing`. `since = REALTIME // 1e6` if REALTIME is 1–20
  digits else 0; `line = TTY or "session {filename}"`; `user = USER or ""`. (REMOTE/SERVICE are not checked.)
- Merge utmp first then logind, deduplicated by `(ip, line)`.
- Status: `"ok"` if at least one source was read; else `"not readable: utmp: …; logind: …"` if errors; else
  `"not mounted"`.

### 7.2 How it prevents self-blocking
- Guard IPs = locked IP protections + current SSH session IPs, exempted as /32//128 and re-verified after carving:
  a hit aborts the run (`"Self-protection violated: …"`), CrowdSec unchanged (test simulates a broken subtract).
- Protected ASNs (never blocked / at most captcha) – §2.3.3; rules for them are refused / downgraded on write.
- `protect_ip(ip, note, with_asn=False, asn_mode="captcha")`: canonical IP (unmapped); store locked IP (replacing an
  existing locked policy for it); if `with_asn` and global: `ip_info` → for each ASN store locked protection
  `"{note} ({ip})"` in the mode; return ASNs (IP is saved even if the ASN lookup then fails). API
  `POST /api/protect {ip, with_asn=false, asn_mode="captcha", note ≤200 (default "by {user}")}` then applies
  `apply_protection(asns, mode)`; invalid IP → 422; SourceError → 502.
- `GET /api/protect` → `{utmp: status, sessions: [{ip, user, line, since, status: status_of(ip, applied), asns:
  [{asn, name, protected: mode|null}]}], protected: [{kind, value, note, created, mode, name?}], client_ip: global
  client IP or null}`.
- CLI `protect [IP] [--asn | --asn-exempt]`: IP from argument, else first token of `SSH_CLIENT` or
  `SSH_CONNECTION`; none → usage, exit 1; non-global → refuse; note `"SSH (CLI)"`; `--asn` → captcha mode,
  `--asn-exempt` → exempt; prints `"Protected: {ip}, AS{n} {name} (never blocked|at most captcha)"`, `"Removed
  block rules: …"` / `"Block rules changed to captcha: …"`, and "Takes effect on the next run – click 'Apply' in the
  web UI." (no run is triggered). `protect --list` prints sessions and protections.

### 7.3 Own-IP detection (browser)
`client_ip(request)`: the TCP peer, unless the peer is a trusted proxy; then the right-most `X-Forwarded-For` entry
that is not a trusted proxy; if every hop is trusted → the peer. Used for: overview `me` status (UI warns + offers
"exempt"), `GET /api/protect` `client_ip`, and the own-ASN confirmation on rule writes (§2.3.1). There is no
automatic exemption of the browser's IP.

---

## 8. Notifications (notify.py)

### 8.1 Configuration
`notify_url` (empty = off; `^https?://\S+`, ≤500), `notify_format ∈ {ntfy, gotify, webhook}` (default ntfy),
`notify_token` (≤256, printable ASCII `\x21-\x7e`; never returned), `public_url` (`^https?://(host|[v6])(:port)?$`,
≤200; base for links).
- Shown URL is masked: `"{scheme}://{host}{:port if explicit}/***"`. Submitting the masked string means "keep the
  stored URL". Token field null = keep stored token **only if** the URL has the same (scheme, lower-case host
  without trailing dot, port with defaults 80/443) as the stored one, else no token; `""` = remove.
  `public_url` null = keep stored.
- `POST /api/notify/test` (global limit 10 per rolling 60 s → 429 "Too many test notifications, please wait a
  minute"): resolve values as above; empty URL → 422 "Enter a notification URL first"; send title
  `"asn-blocker: test"`, message `"Notifications are working. Tap to open asn-blocker."`, level info, errors raised
  → 502 with the error text. On success remember `sha256("\n".join(url, format, token, public_url))` for 1800 s.
- `PUT /api/notify`: non-empty URL requires a remembered successful test with exactly these resolved values, else
  409 "Send a successful test notification with these settings first – nothing was saved". Saves url, format, token
  (forced "" when URL empty), public_url. Audit with masked URL and `token_set`. Switching off needs no test.

### 8.2 Sending (`send(title, message, level="error", run_id=None, raise_errors=False, cfg=None, page="overview")`)
- No URL → nothing. Level map: error → (ntfy priority `high`, tag `rotating_light`, Gotify 8); warning → (`high`,
  `warning`, 6); info → (`default`, `white_check_mark`, 4); unknown → error.
- Link: none without `public_url`; `"{public_url}/#/runs/{run_id}"` if run_id else `"{public_url}/#/{page}"`.
- Headers always include the User-Agent. POST, timeout 15 s, no redirects:
  - **ntfy**: body = message bytes (UTF-8); headers `Title: {title}`, `Priority`, `Tags: "{tag},shield"`,
    `Click: link` (if), `Authorization: Bearer {token}` (if).
  - **gotify**: JSON `{"title", "message", "priority": n}` + `"extras": {"client::notification": {"click": {"url":
    link}}}` if link; header `X-Gotify-Key: {token}` (if).
  - **webhook**: JSON `{"title", "message", "level", "source": "asn-blocker", "url": link|null}`; `Authorization:
    Bearer {token}` (if).
- Status ≥ 300 → `NotifyError("{format} server answered HTTP {code}")` + `" – check the access token and the
  topic's permissions"` for 401/403. Transport → `"{format} server not reachable: {ExceptionType}"`. Anything else →
  `"notification failed: {ExceptionType}"`. All logged as warnings; raised only with `raise_errors`. A notification
  never breaks a run. No retries.

### 8.3 Triggers (exact titles/messages)

| When | Title | Message | Level | Link |
|---|---|---|---|---|
| Apply stopped by sanity | `asn-blocker: run stopped` | `"{reasons joined '; '}. CrowdSec is unchanged – review and confirm the run."` | warning | run |
| Apply failed (source/CrowdSec error) | `asn-blocker: run failed` | `"{error}. The active decisions stay until they expire."` | error | run |
| Apply failed (unexpected) | `asn-blocker: run failed` | `"Unexpected error: {repr}"` | error | run |
| Apply ok with watch hits | `asn-blocker: watch IP affected` | `"Affected by the current rules: {ip} ({type}), …"` | warning | run |
| Networks newly recommended | `asn-blocker: {n} network[s] keep attacking` | lines `"AS{asn} {name or ?}: {ips} attacking IPs – {block|captcha}"` (≤10) + `"\n… and {k} more"` + `"\nReview them under Attackers."` | warning | page `attackers` |
| Automatic rules added | `asn-blocker: {n} attacking network[s] added automatically` | lines `"AS{asn} {name or ?} – {block|captcha}"` + `"\nThe rules expire after {days} days. Removing one under ASNs keeps it off for that long."` | warning | page `asns` |
| Test | `asn-blocker: test` | `Notifications are working. Tap to open asn-blocker.` | info | overview |

Plan runs never notify. Plural `s` only when n > 1.

### 8.4 Target safety (SSRF / DNS rebinding)
- Resolve the host once (getaddrinfo, scope id stripped); if **any** address is link-local (incl. IPv4-mapped
  link-local), multicast or unspecified → `NotifyError("{host} resolves to {ip}, which is not allowed as a
  notification target")`; unresolvable/empty → `"{host} cannot be resolved"`. Connect to the **first** address
  (URL host replaced by the IP), with `Host` = original `host[:port]` (no userinfo) and TLS SNI/verification against
  the original host name. Private/internal targets (e.g. `http://ntfy:80`, `127.0.0.1`) are allowed.
- `check_target(url)` (LAPI URL save): same address check, unresolvable passes.

---

## 9. Suggestions, live updates, logging, audit

### 9.1 Suggestions (`GET /api/asns/suggestions`)
Static lists (suggestions.py); response `{"spamhaus": current list effect|null, "lists": [{id, title, description,
warning, action, asns: [{asn, name: ASN-list name or label, note: label, present: has a rule, protected: locked
protection of any mode}]}]}`. Lists:
- `cloud` "Large cloud platforms", action captcha: 16509, 14618 (Amazon AWS), 8075 (Microsoft Azure), 396982,
  19527 (Google Cloud), 31898 (Oracle Cloud), 45102 (Alibaba Cloud), 45090 (Tencent Cloud), 132203 (Tencent), 36351
  (IBM Cloud), 136907 (Huawei Cloud).
- `vps` "VPS and dedicated server hosting", action ban: 14061 DigitalOcean, 20473 Vultr, 63949 Akamai Connected Cloud
  (Linode), 16276 OVHcloud, 24940 Hetzner, 51167 Contabo, 40021 Contabo US, 12876 Scaleway, 47583 Hostinger, 36352
  HostPapa (ColoCrossing), 19318 InterServer, 36007 Kamatera, 60781 Leaseweb NL, 16265 Leaseweb, 62240 Clouvider,
  29802 HIVELOCITY, 53667 FranTech (BuyVM), 23470 ReliableSite, 40676 Psychz Networks.
- `bytedance` "ByteDance crawlers", action ban: 396986 ByteDance, 138699 TikTok / ByteDance.
Titles/descriptions/warnings verbatim in suggestions.py. Invariant: no ASN appears twice across lists; all in
(0, 2^32). Selecting a list goes through the normal rule write (guards apply).

### 9.2 Live updates (events.py, `GET /api/events`)
- In-process version counter + "current run" dict. `changed()` increments and wakes waiters; `run_state(**s)`
  replaces the run dict (empty = clear) and calls `changed()`.
- Emitted by: run created (`{id, kind, phase: sources, progress: 0.0}`), every run log line, every phase change
  (`plan`, `push` with progress i/steps, `verify`), run finished (cleared), every `config_rev` bump (may fire just
  before the commit). Not emitted by routing refresh, attackers collection, settings/notify/CrowdSec changes.
- SSE stream (auth required, else 401): first `retry: 3000\n\n`; every 0.5 s compare version; on change send
  `event: state\ndata: {"rev": config_rev, "applied_rev": …, "running": bool, "run": {id, kind, phase,
  progress}|null, "version": "0.7.15"}\n\n` (also once at start); else after 15 s quiet send `: keep-alive\n\n`;
  re-validate the session every 30 s (signed out → end stream); end after 3600 s or client disconnect. Headers
  `Content-Type: text/event-stream`, `Cache-Control: no-store`, `X-Accel-Buffering: no`.

### 9.3 Logging (logs.py)
- stdout only. `LOG_FORMAT=json` → one JSON object per line `{"ts": ISO-8601 UTC with milliseconds, "level":
  lower-case, "logger": name, "msg": text, "run_id": n (if present), "exc": traceback (if any)}` (non-ASCII kept).
  Default text: `"%Y-%m-%d %H:%M:%S LEVEL(7, left) logger: message"`. `LOG_LEVEL` default INFO.
- Request-URL logging of the HTTP client is suppressed (URLs can contain notification tokens); `/healthz` access
  log lines dropped. Logger names: `asn_blocker`, `.engine`, `.sources`, `.routing`, `.attackers`, `.notify`.
- All external text written to run logs / stdout passes `clean()` (run log limit 600).

### 9.4 Audit log (domain actions)
`audit_log(id, ts, user, action, detail JSON)`; newest 20,000 kept. Actions: `run.apply`, `asn.put` (rules +
optional `{"confirmed_own_network": true}`), `asn.delete`, `asn.expired` (user scheduler), `attackers.auto` (user
automatic), `attackers.auto.put`, `exemption.add/delete`, `watch.add/delete`, `protect.add/mode/delete`, `vpn.put`,
`settings.put`, `notify.put` (masked), `crowdsec.put`, `crowdsec.cleanup`, `routing.refresh`, `import`,
`proxy.trust/untrust` (cli), plus auth actions. Secrets (token, password, notification URL path) never in details.

---

## 10. Invariants asserted by the tests

Fixture conventions: `conftest.py` gives every test a fresh SQLite DB in a temp dir and clears in-process caches
(login throttle, notify test fingerprints, attackers recommended-count cache, preview cache). `FakeBackend` models
the LAPI: decisions `{id (incrementing from 1), value, type, reason, until}`; `list(reason)` returns this reason's
decisions with `until > now`; `add` appends with `until = now + duration` and records `("add", type, n)`;
`delete_ids` records `("delete", n)`; `alerts()` records `("alerts", since_hours)`; `list` is not recorded.

### tests/test_engine.py (fixture: AS1 ban `11.0.0.0/16`; AS2 captcha `11.0.0.0/8` + `2a00:1::/32`; AS3 `11.0.7.0/24` exempt; cidr exemption `11.1.0.0/16`; NordVPN DE `11.0.5.9` (NO `11.0.6.9` unselected), exact mode; IPv6 off)
- Apply: `11.0.5.9` not banned but `11.0.5.10` is (exact VPN carve); `11.0.7.1` not banned (exempt ASN);
  `11.1.2.3` not captcha (manual exemption); `11.0.1.1` not captcha (no captcha under ban); `11.200.0.1` captcha; no
  IPv6 range anywhere; LAPI ban values == applied ban values.
- Second identical apply performs **no** add/delete calls. Removing an exemption changes both added and removed
  counts (re-aggregation) and blocks `11.0.7.1`.
- Additions precede deletions (also across types when AS2 moves captcha → ban).
- Decisions expiring within the refresh window are renewed (new until > now + 1 day for every applied range) with
  **no** delete calls.
- Source error → run `failed`, LAPI decisions unchanged.
- Deleting AS2 (big change) → `blocked`, LAPI unchanged; `force` → `ok`, captcha empty. Stopped summary lists ≥ 2
  reasons incl. one containing "Range count".
- Confirmation: summary drifted (+50 ban) → `blocked` with "since the run you confirmed" in log, LAPI unchanged;
  exact summary → `ok`, log contains "review of run #{id}", captcha empty.
- Watch IPs: `11.0.9.9` → `ban`, `11.0.5.9` → `clear`; an IP stored as `::ffff:11.0.9.9` is reported in
  `watch_hits` (as written) and gets `last_status = ban`.
- Plan run: `ok`, writes nothing to LAPI or `applied`.
- `diff` pin (§1.4); `lifetimes` pins (§1.5); `go_duration` pins (§4.3).
- `Lapi("http://127.0.0.1:1", …).test()` raises CrowdSecError matching "not reachable".
- Preview before apply: `ban.add == ban.total > 0`, `remove == 0`; after apply + rev bump: 0/0; after deleting AS2:
  `captcha.total == 0`, `captcha.remove > 0`; preview never writes to LAPI; preview refreshes after a run without a
  rule change (cache keyed on last apply id).
- Provider countries carry continents (DE, NO → EU).
- JSON logging: `msg`, `run_id`, `level == "info"`.
- DNS failure for hostnames → SourceError "DNS resolution". Hostnames only resolved for providers with
  `host_suffix` and only inside that suffix (`a.vpn.example` resolved, `evil.attacker.example` not; result sorted
  `["1.1.1.1", "8.8.8.8"]`); IP-only providers never resolve.
- Poisoned prefixes (`0.0.0.0/1`, `::/0`) dropped with "implausibly large" log; `10/8`, `127/8`, `192.168/16`
  (non-public) and `8.8.8.8` never blocked; run `ok`.
- First run with 49 × /8 → `blocked`, "IPv4 addresses", no decisions. Same range count but halved space →
  `blocked`, "address space". IPv6 flood (`2002::/16 … 3fff::/16`, IPv6 on) → `blocked`, "IPv6 /48".
  `MAX_RANGES = 10` → `blocked`, "ranges would be pushed".
- Exempt ASN with `0.0.0.0/0`, `::/0` → ignored (log mentions "exempt AS3"), `11.0.1.1` stays banned.
- Protection of `::ffff:11.0.1.5` protects `11.0.1.5`.
- Run log never contains a forged line (`\n12:00:00 Done`) or a bidi override char from a note.
- `_fetch` against a server dripping headers raises within < 10 s for timeout 1.
- Zip with 30 entries readable; `max_entries=10` → SourceError.
- `_cc` bounded (< 1 s for 200,000 `(` and 100,000 words, both → ""); `"USA Austin"` → US; `"Korea (South)"` → KR.
- `clean("a\nb\x1b[31m‮c") == "a?b?[31m?c"`; `clean("x"*500, 10) == "x"*10 + "…"`.
- IPVanish zip refused (403) → gluetun data `[("DE","Germany","203.0.113.5")]`, `source == "gluetun fallback"`.
- `check_ip("11.0.6.200")` → status ban, `vpn_near == [{"provider": "nordvpn", "name": "NordVPN", "country": "NO",
  "selected": false, "mode": "exact"}]`; `11.0.9.9` → `[]`.

### tests/test_policy.py (prefixes AS1 `11.0.0.0/16`, AS2 `11.0.0.0/8`, AS3 `11.0.7.0/24`, AS5 `11.5.0.0/16`, AS9 `11.9.0.0/16`; Spamhaus = [AS9]; SSH session `11.0.9.9 root@pts/0`; origin ASN of `11.9.*` is 9 else 2; all test IPs treated as global)
- AS1 ban + AS2 captcha: `11.0.1.1` → ban, matches `[asn1 ban wins, asn2 captcha]`; `11.200.0.1` → captcha (AS2
  wins); `12.0.0.1` → None, no matches.
- Allow beats everything: exempt AS3 + AS1 ban → `11.0.7.1` allow, `[asn3 allow wins, asn1 ban]`; VPN server IP →
  allow, first match `vpn nordvpn:DE allow`; SSH-session IP → allow with `implicit == ["SSH session root@pts/0"]`.
- Cap: AS2 ban + AS5 locked cap → `11.5.1.1` captcha, `capped` true, first match `asn 5 cap`, second (the ban) has
  `wins`; evaluate: `11.5.1.1` captcha, `11.6.1.1` ban.
- Locked allow ranks before unlocked: protected IP `11.0.1.5` + cidr exemption `11.0.1.0/24` → matches ordered
  `[ip (wins), cidr]`.
- Spamhaus ban → `11.9.0.1` ban via `list spamhaus-asndrop`; an expired rule (`expires_at = 1.0`) does not match.
- Evaluation and explanation agree for `11.0.1.1, 11.0.7.1, 11.1.2.3, 11.5.1.1, 11.9.0.1, 11.200.0.1, 11.0.9.9,
  12.0.0.1` (with AS1 ban, AS2 captcha, exempt AS3 + 11.1/16, AS5 cap, Spamhaus ban).
- One policy per kind: ban then captcha replaces; exempt and locked cap coexist →
  `[("allow", False), ("cap", True), ("captcha", False)]`; effect `"block"` → ValueError.
- `_sanity({ban: [], captcha: []})` with only Spamhaus enabled → Blocked "0 ranges computed".
- Explicit captcha rule for a Spamhaus ASN wins in evaluate and explain.
- VPN exemptions over the cap → SourceError "VPN exemptions"; under it → ok.

### tests/test_routing.py (lowered plausibility 2000/200)
- Before a load: not fresh, `prefixes()`/`lookup()` None. After: `prefixes(24940) == ["2a01:4f8::/32", "5.9.0.0/16"]`;
  `lookup("5.9.0.1") == {asns: [24940, 64998], prefix: "5.9.0.0/16"}` (MOAS); longest match `5.9.8.7` →
  `[64999]`, `5.9.8.0/24`; `::ffff:5.9.8.7` same; IPv6 lookup works; `94.130.1.1` (Hits 2) → `{[], ""}`;
  implausibly large (`4.0.0.0/7`), non-public (`10/8`), host bits set (`5.9.1.1/16`) → no prefixes; malformed ASN
  string and non-JSON lines skipped; status `active`, no error, `prefixes == 3304`.
- Sources use the table (no RIPE calls) once loaded; RIPE before; RIPE again when `routes_updated` is too old.
- Implausible new table rejected, old one stays, error stored contains "implausible", no `*.new`/`*.part` left.
- Failed download keeps the table usable.
- Readers in the same thread switch to a swapped table; another thread's earlier result unaffected.
- `due()`: true initially; false right after a try; true after 3601 s; after a load false for 23 h, true after 25 h.
- `prefixes_many` equals per-ASN `prefixes`, None without a table, works across > 500 ASNs (chunking).

### tests/test_netset.py
- Hole: `/16 − /24` = 65,280 addresses, no overlap. Full cover → `[]`; disjoint → unchanged. Mixed versions with 128
  /16 holes → exactly 2^23 IPv4 addresses left; IPv6 hole respected. Exemption starting before source → `[]`.
- `contains` returns matching CIDRs; `::ffff:1.2.3.4` matches `1.2.3.0/24`, not `1.2.4.0`; mapped address also
  matches `::ffff:0:0/96`.

### tests/test_expiry.py
- Active rules exclude an expired one before removal; `expire_rules()` returns `[3]`, bumps `config_rev` by exactly
  1, leaves `[1, 2]`, audits `asn.expired`; second call `[]`.
- API keeps `expires_at` through action changes and export; omitting it makes the rule permanent; `expires_at = -5`
  → 422.
- Old databases gain the expiry column (migration).
- Attackers notification sent once per network (none while no URL configured; once after URL set; not again on the
  next collection); notification `page == "attackers"`.

### tests/test_attackers.py
- Only local detections count: of CAPI, manual cscli, own (`source.scope = asn-blocker`), simulated and private-IP
  alerts none counted; 2 counted; first collection asks for 168 h.
- Incremental: same alerts again → 0; a new alert → 1; alerts summed to 3; scenarios merged; later collection
  asks for 2 h.
- Missing ASN looked up once per IP per collection.
- Recommendations: Hetzner (Content, 6 IPs) → recommend ban, reason contains "6 attacking IPs in 7 days, mostly
  ssh-bf"; DTAG (Eyeball, 9) → watch "Consumer network"; AWS (size 2^26) → captcha; DigitalOcean (2) → watch;
  Contabo with rule → active; Scaleway exempt → protected; `recommended == 2`; ordering by IPs desc (DTAG, AWS
  first); `ips_of` returns 6 IPs with scenarios `["crowdsecurity/ssh-bf"]`.
- Windows: a row 20 days old counts in 30 but not 7; prune keeps it (< 180 d).
- Lookup budget exhausted → ASN NULL; next collection (no new alerts) backfills it.
- Automatic rules: off by default; "recommended" adds only Hetzner (not eyeball, not exempt) with origin
  `attackers`, note starting "automatic: 6 attacking IPs", `expires_at == now + 30 d`; `take_added` returns them once;
  second call adds nothing; audit user `automatic`; "captcha" mode → captcha; a removed automatic rule is not re-added
  after 1 day but is after 31 days; `MAX_AUTO = 2` → 2 per call, 4 after two calls.
- `recommended_count` cached until `attackers_updated` changes.

### tests/test_selfprotect.py (AS1 `88.198.0.0/16` ban, AS5 `84.150.0.0/16` ban (own), origin ASN always 5)
- utmp struct size 384; parsing keeps only USER_PROCESS with global `ut_addr_v6` (incl. v6-only), ignores private,
  BOOT_TIME and DEAD_PROCESS: `[("88.198.50.23","root","pts/1"), ("2001:4860::8888","alice","pts/2")]`.
- Missing utmp → `([], "not mounted")`; utmp path being a directory → "not mounted".
- Active SSH session IP not banned; neighbour banned.
- Protect IP with ASN (exempt) → `protected_asns() == {5}`, log "AS5 is protected", whole AS5 not blocked.
- Broken subtract → run `failed` with "Self-protection violated", no decisions.
- API: protecting removes the AS5 rule; ban rule for AS5 → 422 "Self-protection: AS5"; `GET /api/protect` lists
  sessions and protections.
- CLI with `SSH_CLIENT` → "Protected: 84.150.3.10, AS5" and "Removed block rules: AS5"; without → returns False.
- Browser IP from a non-global peer → `client_ip == null`.
- logind parsing: only active global remote hosts (`closing`, private, hostname, console skipped), `.ref` ignored,
  TTY or `"session {name}"` as line, `since == 1700000000` from REALTIME µs.
- utmp + logind combined and deduplicated by (ip, line): `["88.198.50.23", "2001:4860::8888", "84.150.3.10"]`.
- Protecting only the IP keeps neighbours blocked.
- ASN at most captcha: log "AS5 is protected against bans – captcha instead", AS5 space captcha, the protected IP
  itself clear, other networks still banned.
- A ban from another ASN's prefix inside a capped network becomes captcha (log "captcha instead of ban").
- API modes: default protection is captcha (ban rule downgraded); ban rule refused, captcha rule accepted; switching
  to exempt removes the rule; mode change for an unprotected ASN → 404.
- Old DB protection rows default to mode exempt (migration).

### tests/test_lapi_integration.py (only with a real LAPI via env vars)
- Round trip: cleanup scenario, add 3 ranges (incl. IPv6) as captcha 3600 s, `list` returns exactly them with type
  captcha and positive until; delete one by id → 2 left; `delete_scenario` returns 2; list empty.
- A real agent-style alert (`source.scope "Ip"`, `as_number "15169"`) appears in `alerts(1)` with int ids and is
  counted with `asn 15169`.

### Selected domain invariants from tests/test_api.py
- Only the latest blocked apply run can be confirmed; `force` in the body is ignored; the confirmed tuple passed is
  `(id, summary)`.
- Own-network guard (409 `own_asn`, nothing saved; other ASNs pass; `confirm_own=1` passes; existing rule passes;
  import guarded likewise).
- Import validates everything before writing (an exemption `0.0.0.0/0` → 422 "too large", nothing written);
  malformed VPN entries → 422; unknown providers skipped.
- Search by IP returns its ASNs with `via`; private IPs 422; unrouted IP returns holder.
- Notifications: ntfy request shape (Authorization, Priority high, Click link, Title, Tags with rotating_light);
  gotify `X-Gotify-Key`, priority 6 for warning, click extras; test 403 → 502 mentioning "403" and "token";
  test-before-save; masked URL keeps secrets; token bound to scheme/host/port; link-local refused; 10 tests per
  minute; DNS-rebinding pinning (`Host` header, SNI); `send` never raises.
- Check IP of `::ffff:10.20.30.4` → ip `10.20.30.4`, status ban, ranges `{ban: ["10.20.30.0/24"]}`.
- SSE stream content type, `x-accel-buffering: no`, first state `running: false` with `rev`; 401 without session;
  stream ends soon after sign-out.

---

## 11. Oddities (bugs, races, inconsistencies, questionable design)

Verified ones were reproduced with a scratch script against the Python code (marked ✔).

1. ✔ **Explain marks a block rule as winner while the decision is allow** – policy.py:267. When the decision is
   allow only because of an implicit reason (SSH session, non-public), `winner` is the first match of *any* effect,
   e.g. a ban rule gets `wins: true` next to `decision: "allow"`.
2. ✔ **Explain and evaluate disagree** – policy.py:235 and 240-243 vs 165-166. (a) explain does not apply
   `plausible()` (a `4.0.0.0/7` announced by a ban ASN: evaluate → not blocked, explain → ban); (b) the list policy
   matches by the IP's most-specific origin ASN while evaluate blocks all prefixes of listed ASNs (IP in a listed
   ASN's /16 but more-specifically announced by another ASN: evaluate → ban, explain → None). Also explain neither
   fails closed on exempt/protected ASNs without prefixes.
3. ✔ **Confirmed runs bypass the hard caps** – engine.py:125-130. Within 5 % of the reviewed range *counts* all
   checks are skipped, including `MAX_RANGES`, 2^29, 2^36 and the zero check; address space is not compared at all
   (a /16 replaced by a /8 with the same count passes).
4. ✔ **Wrong unit in a sanity message** – engine.py:150: "grows from 0 to N /48 networks (IPv6 newly enabled)" is
   also emitted for the IPv4 label (counting addresses), e.g. when the previous apply had only IPv6 ranges.
5. ✔ **Renewal of every decision on every run** when `decision_hours < 3 × interval_hours` (allowed: ≥ 2×) –
   engine.py:98/193: no spread and remaining lifetime < 2 × interval at the next run (e.g. 120 h / 48 h).
6. **Spreading is per 500-range batch** – engine.py:222-224: configurations with < 500 ranges per type get one
   lifetime per type, so renewals are not spread; a lifetime is also drawn for each delete step (unused).
7. **Plan runs fail on an unreachable LAPI** – engine.py:187-197: the documented fallback to the local applied state
   only happens when `crowdsec_mode` is unset (`backend()` only constructs the client); and plan runs never run the
   sanity check, so "Preview" cannot show that an apply would be stopped.
8. **Preview cache ignores time-dependent inputs** – engine.py:280: SSH sessions, VPN list and Spamhaus updates, RIPE
   cache expiry do not invalidate it; errors are not cached (each GET recomputes, possibly hitting RIPE).
9. **Zero-ranges check counts expired and misses CIDR rules** – engine.py:141 uses `rule_store.count()` (all unlocked
   ASN block policies incl. expired, store/rules.py:39) and ignores cidr ban/captcha policies.
10. **Relative sanity reference is the local applied table, not LAPI** – engine.py:131/144: after a partially
    failed push the reference is the last successful apply.
11. **Verify checks only missing, not extra** – engine.py:233-240: leftover/foreign "own" decisions are only logged.
12. **Run start race / silent drop** – api/runs.py:22-39: `is_running()` check then thread start; a concurrent second
    request gets `{"ok": true}` and an audit entry although `Busy` is swallowed; the API never returns the run id.
13. **Scheduler serialises everything** – engine.py:369-408: runs, routing download (≤ 600 s), attackers collection
    and ASN-name download run in one thread; a 10-minute download delays a due run. A blocked run re-runs and
    re-notifies every interval; a failing run re-notifies hourly (no notification dedup).
14. **Token lifetime hard-coded** – crowdsec.py:95: 3000 s assumed, LAPI's `expire` ignored, no re-login on 401
    (a shorter LAPI JWT lifetime breaks long runs).
15. **Own decisions share origin with cscli imports** – crowdsec.py:44 vs 19: the cleanup endpoint deletes origin
    `cscli-import`; only the exact-reason guard (api/settings.py:166) protects this app's decisions.
16. **Malformed LAPI decisions raise "unexpected"** – crowdsec.py:62 (`d["id"]` etc.) instead of CrowdSecError.
17. **Attackers: lost alerts** – attackers.py:65/76: `newest` advances over the newest 5000 alerts only (LAPI returns
    newest first), so with > 5000 alerts since the last collection the older ones are never counted; if CrowdSec's
    database is reset (alert ids restart), all alerts are ignored until ids exceed the stored `attackers_last_id`.
18. **Attackers: first alert decides the row's ASN** – attackers.py:95: later alerts with an ASN for the same
    (day, ip) in the same batch do not fill a NULL (backfill fixes it later).
19. **Auto rules always use the 7-day report** and the suppression window follows the *current* lifetime setting –
    attackers.py:188-189; auto rules bypass the own-network guard. `_size` docstring says "prefix cache" but reads
    `asnsize:` (attackers.py:138) and `_fetch_sizes` may call RIPE.
20. **Report counts expired rules as "active"** – attackers.py:249 (`rule_store.actions()` has no expiry filter); same
    in check_ip `rule` (engine.py:320) and suggestions `present`.
21. **Country codes truncated, not rejected** – sources.py:299: `clean(cc, 2)` turns `"USA"` into `"US…"` (✔).
22. **Retries without backoff, also for 4xx** – sources.py:101-107: worst case 3 × (timeout + 5) s per URL (NordVPN
    ≈ 9 min); the IPVanish zip uses `_fetch` directly (no retries).
23. **Routing plausibility counts duplicates** – routing.py:122-128: counted per accepted line before
    `INSERT OR IGNORE`; missing `Hits` is accepted as 5; non-int `Hits` accepted.
24. **Network `is_global` is weak** – routing.py:125 uses Python's network semantics (only fully-private prefixes
    rejected); multicast counts as global (§3.8). Harmless due to NON_PUBLIC subtraction.
25. **Live updates incomplete** – events.py docstring promises background-load events, but routing refresh and
    attackers collection never call `changed()`; `bump_rev` signals before commit (db.py:272).
26. **Mixed states in check IP** – engine.py:312-313: `exempt` from the last applied run, `"Manual"` fallback from the
    current config, `status` from applied, `explain` from current config; `vpn_near` from caches of any age.
27. **Explain may do network I/O** – policy.py:235-238: `asn_prefixes`/VPN lists per active policy without a routing
    table (docstring says cached/local where possible); a check can take long.
28. **Final guard covers only guard IPs** – policy.py:187-190: locked CIDRs and protected ASNs are not re-verified
    after carving.
29. **Spamhaus list policy ignores expiry** – store/lists.py:9 (no `active=True`), unlike other policies.
30. **Ambiguous ASN state** – policy.py:132: an ASN that is both locked-allow and (unlocked) cap is treated as capped
    only (exemption lost). Not reachable through the API.
31. **Every `upsert` bumps `config_rev`**, even with no rows; `vpn.select` bumps twice and calls `selections()` inside
    its loop (store/vpn.py:28-33); `set_effect` contains a no-op `where.replace(...)` (store/policies.py:98).
32. **Notification pinned to the first address only** – notify.py:91 (no fallback to other A/AAAA records); the LAPI
    URL is only checked at save time (resolved again per request).
33. **Non-canonical deletes silently match nothing** (known, plan doc): deleting watch/exemption/protection entries
    by a non-canonical spelling (e.g. uncompressed IPv6) is a no-op with a success response.
34. **`expires_at` in the past is accepted** (only `> 0` validated) – api/rules.py:66; the rule is inactive at once
    and removed within 30 s.
35. **Unknown provider / vanished country breaks every run** – policy.py:58-64: if a provider is removed from the
    registry (e.g. by the port) or a selected country disappears from a list, all runs fail until the selection is
    changed. Plan the Rust registry accordingly.
36. **Preview/plan may use a different VPN list version than the last apply** – plan and preview read the 1 h
    `vpn:{id}` cache (fetching when stale), apply always re-downloads (policy.py:100-102), so counts can differ
    without any config change.
37. **Cosmetic**: `__import__('time')` in policy.py:140; IP lists sorted as strings (sources.py:336, run_changes);
    PIA uses the region name as country name (sources.py:411).
