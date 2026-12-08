# Bug-fix pass before release – Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix the reproduced bugs found in a review of asn-blocker before a release, each with a regression test.

**Architecture:** No new modules. Each fix sits at the root cause in the module that owns the behaviour
(`app/auth.py`, `app/netset.py` / `app/engine.py`, `app/api/transfer.py`). One bug = one test + fix = one commit.

**Tech Stack:** Python 3.13 here (CI: 3.15), FastAPI, pytest, ruff.

**Spec:** the task brief (find and fix real bugs with discipline) plus README.md, SECURITY.md, docs/*.md as the
statement of promised behaviour. Security findings: `docs/plans/2026-12-08-security-audit.md`.

## Global Constraints

- Only reproduced bugs; no refactors, style churn or dependency bumps.
- Never skip, disable or weaken existing tests.
- `ruff check app tests` and `pytest -q` stay green; UI suite (`tests/ui`, `npm test`) stays green.
- CHANGELOG.md has no "Unreleased" section (versions only) – it is not edited.
- Commits end with the two attribution lines from the brief.

## How candidates were collected

Baseline: `ruff check app tests` clean, `pytest -q` 144 passed / 2 skipped (LAPI integration), `npm test` 24/24.
Every module under `app/` was read end to end; CrowdSec's LAPI filter semantics (`scenario`, `limit=0`) were
checked against `crowdsecurity/crowdsec` sources; candidates were reproduced with scratch scripts against
`TestClient` before being listed here.

## Bugs, by severity

| # | Sev. | Bug (reproduced) | Root cause |
|---|---|---|---|
| 1 | Medium (security, unauthenticated DoS) | Each unauthenticated `GET /api/session` from a new address (before setup, or in proxy mode when not signed in) starts a reverse-DNS thread. With a slow PTR answer, 400 parallel requests from distinct IPv6 addresses left **200** lookup threads alive (recommended compose: `pids_limit: 128`). The forward check of the PTR name additionally runs in the request thread without timeout, and every PTR name an attacker returns is cached in `_names` forever (unbounded memory). | `auth.reverse_name()` has no bound on concurrent lookups, does the forward confirmation outside the timed thread, and stores it in the trusted-name cache. |
| 2 | Low | `POST /api/import` with a malformed `vpn` entry (e.g. `{"provider": ["x"], "country": "DE"}`) answers **500 Internal error** instead of a validation error. | `ImportData.vpn` is `list[dict]`; `v.get("provider") in PROVIDERS` raises `TypeError` for unhashable values. |
| 3 | Low | Check IP for `::ffff:1.2.3.4` reports *not blocked* while `1.2.3.4` is banned (and `explain` in the same response maps it to IPv4). A watched IP entered as `::ffff:a.b.c.d` is never reported as affected. | `netset.contains()` / `engine.check_ip()` compare the IPv4-mapped IPv6 address against IPv4 networks without unmapping it (self-protection and `policy.explain` already unmap). |

Found but deliberately **not** fixed (see report): deletes of watch/exemption/protection entries with a
non-canonical spelling silently match nothing (UI always sends stored values); `decision_hours < 3 × interval`
makes every run renew all decisions (cost, not correctness); ASN rules accept an `expires_at` in the past;
LAPI URL is SSRF-checked only at save time (admin-only).

## Review Focus

- Slow or hostile DNS on the unauthenticated "No access"/setup page must not be able to exhaust threads or memory → Task 1 tests.
- A crafted import file must give a 4xx, never a 500 → Task 2 test.
- IPv4-mapped spellings must give the same answer as the IPv4 address → Task 3 tests.
- Legit reverse lookups still work (denied page shows the proxy's container name; name learning) → existing tests `test_denied_page_shows_peer_and_header_names_but_no_values`, `test_proxy_name_is_learned_only_from_a_real_sign_in` must stay green.
- Unknown VPN providers in an import are still skipped silently (export from a newer version) → Task 2 test asserts it.

---

### Task 1: Bound reverse-DNS lookups (bug 1)

**Files:** Modify `app/auth.py` (`reverse_name`); Test `tests/test_api.py`.

**Interfaces:** `reverse_name(ip: str, timeout: float = 2.0) -> str | None` keeps its signature.

- [x] **Step 1: Failing tests** in `tests/test_api.py`:
  `test_reverse_lookups_are_bounded` (50 distinct IPs with a blocking PTR start exactly `auth.MAX_LOOKUPS` = 8
  lookups; a busy answer is not cached; all slots come back after release; fast, confirmed PTR names are returned
  but `auth._names` stays empty), `test_one_address_holds_one_lookup_slot` (20 cache misses for one address hold
  one slot), `test_proxy_name_is_learned_while_lookups_are_saturated` (shared pool full → `learn_proxy_name`
  still learns `gerbil.pangolin`).
- [x] **Step 2: Run** `pytest tests/test_api.py::test_reverse_lookups_are_bounded -q` → FAIL (50 threads).
- [x] **Step 3: Fix:** a `threading.BoundedSemaphore(MAX_LOOKUPS)` taken non-blocking before starting the thread
  (no slot → `None`, not cached), released in the thread's `finally`; the forward confirmation (`getaddrinfo` of
  the PTR name) runs inside the same thread, so the join timeout covers it, and it no longer writes `_names`.
  Review follow-up: `_inflight` shares a running lookup per address; `learn_proxy_name` passes
  `slots=_learn_lookups` (2 slots of its own).
- [x] **Step 4: Run** the new test and the existing proxy/denied tests → PASS.
- [x] **Step 5: Commit** "Bound reverse DNS lookups of unauthenticated requests".

### Task 2: Import rejects malformed VPN entries with 422 (bug 2)

**Files:** Modify `app/api/transfer.py`; Test `tests/test_api.py`.

- [x] **Step 1: Failing test** `test_import_rejects_malformed_vpn_entries`: import with
  `vpn=[{"provider": ["x"], "country": "DE"}]` → 422 and nothing written; import with an unknown provider
  `{"provider": "gone", "country": "DE"}` plus a valid one → 200, only the valid one stored.
- [x] **Step 2: Run** → FAIL (500).
- [x] **Step 3: Fix:** `class VpnEntry(BaseModel): provider: str = Field(max_length=64); country: str = Field(max_length=8)`,
  `ImportData.vpn: list[VpnEntry]`; filter as before on attributes.
- [x] **Step 4: Run** → PASS.
- [x] **Step 5: Commit** "Import: reject malformed VPN entries instead of failing with 500".

### Task 3: IPv4-mapped addresses match IPv4 ranges (bug 3)

**Files:** Modify `app/netset.py` (`contains`), `app/engine.py` (`check_ip`); Test `tests/test_netset.py`, `tests/test_api.py`.

- [x] **Step 1: Failing tests** `tests/test_netset.py::test_contains_treats_ipv4_mapped_as_ipv4`,
  `tests/test_api.py::test_check_ip_treats_ipv4_mapped_as_ipv4` (applied ban `10.20.30.0/24` →
  `GET /api/check/::ffff:10.20.30.4` gives `status == "ban"`, `ip == "10.20.30.4"`). Review follow-up:
  `test_contains_still_matches_ipv6_ranges_of_mapped_addresses` (`::ffff:0:0/96` still covers `::ffff:1.2.3.4`)
  and `tests/test_engine.py::test_watch_ip_written_ipv4_mapped_is_reported`.
- [x] **Step 2: Run** → FAIL.
- [x] **Step 3: Fix:** `netset.unmap()`; `netset.contains` matches the address as written or unmapped; `check_ip`
  normalises its input to the unmapped form before all lookups.
- [x] **Step 4: Run** → PASS.
- [x] **Step 5: Commit** "Check IP and watched IPs: treat IPv4-mapped addresses as IPv4".

### Task 4: Verification

- [x] `ruff check app tests` → "All checks passed!"
- [x] `pytest -q` → all pass, 2 skipped (LAPI integration).
- [x] `cd tests/ui && PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers npm test` → 24 pass.

## Outcome

Commits: `cfd47ca`, `73c8c3d` (bug 1), `3823bad` (bug 2), `4e68d0c`, `479ccdc` (bug 3).

Behaviour change to note in the next release's changelog (CHANGELOG.md has no "Unreleased" section, so it is
recorded here): an import is now stricter about VPN entries. An entry whose `provider` or `country` is missing,
`null` or not a string is rejected with 422 and nothing is imported, where it used to be skipped silently.
Entries with an unknown provider or a country that is not two capital letters are still skipped, as before.
Exports written by asn-blocker always carry both fields as strings.
