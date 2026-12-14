# asn-blocker 1.0 – Phase 5: UI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the stub pages of phase 4 with the redesigned, server-rendered UI. Two stages with an owner decision in between:
- **Stage A, prototype (Tasks 1–4):** design foundations, Overview and Networks, then the **owner review gate**.
- **Stage B, remaining pages (Tasks 5–12):** starts only after the owner has answered the gate.
- Task 13 is the wrap-up.

**Architecture:** Pages are askama templates rendered into the layout of phase 4 (`shell::Page`).
- **Reads.** A page handler reads the store and the engine once and builds a plain view struct; templates hold no logic beyond loops and conditions.
- **Writes.** A write is an htmx `POST` that checks CSRF, writes the change and its audit row in one transaction, and answers with the changed fragment plus an `HX-Trigger` header for the toast.
- **Live updates.** Live updates arrive over `/events` and are morphed into the page with idiomorph.
- **Client JavaScript.** Small ES modules under `static/js/` (spec §6.5), each loaded with `defer`, none inline.

**Tech Stack:** askama, htmx 2 (+ idiomorph, sse, preload), vanilla ES modules, CSS custom properties (oklch), Playwright (Node) against `asn-blocker demo --features demo`.

**Spec:** `docs/superpowers/specs/2026-12-12-rust-rewrite-design.md`:
- §6 (all), §11.3, §12 step 2 (prototype review).

Behaviour reference: `docs/rewrite/inventory/04-ui.md` (U-1 … U-6; *U-n* below points into it).

## Global Constraints

Everything in the roadmap's Global Constraints and in phase 4's, plus:

- **Prototype gate (spec §12) is an owner decision.**
  - Tasks 5 and later must not be started before the owner has answered the review of Tasks 2–3.
  - Work below the web layer may continue.
  - The owner gets screenshots (light and dark, desktop and phone) and a clickable static export published as a private page.
  - The controller prepares that package; it is not an implementer task.
- **No JavaScript beyond spec §6.5:**
  - map painting and tooltip, command palette, toast stack, busy-button after-glow and size pinning, theme switch without flash, copying, file pick, keyboard shortcuts;
  - each an ES module, together under 40 KB unminified;
  - no inline `<script>`, no `style=""`, no `hx-on`.
- **Server-rendered first.** Anything that can be an HTML fragment is one. JSON is not returned to the page.
  - The one binary endpoint is `/overview/map.bin` (spec §6.3).
- **One save model (spec §6.1).**
  - Single-field edits save at once and answer with a toast that has Undo.
  - Multi-field forms have Save.
  - Destructive or risky actions confirm and name the consequence, with Cancel focused.
- **Copy** follows spec §6.4: short, numbers and consequences, English, no emoji; "Block", not "ban".
- **Lifetimes** use one option set: Permanent, 7, 30, 90, 365 days.
- **Every write** writes one audit row in the same transaction (phase 4 rule). Action names are as in the inventory (`asn.put`, `asn.delete`, …). A CSRF token is checked with `check_unsafe`.
- **Accessibility:** every control has a name; focus moves to the page heading after boosted navigation; focus rings stay visible; colour is never the only signal (Block/Captcha carry text); at 320 px no column that holds an editable value is hidden.
- **Themes:** `auto` (system), `light`, `dark`, `oled`, chosen with `data-theme` on `<html>` before first paint.
- **Tests:** UI behaviour is tested with Playwright against the demo mode (Task 12). Rust tests cover view building and handlers. The prototype tasks write their Rust tests but do not run them locally; CI is the check.

## Review Focus

1. **A write that lands on a stale page.** Two tabs, one edits a rule the other has deleted: the answer is an error toast, never a silent upsert of a row the user thought was gone. Test `networks_edit_of_deleted_rule_fails` (Task 3).
2. **External text in pages.** ASN names and notes come from bgp.tools and from users: auto-escaped, never in an attribute without quotes, never in `HX-Trigger` JSON unescaped. Test `networks_escape_names_and_notes` (Task 3).
3. **The map stays correct after a run.** The grid cache is keyed by the applied state; after a finished apply the next request recomputes. Test `map_bin_follows_applied_state` (Task 2).
4. **Live updates keep the DOM.** SSE swaps morph; the apply bar, the focused element and the scroll position survive (Task 12, `live.test.mjs`).
5. **320 px.** Every page fits without horizontal scroll and keeps its editable columns (Task 12, `layout.test.mjs`).

## Carried from phases 1–4

- Audit view renders both `proxy.name_learned` detail shapes (Task 9).
- The step 6 `decision_hours` note ends with "Change it in Settings → Schedule & safety." (Task 10).
- The layout gets sign-out, theme switch and the working Check IP field (Tasks 1 and 11).
- Rule forms and import report "ip rules cannot ban or captcha" as an error (Tasks 3 and 10).
- The own-network guard on rule saves (U-1.4, `confirmed_own_network`) and "own IP at risk" on Overview arrive with Allow & protect (Task 5); until then a run aborts on a rule that covers a protected address.

---

## Stage A: prototype

### Task 1: Design tokens, shell and client modules

**Files:**
- Create: `crates/asnb-web/static/js/{theme.js,toast.js}`
- Modify:
  - `crates/asnb-web/static/css/base.css`
  - `crates/asnb-web/templates/layout.html`
  - `crates/asnb-web/src/shell.rs`
  - `crates/asnb-web/templates/apply_bar.html`
- Test: `crates/asnb-web/tests/overview.rs` (the layout links the scripts, which are served)

**Interfaces:**
- Produces:
  - `shell::render_page(state, &ident, title, nav, body) -> Result<Response, WebError>`: the one way a page is rendered (no-store header, CSRF, user, sign-out only when the mode has sessions).
  - Toast protocol: a response header `HX-Trigger: {"toast":{"text":"…","kind":"ok|error","undo":{"url":"/…","values":{…}}}}`. `toast.js` shows the text in `#toasts`, and Undo sends `htmx.ajax("POST", url, {values})` (the CSRF header is added by `csrf.js`).
  - `theme.js` (blocking, in `<head>`): sets `data-theme` from `localStorage["asnb-theme"]` before first paint; a `<select id="theme">` in the header changes and stores it.
  - Busy state is CSS only: htmx puts `.htmx-request` on the element, `base.css` shows the spinner and pins the width (`includeIndicatorStyles` stays false).

- [ ] **Step 1: Assert in `overview_renders_numbers_and_attention`** that the layout links and serves the scripts; **Step 2:** implement; **Step 3:** `cargo check --all-targets`; **Step 4:** commit `asnb-web: design tokens, theme switch, toasts`.

### Task 2: Overview page and the map (prototype)

**Files:**
- Create:
  - `crates/asnb-web/src/pages/{mod.rs,overview.rs,map.rs}`
  - `crates/asnb-web/templates/overview.html`
  - `crates/asnb-web/static/js/map.js`
- Modify: `crates/asnb-web/src/{lib.rs,shell.rs,state.rs}`, `crates/asnb-web/Cargo.toml` (`flate2`), `base.css`
- Test: `crates/asnb-web/tests/overview.rs`

**Interfaces:**
- `GET /` renders the hero (spec §6.2 Overview, U-1.4):
  - the map with tick labels;
  - the share of IPv4 blocked (1 decimal, 3 below 0.1 %), blocked and captcha address counts, the IPv6 note;
  - four figures (Blocked ranges, Captcha ranges, Last run, Next run) and a legend;
  - a "Needs attention" list: pending changes, last apply stopped or failed, CrowdSec not connected, routing-table or attackers error;
  - link rows (ASN rules, VPN selections, other exemptions, ASN names) and the watched IPs table.
- `GET /overview/map.bin`:
  - 65,536 ban bytes then 65,536 captcha bytes in Hilbert block order (`Coverage::to_bytes`);
  - gzip when the client accepts it;
  - cached in `AppState` per applied state (`applied_rev` plus the id of the last finished apply), recomputed after a run.
- `map.js`:
  - paints a canvas in theme colours (reads `--block`, `--captcha`, `--surface`);
  - repaints on theme change;
  - hover and arrow keys move a cell cursor; the readout (a live region) names the /16 and its coverage;
  - `prefers-reduced-motion` is respected (no reveal animation yet).

**Left for Stage B:** the side panel on click/Enter, the reveal animation, reserved-block hatching, the attackers hint and "own IP at risk".

- [ ] **Step 1: Write the tests** (written, run by CI):
  - `map_bin_follows_applied_state`: seed applied ranges, request `/overview/map.bin` twice (same bytes, cached), change the applied table and the last apply id, request again (different bytes); length is 131072 after gunzip.
  - `overview_renders_numbers_and_attention`: empty database shows "Nothing blocked yet" and the CrowdSec attention line; a seeded apply run shows the percentage and the figures.
- [ ] **Step 2:** implement. **Step 3:** `cargo check --all-targets`. **Step 4:** commit `asnb-web: overview page and map endpoint`.

### Task 3: Networks page (prototype)

**Files:**
- Create: `crates/asnb-web/src/pages/networks.rs`, `crates/asnb-web/templates/{networks.html,networks_rows.html,networks_search.html}`
- Modify: `crates/asnb-web/src/pages/mod.rs`, `base.css`
- Test: `crates/asnb-web/tests/networks.rs`

**Interfaces:**
- `GET /rules/networks[?q=]`: the rules table (`ASN`, `Name`, `Action` Block/Captcha, `Expires`, `Note`, Remove) filtered by `q` (ASN number or name part), then the Spamhaus ASN-DROP list row (Off / Block / Captcha).
- `GET /rules/networks/search?q=`: htmx fragment with up to 10 name-list hits; each has Block and Captcha buttons, or the existing rule's action.
- Writes (each answers with the table fragment, an `HX-Trigger` toast with Undo, one audit row):
  - `POST /rules/networks` (`asn`, `action`) adds a rule, `asn.put`;
  - `POST /rules/networks/{asn}` (`action`, `expires` days or `0`, `note`) changes one rule, `asn.put`;
  - `POST /rules/networks/{asn}/delete`, `asn.delete`; Undo posts the rule back;
  - `POST /rules/networks/spamhaus` (`effect`), `settings.put`.
- Protected ASNs are refused with 409 and the reason.

**Left for Stage B:** bulk select, paste list, suggestions, per-row stats (prefixes, addresses), confirmation dialog before Remove (the prototype relies on Undo), own-network guard.

- [ ] **Step 1: Write the tests** (written, run by CI): `networks_edit_of_deleted_rule_fails`, `networks_escape_names_and_notes`, `networks_write_flow` (add, change to captcha, expire in 30 days, delete, undo; each writes one audit row; `config_rev` rises; a protected ASN gives 409).
- [ ] **Step 2:** implement. **Step 3:** `cargo check --all-targets`, one `cargo clippy --all-targets -- -D warnings`. **Step 4:** commit `asnb-web: networks page`.

### Task 4: Owner review gate

Not an implementer task. The controller:
- [ ] Builds `asn-blocker` with `--features demo`, starts the demo, takes screenshots of Overview and Networks (light, dark, 1280 px and 390 px).
- [ ] Produces the static export (the two pages with inlined CSS, the map as an embedded sample, no sign-in) and publishes it as a private page.
- [ ] Sends the owner screenshots and link; **stops until the owner answers**. The answer can change tokens, layout or the information architecture; Tasks 5–12 are adjusted before they start.

---

## Stage B: after the owner's answer

### Task 5: Allow & protect and VPN providers
`/rules/allow` (protected IPs/ASNs, exempt ASNs/networks/VPN, at-most-captcha, self-protection with SSH sessions and browser IP) and `/rules/allow/vpn`. The own-network guard and Overview's "own IP at risk" line. Test `allow_flow`.

### Task 6: Attackers
Report per ASN with period filter, IP side panel, automatic rules form, refresh button (30 s limit, `POST /attackers/refresh`). The Overview attackers hint. Test `attackers_page`.

### Task 7: Watched IPs
List, add, remove, status tags. Test `watched_flow`.

### Task 8: Runs
Paged list with whole-row links, run detail with live log (SSE morph), changes with search and download, start plan/apply, apply confirm, stopped-run dialog, apply bar buttons and preview chips. Tests `runs_pages`, `apply_bar_actions`.

### Task 9: Log
Audit log with filter by action and user, paging and a human label for every action: an exhaustive Rust enum, unknown actions render with a generic label and a warning. Both `proxy.name_learned` shapes. Test `log_labels_cover_every_action`.

### Task 10: Settings
Tabs Schedule & safety, CrowdSec, Sign-in & access (moves `routes/access.rs` into the tab), Notifications, Data (export, import, routing table, applied ranges, CrowdSec cleanup). Multi-field forms with Save, "unsaved changes" and leave warning; the step 6 note text. Test `settings_tabs`.

### Task 11: Check IP, command palette, keyboard
Header Check IP (explain fragment), palette (⌘K), table arrow-key navigation, focus to heading on navigation, View Transitions. Test `check_ip_fragment`.

### Task 12: Playwright suite
`tests/ui-rs/` against `asn-blocker demo`: a11y (axe, every page, both themes), feedback, flows, layout at 320/768/1280, live (no DOM replacement), runs. CI job `ui` builds with `--features demo`. Replaces `tests/ui/` (Python) in phase 6.

### Task 13: Phase wrap-up
- [ ] Push; confirm CI is green including the UI job.
- [ ] Move phase 5's carried lines in the roadmap to done; add carry-forwards for phases 6 and 7.
- [ ] Write the phase 6 plan.
