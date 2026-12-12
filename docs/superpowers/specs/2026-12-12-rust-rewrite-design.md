# asn-blocker 1.0: rewrite in Rust – design

Status: approved by the owner · 2026-12-12 · branch `claude/rust-rewrite-179707868224691`

The behaviour of the current Python version (0.7.15, `main` @ 351af30) is written down in four inventories. They
are the reference for everything this document does not change:

| | What it covers |
|---|---|
| [`docs/rewrite/inventory/01-data.md`](../../rewrite/inventory/01-data.md) | Files on the volume, SQLite schema v5, every migration step, settings keys, hashes, retention |
| [`docs/rewrite/inventory/02-domain.md`](../../rewrite/inventory/02-domain.md) | Run pipeline, policy model, data sources, LAPI client, netset math, attackers, self-protection, notifications |
| [`docs/rewrite/inventory/03-http-auth.md`](../../rewrite/inventory/03-http-auth.md) | Routes, authentication, guard middleware, CLI, security properties from the last audit |
| [`docs/rewrite/inventory/04-ui.md`](../../rewrite/inventory/04-ui.md) | Every view and action, the IPv4 map, UX conventions, UI tests, critique |

References like *D-11.3* mean "inventory 02, section 11, item 3" (D = domain, H = http/auth, U = UI, S = data/store).

## 1. Intent

Rewrite the whole tool in Rust on a new branch. The owner's words: the rewrite may be rethought, including the web
UI and the visualisation, and interaction should feel as app-like as possible. Time and effort do not matter.
Fixed requirements:

- **Existing installations upgrade without losing data.** Pulling the new image over an existing volume must carry
  over every rule, exemption, setting, account, run history and attacker history.
- **OpenID Connect sign-in**, complete.
- **README covers the new version fully**; release notes start with every change the user has to make to their
  Docker setup.
- **No "AI slop"**: no generic dashboard look, no filler text, no claims the code does not back.
- After the build: a **full bug hunt and security review**, with the findings fixed.

Why Rust (the owner's reason was not stated; this is the working assumption): one small static binary instead of a
Python runtime on Debian, so fewer moving parts and far fewer OS packages to patch (the recent CVE work), lower
memory use, and stronger guarantees from the type system for a security-sensitive tool.

## 2. Goals, non-goals, anti-goals

**Goals**
1. Feature parity with 0.7.15: everything in the four inventories keeps working unless this document changes it.
2. Same blocking semantics: for the same configuration and the same source data, the same ranges are blocked with
   the same action. The only differences are the documented bug fixes (§9).
3. Drop-in upgrade: same image name, same volume, same port, same UID, same environment variables.
4. A web UI that is clearer than today (allow and protect on one page, one save model, consistent feedback) and
   feels like an app: no full page loads, live updates, keyboard-first.
5. OIDC sign-in next to the existing proxy-header and local-password modes.
6. Smaller attack surface than today: static binary, no shell, no package manager, no OpenSSL.

**Non-goals**
- Several users with different roles. Everyone who may sign in is an administrator, as today.
- Translations. The UI stays English; strings go through one module so a translation could be added later.
- A public JSON API. The JSON API of 0.7.x only served the old UI (§6.6 lists what stays).
- The Docker-socket mode for CrowdSec (removed, §7.5).
- Running several instances against one database.

**Anti-goals** (failure even if everything "works")
- Any data loss or silent change of what is blocked after an upgrade.
- A security regression against 0.7.15 (every property in H-7 stays).
- A UI that looks like a template: gradients, emoji, stock icons in every heading, vague copy ("Seamlessly manage
  your networks"), invented numbers.
- Documentation that describes features the code does not have.

## 3. Constraints

- Upgrade path from every released version: SQLite `user_version` 0 (0.2.0–0.7.5), 3, 4 and 5, plus the prototype
  `config.json` (S-3.2, S-3.6).
- The container runs read-only, `cap_drop: [ALL]`, `no-new-privileges`, 256 MiB memory, 128 pids, 1 CPU
  (`docker-compose.yml`). The binary must stay well inside that, including while it loads the ~80 MB routing table.
- Strict CSP as today: `script-src 'self'`, `style-src 'self'`, no inline scripts, no `style=""` attributes.
- Outbound HTTPS only to the hosts in the README (bgp.tools, stat.ripe.net, VPN providers, spamhaus.org), plus the
  OIDC provider and the notification target the user configures.
- CI stays on GitHub Actions; dependencies stay pinned and updated by Renovate.

## 4. Approaches considered

| | Approach | Trade-off |
|---|---|---|
| **1 (chosen)** | **All Rust, server renders HTML**; htmx swaps fragments, SSE pushes updates; a small hand-written JS module for what needs a client (map, palette, toasts, busy buttons). | One language for all logic, smallest JS and attack surface, strict CSP stays easy. Some interactions need care (morphing swaps, optimistic edits) to feel app-like. |
| 2 | Rust JSON API + redesigned Preact UI | Smooth interactions and reuse of today's UI logic, but two languages and much more JavaScript to own; "rewrite in Rust" only for half the tool. |
| 3 | Rust in the browser too (Leptos/WASM) | One language everywhere, but a heavy toolchain, a large WASM bundle, the youngest ecosystem and slower iteration. |

The owner chose approach 1 and asked to push it as far towards an app as possible.

## 5. Architecture

### 5.1 Workspace

One Cargo workspace at the repository root, one binary `asn-blocker`. Crates are split along the seams the
inventories show, so agents can work on them in parallel:

| Crate | Contents | Depends on |
|---|---|---|
| `asnb-net` | IP/prefix types, aggregation, subtraction, `is_global` semantics (D-3.8), IPv4 coverage grid for the map | – |
| `asnb-store` | SQLite access, migrations 1–5 (byte-for-byte the Python steps) and 6+, typed repositories, settings | `asnb-net` |
| `asnb-sources` | HTTP client policy (D-3.1), bgp.tools routing table and names, RIPEstat, Spamhaus, the 20 VPN providers; traits + deterministic fakes | `asnb-net` |
| `asnb-crowdsec` | LAPI client trait, real client, in-memory fake | `asnb-net` |
| `asnb-engine` | Policy evaluation and explain, runs, sanity checks, scheduler, attackers, self-protection, notifications, events | all above |
| `asnb-web` | axum server, guard middleware, auth (local, proxy header, OIDC), CSRF, views and fragments, SSE, static assets | `asnb-engine`, `asnb-store` |
| `asn-blocker` (bin) | `main`, CLI subcommands, demo mode, healthcheck | all |

Every external effect (HTTP sources, LAPI, notifier, DNS, SSH-session files, clock, randomness) sits behind a trait
so the engine and the web layer are testable without network, and so the demo mode (§11.3) is the same binary.

### 5.2 Key technical choices (builder's calls, stated so they can be checked)

- **Runtime / HTTP**: tokio, axum, tower-http. Peer address from the TCP connection only; forwarded headers are
  parsed by our own code (H-9).
- **HTTP client**: reqwest with rustls and the `webpki-roots` trust store. No OpenSSL anywhere in the dependency tree
  (checked by `cargo deny`).
- **SQLite**: rusqlite with the bundled SQLite (≥ 3.45), WAL mode as today. One writer connection behind a mutex,
  a small pool of read connections, all calls in `spawn_blocking`.
- **Templates**: askama (compile-time checked, auto-escaping). Markup lives in `.html` files, not in Rust strings.
- **Front end**: htmx 2 with the idiomorph (morph swaps), SSE and preload extensions, vendored with licences, no
  build step. Own JS as ES modules in `static/js/`, no framework. Plain CSS with design tokens. The Geist fonts stay.
- **Errors**: `thiserror` in libraries, one error type per crate; no `unwrap()` outside tests (clippy lint).
- **Logging**: `tracing`, same `LOG_FORMAT` (text/json) and `LOG_LEVEL` variables; an invalid level falls back to
  `info` with a warning instead of refusing to start (H-8.35).
- **Hashing**: `scrypt` crate, verifying the existing `scrypt$<salt hex>$<hash hex>` format (N=2^15, r=8, p=1,
  64 bytes; test vector in S-4.1). New hashes use the same format, so a rollback to 0.7.15 still accepts them.
- **Lints and checks**: `cargo fmt`, `clippy -D warnings` (pedantic where sensible), `cargo deny` (licences,
  advisories, sources, bans), `cargo audit` in the daily security workflow.

### 5.3 Concurrency model

The Python version runs everything in one scheduler thread (D-11.13). The Rust version uses separate tokio tasks:

- **Run task**: at most one run at a time (a lock, as today). Starting a run returns its id; a second start while
  one runs answers 409 (fixes D-11.12, H-8.26).
- **Background loads**: routing-table download, ASN names, attackers collection, VPN lists each have their own task
  and timer. A slow routing download no longer delays a due run; a run that needs a fresh table waits for the load
  in progress instead of starting a second one.
- **Scheduler**: a timer task that decides what is due (cadence as in D-1.11) and sends commands to the tasks above.
- **Events**: one `tokio::sync::watch` revision counter plus typed events (run progress, config changed, background
  load finished). Background loads now emit events too (D-11.25).

## 6. Web UI

### 6.1 Principles

- **No full page loads.** Navigation uses `hx-boost` with history (real URLs like `/rules/networks`, not hash
  routes), page changes use the View Transitions API where the browser supports it, links prefetch on hover.
- **Swaps morph, never replace.** Live updates arrive over SSE as server-rendered fragments and are morphed into
  the page (idiomorph), so the apply bar and run log keep their DOM nodes, focus and scroll position (U-4.6).
- **One save model.** Single-field edits in tables (action, lifetime, note, mode) save at once and show an undo
  toast. Multi-field forms (settings, VPN countries) have an explicit Save, show "unsaved changes" and warn before
  leaving.
- **Consistent feedback.** Every write shows a result: busy button with spinner and kept size, then success/error
  after-glow; toasts for results that are not visible in place; confirmations only for destructive or risky actions,
  always naming the exact consequence, Cancel focused.
- **Everything reachable by keyboard.** Command palette (⌘K / Ctrl+K), skip link, focus moves to the page heading
  on navigation, visible focus rings, table rows reachable with arrow keys.
- **Works at 320 px**: tab bar and "More" sheet on phones as today; no column that holds an editable value is hidden
  on phones (fixes U-6.12).

### 6.2 Information architecture

| Group | Page | Contents |
|---|---|---|
| – | **Overview** | Map, share blocked, last and next run, things that need attention (pending changes, stopped run, failing source, missing CrowdSec connection, own IP at risk) |
| Rules | **Networks** | ASN rules and lists (Spamhaus ASN-DROP shown as a list rule here, configured in one place only), search/add, paste, suggestions, bulk actions |
| Rules | **Allow & protect** | One page instead of two, with the existing semantics kept (see below): *protected* (IPs and ASNs, checked again after every run, rules for them are refused), *exempt* (ASNs, networks, VPN providers: carved out of block rules) and *at most captcha* (capped ASNs). Self-protection (SSH sessions, browser IP) lives here. VPN providers open as a sub-page. |
| Monitor | **Attackers** | Report per ASN with period filter, IP list per ASN in a side panel, automatic rules |
| Monitor | **Watched IPs** | Moved from Exemptions (they are not exemptions, U-5.1.1) |
| Monitor | **Runs** | Paged list, whole rows clickable, run detail with live log, changes with search and download |
| Monitor | **Log** | Audit log with filter by action and user, paging, a human label for every action (an exhaustive Rust enum, so no raw keys, U-6.1) |
| System | **Settings** | Tabs: Schedule & safety · CrowdSec · Sign-in & access · Notifications · Data (export/import, routing table, applied ranges, CrowdSec cleanup) |

**Protected vs exempt stays a real difference** (builder's call): the `locked` flag keeps its behaviour from D-2.3
and D-2.4 – block rules for protected ASNs are refused at save time, protected IPs are re-checked after carving and
abort the run, protected entries are left out of export/import, explain ranks them first, the CLI creates them.
The redesign only puts both on one page and explains the difference in one sentence each. No data is merged.

Global everywhere: the floating **apply bar** (pending changes with expected +/−, live phases while a run runs),
**Check IP** (header field and palette), **command palette**, **toasts**, theme switch (auto/light/dark/OLED).

Lifetimes use one option set everywhere: Permanent, 7, 30, 90, 365 days (fixes U-5.1.4). Plurals are handled by
the string module (fixes U-6.34). "Block" is the word in the UI everywhere; "ban" only where CrowdSec's own term is
meant.

### 6.3 The map

Still the whole IPv4 space on an order-8 Hilbert curve, one cell per /16 (U-2), but:

- The server computes the coverage grid in Rust (`asnb-net`) and serves it as a compact binary
  (`/overview/map.bin`: 65,536 ban bytes + 65,536 captcha bytes, gzip), cached per applied state. JS only paints it
  on a canvas in theme colours; the reveal animation and reduced-motion behaviour stay.
- **Click or Enter on a cell** opens a side panel (server-rendered) with the /16, the applied ranges inside it and the
  ASNs and rules behind them, with actions (open rule, check an IP).
- **Keyboard**: the map is focusable, arrow keys move a cell cursor along the grid, the readout announces the cell.
- IPv6 is shown as a number next to the map (counted ranges and /48s), as the map cannot draw it.
- The stale-map bug after a run (U-6.2) cannot happen: the grid is keyed by the applied state's revision, which
  changes when a run finishes.

### 6.4 Visual design

Quiet and dense, like a tool an operator keeps open: neutral greys, one accent, red for block and amber for captcha
as today (they carry meaning), Geist and Geist Mono, 4 px spacing grid, no gradients, no shadows except on floating
layers, icons only where they help recognition (nav, buttons with ambiguous text). Copy is short, concrete and
names numbers and consequences ("Removes 312 ranges from CrowdSec"), never marketing language. The visual
direction is shown to the owner as a clickable prototype of two pages (Overview, Networks) before all pages are
built (§12, step 3).

### 6.5 Client-side JavaScript

Allowed only where the server cannot do the job: map painting and tooltip, command palette, toast stack, busy-button
after-glow and size pinning, theme switch without flash, copying to clipboard, file pick for import, keyboard
shortcuts. Each is a small ES module; together well under 40 KB unminified. htmx runs with `allowEval: false`,
`includeIndicatorStyles: false`, no `hx-on` (CSP).

### 6.6 What stays as plain HTTP endpoints

- `GET /healthz` (no auth, as today).
- `GET /ranges/ban.txt`, `GET /ranges/captcha.txt` (auth; same format as `/api/ranges/*.txt`; the old paths redirect).
- `GET /export` and import as a form upload: file format version 1 is still accepted on import; export writes
  version 2, a superset (adds VPN modes, watched IPs and lists explicitly), documented in `docs/`.
- `GET /events` (SSE) for the UI.
- No other JSON endpoints. The UI tests read server state through the demo mode (§11.3).

## 7. Data and upgrade

### 7.1 Same database, continued schema

The Rust version opens the existing `DATA_DIR/asn-blocker.db` and continues its schema history; it does not copy data
into a new file. On start it runs the migration chain:

1. Steps 1–5 exactly as in S-3.3 (including the v0 shapes, the prototype import S-3.6 and the column checks), so
   every released version upgrades.
2. **Step 6 and later** for the Rust version (contents below).
3. Before any pending step, a backup `asn-blocker.db.schema-v<N>.bak` via `VACUUM INTO`, **also for version-0
   databases** (fixes S-8.2), file mode 0600.
4. A database with a `user_version` newer than the binary knows: refuse to start with a clear message (fixes S-8.29).

Settings stay JSON-encoded key/value rows, with the same "stored null is null" rule (S-8.11).

### 7.2 Step 6 (first Rust migration)

- CrowdSec mode `docker` → mode unset; delete `docker_container`. The UI then asks for the LAPI connection
  (§7.5).
- Add settings for OIDC (§8.3) and a random `server_secret` (CSRF tokens, OIDC state cookies).
- Add a table for the desired state of the latest plan run, so "Apply this preview" applies exactly what was
  previewed (fixes U-6.9; §9).
- Mask notification URLs in old audit rows (S-8.4); rename the legacy audit action `proxy.names_learned` to
  `proxy.name_learned` (S-8.5).
- Remove dead secrets left by mode switches (S-8.16): `local_password_hash`/`local_user` when the mode is not local.

Anything else the build needs goes into steps 7+, each with a fixture test.

### 7.3 Main stays frozen until the switch

Until the Rust version replaces it, `main` gets no new features and no schema changes: only Renovate updates and
security fixes (owner's decision). Schema versions 6 and up belong to the Rust version. If a change to 0.7.x becomes
necessary anyway, it is made in both versions.

0.7.16 (released from `main` right away) refuses to start on a database whose `user_version` is newer than it knows,
with a message that names the backup to restore. This makes a rollback from 1.0 safe.

### 7.4 Rollback

0.7.15 and older do not check the schema version (S-8.29) and would start on a v6 database; 0.7.16 refuses (§7.3).
The release notes say: to roll back, stop the container, restore `asn-blocker.db.schema-v5.bak` over
`asn-blocker.db`, delete `asn-blocker.db-wal` and `asn-blocker.db-shm` if they exist, start 0.7.16. Changes made
under 1.0 are lost by a rollback.

- `asn-blocker.db.schema-v5.bak` always exists after an upgrade to 1.0: an upgrade that starts below schema 5 (from
  0.7.8 or older) copies the database to `schema-v<N>.bak` before its first step and to `schema-v5.bak` after step 5,
  before step 6.
- The `-wal` and `-shm` files must go: SQLite replays any `-wal` next to the database, so a leftover one from 1.0
  (container killed, no checkpoint) would be applied over the restored copy (0.7.16 then reads schema 6 or reports a
  malformed database). 1.0 writes the WAL back and closes all connections on a clean shutdown, so normally there is
  none.

### 7.5 Removed: Docker-socket mode

Installations that used it see "Connect CrowdSec" after the upgrade, with the steps for a LAPI machine account. The
release notes tell them to remove the `docker.sock` mount.

Decisions written in Docker mode came from `cscli` and are not recognised as asn-blocker's own by the LAPI client
(D-4.8). Step 6 therefore sets a flag `adopt_cscli_decisions`. The first successful LAPI apply after the upgrade
pushes the full desired state first and then deletes the decisions with origin `cscli`/`cscli-import` whose reason
is exactly asn-blocker's own reason (the same filter as the cleanup endpoint, D-4.6, but allowed for this one
adoption). The flag is cleared afterwards; the run log and audit log record how many were adopted.

### 7.6 Hard caps after the fix

D-11.3 removes the way confirmed runs could pass the hard caps (150,000 ranges, 2^29 IPv4 / 2^36 IPv6 addresses).
So that no installation loses its blocking through the fix, the caps become settings (Settings → Schedule &
safety, defaults as today), and step 6 raises them to the size of the last applied state plus 10 % where that state
is already above them. `migrate --dry-run` and the first-start log say when this happened.

### 7.7 What the user has to change in their Docker setup

Nothing is required: same image, volume, port, UID 10001, environment variables, hardening options. The release
notes list these optional or conditional changes at the top:

- If the Docker socket was mounted for CrowdSec: remove the mount, set up the LAPI connection.
- Maintenance commands change from `docker exec asn-blocker python -m app.cli <cmd>` to
  `docker exec asn-blocker asn-blocker <cmd>`.
- `mem_limit` can be lowered (the number goes in after measuring).
- For OIDC: register the redirect URI `<public URL>/auth/oidc/callback` at the identity provider.

## 8. Authentication

### 8.1 Modes

| Mode | How sign-in works | Status |
|---|---|---|
| Proxy header (SSO in front) | Trusted proxy sets a user header | kept, with fixes from H-8 |
| Local account | Username + password, scrypt | kept, with fixes from H-8 |
| **OpenID Connect** | Authorization Code flow with PKCE against any OIDC provider | **new** |

First start shows the setup page behind the setup token as today (H-3.8), now with three choices. Switching
modes later is possible in Settings → Sign-in & access, with a check that the person switching can still sign in
afterwards (as the proxy-header check today). `asn-blocker reset-auth` (CLI) returns to setup in every mode.

### 8.2 OIDC flow

- **Discovery** from the issuer URL (`/.well-known/openid-configuration`), JWKS cached, refetched on an unknown
  `kid` (rate-limited).
- **Authorization Code + PKCE (S256)**, `state` and `nonce` in a short-lived, signed, HttpOnly cookie
  (`asnb_oidc`, 10 minutes, SameSite=Lax because the callback is a cross-site top-level navigation).
- **Client types**: confidential (client secret, `client_secret_basic` or `client_secret_post`, whatever the
  provider advertises) and public (PKCE only).
- **ID token validation**: signature (RS256/ES256/EdDSA as advertised, never `none`, never HS* with the secret
  unless configured), `iss`, `aud` contains the client id, `azp` if several audiences, `exp`/`iat` with 60 s leeway,
  `nonce`. Claims from the userinfo endpoint are used when the ID token lacks the configured claims.
- **Who may sign in**: optional list of allowed usernames/e-mails and optional required group(s) from a configurable
  claim (default `groups`). If neither is set, setup requires an explicit tick "every account at this provider may
  sign in" and Settings shows a warning.
- **Username** shown in the UI and audit log: configurable claim (default `preferred_username`, then `email`, then
  `sub`).
- **Session**: our own session cookie (same `asnb_session`, same table) with the usual 12 h lifetime; no refresh
  tokens are stored. Logout ends our session and, if the provider has an `end_session_endpoint`, redirects there
  with `id_token_hint` and `post_logout_redirect_uri`.
- **Local fallback**: optional "also allow the local account" so a broken provider does not lock the owner out;
  off by default, the CLI `reset-auth` remains the documented way back in.
- **Errors** (provider unreachable, wrong client secret, denied user, clock skew) are shown on a sign-in error page
  with the reason and, for denied users, the username the provider sent; failed attempts go to the audit log.
- **Requirements**: a `public_url` must be set (the redirect URI is derived from it); the provider must be reachable
  from the container. Tested against a real provider in CI (Dex) and a fake provider in unit tests.

### 8.3 Settings for OIDC

`oidc_issuer`, `oidc_client_id`, `oidc_client_secret` (never shown again after saving, never exported, masked in
the audit log), `oidc_scopes` (default `openid profile email`), `oidc_username_claim`, `oidc_groups_claim`,
`oidc_allowed_groups`, `oidc_allowed_users`, `oidc_allow_any` (bool), `oidc_local_fallback` (bool).

### 8.4 CSRF and guard

- The Origin/Host check stays, using every `X-Forwarded-Host` line from trusted proxies (H-8.1), and a host
  allowlist from `public_url` when it is set (H-8.4).
- Every unsafe request also needs a CSRF token: HMAC-SHA256 over the session id (local/OIDC) or the user name and
  day (proxy mode), keyed with `server_secret`. htmx sends it as a header (read from a `<meta>` tag by our JS), plain
  forms as a hidden field.
- Security headers and limits from H-2 stay (CSP, 4 MiB body, no chunked bodies, cache rules).

### 8.5 Fixes carried into the rewrite (from H-8)

All lines of `X-Forwarded-For`/`-Host`/`-Proto` are joined in order (H-8.1). Local-mode setup no longer stores the
requesting peer as a trusted proxy (H-8.2). A trusted proxy name that stops resolving stops being trusted after the
cache lifetime (H-8.3). Failed sign-ins, lockouts and logouts are logged and audited (H-8.7). Setup and settings use
the same "exactly one non-blank value" rule for the user header as sign-in (H-8.6). Sessions are rotated on sign-in
(H-8.11). Logout cookie has the same attributes (H-8.10). Audit details are bounded and validated (H-8.13).
Access-log filtering matches the path exactly (H-8.14). Invalid UTF-8/JSON never causes a 500 (H-8.15).
Unauthenticated requests get 401 before body parsing (H-8.16). HEAD works on GET routes (H-8.18). The "No access"
page no longer reveals whether a guessed header name is the configured one (H-8.5). The remaining H-8 items are
handled in §9's table.

## 9. Domain logic

Behaviour as in D-1 to D-9, with these fixes (each gets a test that fails on the old behaviour):

| Ref | Fix |
|---|---|
| D-11.1, D-11.2, D-11.27 | Explain is computed by the same code path as the run (evaluation records why each range is in or out), so "Check IP" can no longer disagree with what is blocked, and it does no network I/O |
| D-11.3 | Confirmed runs skip only the relative checks they confirmed; hard caps (150k ranges, 2^29 / 2^36 addresses, zero check) always apply; address space is compared, not only counts |
| D-11.4 | Correct unit in the "grows from 0" message |
| D-11.5, D-11.6 | Decision lifetime must be ≥ 3 × interval (validated, migration raises lower stored values); lifetimes spread per decision, not per batch |
| D-11.7, D-11.8 | Plan runs fall back to the local applied state when LAPI is unreachable and run the sanity check, so a preview shows that an apply would stop; the preview cache is invalidated by every input it depends on |
| D-11.9, D-11.20, D-11.29 | Expired rules are inactive everywhere (counts, reports, check IP, Spamhaus list) |
| D-11.11 | Verify reports extra own decisions too |
| D-11.12 | Run start returns the run id; busy → 409 |
| D-11.13 | Separate tasks (§5.3); notifications deduplicated (same failure notifies once, then again on recovery and after 24 h) |
| D-11.14 | LAPI token lifetime from the login response; re-login on 401 |
| D-11.16 | Malformed LAPI data → typed error, not a panic |
| D-11.17, D-11.18 | Attackers: page through alerts until the stored id; detect an id reset (newest id < stored) and start over; fill a missing ASN from later alerts |
| D-11.21 | Country codes validated, not truncated |
| D-11.22 | Retries with backoff, no retry on 4xx; same policy for every provider |
| D-11.23 | Routing plausibility counts unique prefixes |
| D-11.35 | An unknown provider or vanished country stops runs with a message that names it and a direct fix in the UI (fail closed stays) |
| D-11.36 | Plan, preview and apply use the same VPN list version within one run window |
| H-8.19, D-11.31 | No-op writes do not mark the configuration as "not applied" |
| H-8.20–H-8.22 | Import normalises VPN countries, merges VPN modes, marks imported rules with origin `import` |
| H-8.23, S-8.21 | Deletes normalise their input; deleting something that does not exist says so |
| H-8.24 | Protect IP + ASN is one transaction (nothing saved if the ASN lookup fails) |
| H-8.25 | Throttles count only successful attempts |
| U-6.9 | "Apply this preview" applies the stored plan if the configuration has not changed since; otherwise it says so and offers a new preview |

Anything in the inventories' oddity lists not named here is either covered by the redesign (UI items) or kept as is
on purpose; the plan lists each item with its decision.

## 10. CLI

Same commands as H-5, called as `asn-blocker <command>`: `reset-auth`, `check-sources`, `trust-proxy`,
`untrust-proxy`, `protect` (with `--asn`, `--asn-exempt`, `--list`), plus `serve` (default when no command is
given), `healthcheck` (used by the image's HEALTHCHECK), `migrate --dry-run` (shows what an upgrade would do) and
`demo` (§11.3). All write commands are audited (fixes H-8.31).

## 11. Testing

### 11.1 Equivalence with the Python version

Before the Python code is removed, a generator script runs the Python engine on a set of fixed inputs (configs ×
fake source data, including the demo data and edge cases from the tests) and stores the resulting desired states and
explanations as golden files under `tests/golden/`. The Rust engine must produce the same output, except where a §9
fix changes it; those cases are listed in the golden manifest with the reason.

### 11.2 Migration fixtures

Databases at every schema shape from S-3.2 (prototype `config.json`, v0 of 0.2/0.4/0.7.3, v3, v4, v5 with every
kind of row), created by the Python code of the matching shape and committed as SQL dumps. The Rust migrator must
take each to the latest version and the result must match a field-by-field expectation. Plus: a v5 database migrated
and then opened by 0.7.16 after following the §7.4 steps (rollback test), once after a clean shutdown of 1.0 and once
with a leftover `asn-blocker.db-wal` from a 1.0 that was killed: 0.7.16 must start on schema 5 with the v5 data.

### 11.3 Demo mode and UI tests

`asn-blocker demo --data <dir> --port <port>` starts the real server with the fakes from §5.1, seeded with the same
kind of data as `tests/ui/server.py` (U-4.5), scheduler off, and a test-only endpoint `/__demo/state` (JSON, only in
demo mode) for assertions. The Playwright suite is rewritten for the new UI and covers at least what U-4.2 lists
today: accessibility (axe, every page, both themes), feedback behaviour, flows, layout at 320/768/1280 px, live
updates without DOM replacement, runs. Screenshots for the README come from the same demo data.

### 11.4 Integration tests in CI

- LAPI against a real CrowdSec container (as today's `lapi` job).
- OIDC against Dex in a container: sign-in, denied user, wrong secret, logout.
- The image: build for amd64 and arm64, Trivy scan, start, healthcheck, migrate a v5 fixture inside the container.

### 11.5 Unit tests

Every crate. Property tests (proptest) for prefix math and the Hilbert grid. The Python test files' invariants
(D-10) are each ported or replaced by an equivalent test; the plan maps them one by one.

## 12. Delivery

1. **Branch** `claude/rust-rewrite-179707868224691` from `main`. The Python code stays until the Rust version reaches
   parity, so the golden files can be generated; it is deleted in one commit at the end.
2. **Order**: workspace and CI skeleton → `asnb-net` and `asnb-store` (with migration fixtures) → sources and LAPI
   client → engine with golden tests → web shell with demo mode, auth incl. OIDC → UI prototype of Overview and
   Networks, shown to the owner → remaining pages → Playwright suite → image and CI → README and docs → removal of
   the Python code.
   **Prototype review** (builder's call): the two pages run in demo mode; the owner gets screenshots (light and
   dark, desktop and phone) and a clickable static export published as a private page they can open on the phone.
   Work on the other pages waits for their answer; work below the web layer continues meanwhile.
3. **Parallel work** by agents along the crate boundaries, each crate with its own tests passing before integration.
4. **After the build**: a full bug hunt (code review of the whole workspace at high effort, plus agents per crate) and
   a full security review (auth, CSRF, OIDC, SSRF in sources and notifications, input handling, container), findings
   fixed and documented in `docs/plans/`.
5. **Docs**: README rewritten for 1.0 (prerequisites, installation, sign-in modes incl. OIDC, how it works, upgrade
   from 0.7.x), `docs/*.md` updated, new screenshots. Style: short sentences, concrete numbers, every statement
   checked against the code.
6. **Release notes**: `CHANGELOG.md` entry 1.0.0, starting with "Before you update" (§7.7), then what changed.
7. **Pull request** as a draft to `main`. It is **not** merged automatically: the owner merges it when they decide to
   switch (their words: "when we merge it to main later").

## 13. Left to the builder

Module layout inside each crate, exact crate versions, the CSS, icon set (with a free licence), naming of templates
and routes beyond those stated, the exact wording of UI texts within the style rules of §6.4, how the plan splits the
work between agents.
