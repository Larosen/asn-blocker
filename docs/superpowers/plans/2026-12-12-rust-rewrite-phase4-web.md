# asn-blocker 1.0 – Phase 4: Web core Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver the HTTP server around the engine:
- sign-in in all three modes (proxy header, local, OpenID Connect);
- setup, guard, CSRF, SSE and plain endpoints;
- a layout shell for phase 5's pages;
- the binary's `serve`, CLI and `demo` subcommands;
- a Dex integration test in CI.

**Architecture:** `asnb-web` is an axum router over an `AppState`, which holds `Engine`, `Db`, the auth runtime state (throttle, hashing slots, DNS caches, OIDC metadata cache) and the template environment.

- **Middleware.** A single guard layer does the H-2 checks and adds the headers.
- **Identity.** Authentication is an extractor `Identity` that resolves the user once per request from the mode in the database.
- **Pages.** Pages are askama templates rendered into one layout. htmx and its extensions are vendored under `static/`.
- **Binary.** The binary wires the real fakes or real sources into the engine, runs migrations, logs the setup token, starts the scheduler and serves with graceful shutdown.

**Tech Stack:**
- Web: axum 0.8, tower-http (only where it fits the guard), askama, htmx 2 (+ idiomorph, sse, preload).
- Crypto: scrypt, hmac + sha2, rand.
- OIDC: openidconnect. Fallback: jsonwebtoken + own discovery, if openidconnect cannot use rustls-only reqwest 0.13.
- CLI: clap.
- Testing: tokio test-util, Dex container in CI.

**Spec:** `docs/superpowers/specs/2026-12-12-rust-rewrite-design.md`:
- §5.2, §5.3;
- §6.1, §6.5, §6.6 (shell and endpoints only; pages are phase 5);
- §7.7, §8 (all), §10;
- §11.3 (demo), §11.4 (Dex).

Behaviour reference: `docs/rewrite/inventory/03-http-auth.md` (H-0 to H-9).

## Global Constraints

Everything in the roadmap's Global Constraints (`docs/superpowers/plans/2026-12-12-rust-rewrite.md`), plus:

- **Listening and the HTTP surface:**
  - Listen on `0.0.0.0:8080`.
  - The peer address comes from the TCP connection only. axum's `ConnectInfo` is used; forwarding headers are parsed by our own code.
  - No `Server` header. No OpenAPI or docs endpoints.
- **Headers on every response, rejections and 500s included (H-2.2):**
  - CSP exactly `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`.
  - `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy: same-origin`, `Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=()`.
  - `Cache-Control`:
    - `no-store` on dynamic responses (pages, fragments, `/events`, `/export`, `/ranges/*`);
    - `no-cache` plus ETag on static files.
- **Request limits:**
  - Body at most 4 MiB = 4194304 bytes (413).
  - `Transfer-Encoding` on a request is refused (411).
  - A non-integer `Content-Length` is 400.
- **Request handling order:**
  - An unauthenticated request to a protected route gets 401/redirect before any body is read (H-8.16).
  - Invalid UTF-8, JSON or form input never gives a 500 (H-8.15).
  - HEAD works on every GET route (H-8.18).
- **Numeric limits stay exactly as H-9 lists them:**
  - Sign-in: 5 narrow / 20 wide attempts per 900 s; eviction 10000 → 9000; 2 hashing slots.
  - DNS: 8 + 2 reverse-lookup slots, 30 s caches, a 256-entry PTR cache, a 600 s learn interval.
  - Accounts and tokens: 12 h sessions; passwords of 12 to 1024 code points; a 144-bit setup token (`token_urlsafe(18)`, 24 characters); 256-bit session tokens (43 base64url characters).
  - SSE: retry 3000 ms, keep-alive 15 s, re-check 30 s, maximum age 3600 s.
- **Session cookie:**
  - Set as `asnb_session=<token>; HttpOnly; Max-Age=43200; Path=/; SameSite=Strict` plus `; Secure` behind HTTPS.
  - Logout sends the same attributes with `Max-Age=0` (H-8.10).
  - Sessions are rotated on sign-in: the presented old session row is deleted (H-8.11).
- **OIDC state cookie:** `asnb_oidc`, HttpOnly, SameSite=Lax, Max-Age=600, Path=`/auth/oidc`. Its value is HMAC-SHA256-signed with `server_secret`.
- **CSRF (spec §8.4):**
  - Every unsafe request (POST/PUT/PATCH/DELETE) needs the Origin/Host check and a CSRF token, as header `X-CSRF-Token` or form field `_csrf`.
  - Token = hex HMAC-SHA256(`server_secret`, `"s:" + session token hash`) in local/OIDC mode. In proxy mode it is HMAC over `"p:" + username + ":" + UTC day`, and the previous day's token is also accepted.
  - Before sign-in (setup, login), a pre-session token is used: HMAC over `"pre:" + a random value`, set in a 10-minute cookie `asnb_pre` (HttpOnly, SameSite=Strict).
- **Settings and secrets:**
  - Auth settings (`auth_mode`, `auth_user_header`, `trusted_proxies`, `local_*`, `oidc_*`, `public_url`, `server_secret`) are read with `settings::get_strict`. A damaged value is an error page, never a silent default (phase 1 carry-forward).
  - `oidc_client_secret` is never rendered back, never exported, never logged, and shown as `***` in audit rows.
- **No `unsafe-inline`:** no inline `<script>`, no `style=""` attribute in any template.
- **htmx config:** `allowEval: false`, `includeIndicatorStyles: false`, no `hx-on`.
- **External text in templates:** user names, header names, IdP error text and proxy names are auto-escaped (askama default). They are cut to 200 characters with `asnb_net::clean` before they go into logs or audit rows.
- **Audit:** every write through the web or the CLI writes exactly one audit row in the same transaction. Failed sign-ins, lockouts, logouts and OIDC denials are audited (H-8.7) with user `"-"` where none is known, and with `ip` in the detail.

## Review Focus

1. **Spoofed client IP behind a proxy that appends a separate `X-Forwarded-For` line.**
   - All lines are joined in order (H-8.1) and the right-most untrusted hop wins.
   - Test `xff_lines_are_joined` (Task 2): two lines `6.6.6.6` + `84.150.3.10` from a trusted peer give `84.150.3.10`.
2. **Identity provider unreachable, slow or returning garbage.**
   - Expected behaviour:
     - discovery and token calls have a 10 s deadline;
     - a bad JWKS, a wrong `alg`, an `alg: none` token, an expired token or a token outside the 60 s leeway, and a wrong `aud`, `iss` or `nonce` each end on the sign-in error page with a reason;
     - none of them panics or hangs.
   - Test `oidc_rejects_bad_tokens_and_slow_providers` (Task 6).
3. **Locking oneself out when switching sign-in mode or doing setup behind a proxy.**
   - A blank or duplicated user header must fail the lock-out check, just as it fails sign-in (H-8.6).
   - OIDC cannot be enabled without `public_url`, nor without an allow-rule or the explicit "any account" tick.
   - Test `mode_switch_refuses_lockout` (Task 7).
4. **A stopped container with open SSE streams.**
   - SIGTERM must end every stream and the server within 5 s.
   - `Db::close` runs, so no `-wal` is left.
   - Test `shutdown_ends_streams_and_closes_db` (Task 9).
5. **First start of 1.0 on a database written by 0.7.15.**
   - A session cookie issued by Python stays valid (the same SHA-256 hash).
   - A Python scrypt hash verifies (the S-4.1 vector).
   - The setup token is rotated on start only while `auth_mode` is unset.
   - The migration report is logged and stored as one audit row.
   - Test `first_start_on_python_data` (Task 9), using the phase 1 v5 fixture.

## Carried from phase 3

- `Engine::refresh_asn_names` and `Engine::collect_attackers` take a `user` and write an audit row
  (`names.refresh`, `attackers.refresh`), like `refresh_routing(user)`; the manual web actions call them (Task 8 adds
  the two POST routes `/settings/data/names` and `/attackers/refresh`, rate-limited to one per 30 s, counted only on
  success, H-8.25).
- `events::Load::Vpn` is never emitted: emit it when VPN lists are refreshed or remove the variant (Task 8).
- `selfprotect::protect_ip` bumps `config_rev` 2+N times in one transaction: collapse to one bump (Task 8 touches the
  protect route in phase 5; do the store change here, with a test).
- `Engine::set_routing_plausibility` moves behind the `test-support` feature (Task 10).
- The LAPI settings are read in both `run.rs` and `attackers.rs`: one `load_lapi(c)` helper (Task 9 wiring).
- Named time zones (Task 9) and the phase 1 carry-forwards are already in the tasks above.

---

### Task 1: Server skeleton, guard and shell

**Files:**
- Create:
  - `crates/asnb-web/src/{lib.rs,state.rs,guard.rs,error.rs,shell.rs,static_files.rs}`
  - `crates/asnb-web/templates/{layout.html,error.html,page_stub.html}`
  - `crates/asnb-web/static/` (vendored htmx 2, idiomorph, htmx-ext-sse, htmx-ext-preload with their licence files; Geist and Geist Mono woff2 copied from `app/static/`; `css/base.css` with design tokens; `js/csrf.js` reading the `<meta name="csrf-token">` into htmx's `htmx:configRequest`)
- Modify: `crates/asnb-web/Cargo.toml`, workspace `Cargo.toml` (new deps), `deny.toml` if a licence needs an exception
- Test: `crates/asnb-web/tests/guard.rs`

**Interfaces:**
- Consumes: `asnb_engine::Engine`, `asnb_store::Db`.
- Produces:
  - `pub struct AppState`, an `Arc` inside, `Clone`.
  - `AppState::new(engine: Engine, db: Db, cfg: WebConfig) -> AppState`.
  - `pub struct WebConfig { pub demo: bool, pub version: &'static str }`.
  - `pub fn router(state: AppState) -> axum::Router`.
  - `pub async fn serve(state: AppState, addr: SocketAddr, shutdown: impl Future<Output = ()> + Send + 'static) -> std::io::Result<()>`, which uses `into_make_service_with_connect_info::<SocketAddr>()`.
  - `pub enum WebError` → `IntoResponse`. It renders `error.html` for page requests and a short text fragment for htmx requests (`HX-Request: true`).
  - `shell::Page { title, nav: NavItem, body }` renders `layout.html`. The layout has:
    - a header with Check IP field placeholder;
    - nav groups from spec §6.2;
    - an apply-bar slot `<div id="apply-bar" hx-ext="sse" sse-connect="/events" sse-swap="apply-bar">`;
    - a toast region;
    - a skip link;
    - `<meta name="csrf-token">`.
  - Every §6.2 page route is registered and renders `page_stub.html` ("This page arrives in the next step") inside the layout, so phase 5 only replaces bodies.
  - Routes:

    | Route | Page |
    |---|---|
    | `/` | Overview |
    | `/rules/networks` | Networks |
    | `/rules/allow` | Allow & protect |
    | `/rules/allow/vpn` | VPN providers |
    | `/attackers` | Attackers |
    | `/watched` | Watched IPs |
    | `/runs`, `/runs/{id}` | Runs |
    | `/log` | Log |
    | `/settings`, `/settings/{tab}` | Settings |

- [ ] **Step 1: Write the failing test `guard_rejections_and_headers`** in `tests/guard.rs`. It builds the router with a temp `Db` and an `Engine` over the phase 3 fakes, then checks:
  - A POST with `Transfer-Encoding: chunked` gets 411. `Content-Length: abc` gets 400. `Content-Length: 4194305` gets 413. The body is not read.
  - Every response carries the six headers with exact values: 200, 404, 405, 411 and a forced 500 from a test-only route.
  - `HEAD /healthz` gets 200 with no body. `GET /healthz` gets `{"ok":true}`.
  - `GET /static/js/csrf.js` gets an ETag and `Cache-Control: no-cache`. A repeat with `If-None-Match` gets 304. `/static/../Cargo.toml` gets 404.
  - `GET /rules/networks` without setup redirects (303) to `/setup`.
  - There is no `Server` header.
- [ ] **Step 2: Run** `cargo test -p asnb-web --test guard`. Expected: FAIL (the crate is empty).
- [ ] **Step 3: Implement the files above.**
  - The guard is a `from_fn_with_state` middleware. Body limits come from `DefaultBodyLimit::max(4194304)` plus our own header checks before the handler.
  - Static files are served from `include_dir`-embedded bytes, so the binary is self-contained. The ETag is a hex SHA-256 prefix of the content.
  - The 500 handler uses `tower_http::catch_panic` and maps the panic to the error page, still with the headers.
- [ ] **Step 4: Run** the test again. Expected: PASS. Then run once: `cargo clippy -p asnb-web --all-targets -- -D warnings`, `cargo deny check`.
- [ ] **Step 5: Commit** `asnb-web: server skeleton, guard and layout shell`.

### Task 2: Trusted proxies, client IP and bounded DNS

**Files:**
- Create: `crates/asnb-web/src/net/{mod.rs,proxies.rs,resolve.rs}`
- Test: `crates/asnb-web/tests/proxies.rs`

**Interfaces:**
- Consumes: `AppState`, settings `TRUSTED_PROXIES`.
- Produces:
  - `pub fn normalize_proxy(entry: &str) -> Result<String, String>` (H-3.3 regex and examples).
  - `pub struct Peer { pub addr: IpAddr, pub trusted: bool }`.
  - `pub async fn peer(state, addr) -> Peer`.
  - `pub fn client_ip(peer: &Peer, headers: &HeaderMap, trusted: impl Fn(&str) -> bool) -> String`.
  - `pub fn forwarded_host(..) -> Option<String>`.
  - `pub fn is_https(headers) -> bool`.
  - `Resolver` (trait, with a real impl and a fake) holding a forward cache (30 s) and a PTR cache (30 s, 256 entries, 8 + 2 slots, one in-flight lookup per address, forward-confirmed).
  - `pub async fn learn_proxy_name(state, ip)`.

- [ ] **Step 1: Write the failing tests:**
  - `normalize_and_match`: the H-3.3 examples, plus an IPv4-mapped peer matching an IPv4 CIDR (unmapped first).
  - `xff_lines_are_joined`:
    - two XFF lines are joined in order;
    - the right-most untrusted hop wins;
    - an all-trusted chain gives the peer;
    - non-IP entries are returned as-is;
    - `X-Forwarded-Host` and `-Proto` also use every line;
    - an untrusted peer's XFF is ignored.
  - `names_expire_and_lookups_are_bounded`, with the fake resolver:
    - A name that stops resolving is untrusted after 30 s (H-8.3, which changes Python's keep-forever).
    - Nine slow PTR lookups: the ninth gets `None` and nothing is cached.
    - One address holds one slot.
    - Learning uses its own 2 slots, converts only an exact `/32` entry, never a public IP, and audits `proxy.name_learned` `{ip, name}`.
    - It runs only after a valid proxy sign-in, and only for single-address entries (H-8.37).
- [ ] **Step 2: Run** `cargo test -p asnb-web --test proxies`. Expected: FAIL.
- [ ] **Step 3: Implement.**
  - Real DNS uses `tokio::net::lookup_host`.
  - Reverse DNS uses `hickory-resolver` if it builds without OpenSSL; otherwise `dns-lookup` in `spawn_blocking`, guarded by the slot semaphores and `tokio::time::timeout`.
  - The fake resolver is `pub` behind the crate feature `test-support`, which demo mode also uses.
- [ ] **Step 4: Run** the test again. Expected: PASS.
- [ ] **Step 5: Commit** `asnb-web: trusted proxies, client IP from every forwarded line, bounded DNS`.

### Task 3: Identity, sessions and CSRF

**Files:**
- Create: `crates/asnb-web/src/auth/{mod.rs,identity.rs,session.rs,csrf.rs}`
- Modify: `crates/asnb-store/src/settings.rs`: add `AuthMode::Oidc` (stored `"oidc"`), and a `get_strict` round-trip test for it.
- Test: `crates/asnb-web/tests/identity.rs`

**Interfaces:**
- Consumes: Task 1 state, Task 2 `Peer`/`client_ip`, `asnb_store::sessions::{create,user_for,delete,delete_all}`.
- Produces:
  - `pub struct Identity { pub user: String, pub mode: AuthMode, pub session_hash: Option<String> }`, an extractor that answers:
    - 303 to `/setup` when setup is pending;
    - 303 to `/login` (local/OIDC) or the "No access" page (proxy) when there is no user;
    - for htmx requests, 401 with `HX-Redirect` instead of the redirect.
  - `pub async fn sign_in(state, user, mode, old_cookie: Option<&str>, https: bool) -> Result<HeaderValue, WebError>`: rotates the session and returns `Set-Cookie`.
  - `pub fn sign_out_cookie(https) -> HeaderValue`.
  - `pub fn csrf_token(state, ident: &Identity) -> String`.
  - `pub fn check_unsafe(state, req_parts, ident_or_pre) -> Result<(), WebError>`: does the Origin/Host check and the token check.
  - The Origin/Host check:
    - the expected host comes from the trusted `X-Forwarded-Host` (every line) or `Host`;
    - when `public_url` is set, its host is the only one allowed (H-8.4);
    - `Origin: null` is refused.

- [ ] **Step 1: Write the failing test `identity_and_csrf`.**
  - **Proxy mode:**
    - a trusted peer with exactly one non-blank header is signed in;
    - a duplicate, blank or untrusted header is not.
  - **Local mode:**
    - a session written by the Python format (`sha256(token)` hex) is accepted;
    - an expired one is not.
  - **Rotation:** signing in with an old cookie present deletes the old row.
  - **Logout cookie:** same attributes as the session cookie, with `Max-Age=0`.
  - **Unsafe requests:**
    - no token gives 403 "Missing CSRF token";
    - a wrong token gives 403;
    - a token from another session gives 403;
    - with the right token, an `Origin` from another host gives 403 and `Origin: null` gives 403;
    - with `public_url = https://asnb.example`, an Origin `https://evil.example` gives 403 even when `Host` matches it.
  - **Proxy-mode token:** yesterday's token is still accepted; a token from two days ago is refused.
  - **Pre-session:** login and setup posts with a valid `asnb_pre` token pass; posts without one get 403.
- [ ] **Step 2: Run** `cargo test -p asnb-web --test identity`. Expected: FAIL.
- [ ] **Step 3: Implement.**
  - Constant-time compares come from `subtle` or `hmac::Mac::verify_slice`.
  - The session TTL is 43200 s.
  - `user_for` is called with the engine clock.
- [ ] **Step 4: Run** the test again. Expected: PASS.
- [ ] **Step 5: Commit** `asnb-web: identity in three modes, rotated sessions, CSRF tokens`.

### Task 4: Local sign-in

**Files:**
- Create:
  - `crates/asnb-web/src/auth/{password.rs,throttle.rs}`
  - `crates/asnb-web/src/routes/login.rs`
  - `crates/asnb-web/templates/{login.html,account.html}`
- Test: `crates/asnb-web/tests/local.rs`

**Interfaces:**
- Produces:
  - `pub fn hash_password(pw: &str) -> String`.
  - `pub fn verify_password(pw: &str, stored: Option<&str>) -> bool`: always hashes, against the dummy if nothing is stored.
  - `Throttle` (H-3.7 buckets and eviction).
  - `HashSlots` (2 slots, non-blocking).
  - Routes:
    - `GET/POST /login`;
    - `POST /logout`;
    - `GET/POST /account/password`.

    The account page is a small form. Phase 5 links it from Settings.

- [ ] **Step 1: Write the failing test `local_sign_in`:**
  - **Hashing:**
    - the S-4.1 vector verifies;
    - 1024 × `"ä"` round-trips;
    - a wrong format returns `false`.
  - **Login:**
    - the right credentials set the cookie and audit `login {ip}`;
    - a wrong password gives 401 with the page text "Wrong username or password" and audits `login.failed {ip, user}`, the user cut to 64 characters;
    - the 6th attempt within 900 s is refused with 429 "Too many failed attempts, please try again later" and audits `login.locked` once per bucket per window;
    - `/64` and `/48` buckets apply to IPv6;
    - eviction keeps a locked bucket;
    - with both hashing slots held (test hook), the answer is 429 "Too many concurrent sign-in attempts, please try again" and no attempt is counted.
  - **Logout:** audits `logout` and clears the cookie.
  - **Password change:**
    - a wrong current password gives 400 and counts toward the `account:<user>` bucket;
    - success stores the new hash and deletes all sessions in one transaction (H-8.30), audits `account.password`, and redirects to `/login`.
  - **Mode:** in proxy mode, `/login` shows "Local sign-in is not enabled".
- [ ] **Step 2: Run** `cargo test -p asnb-web --test local`. Expected: FAIL.
- [ ] **Step 3: Implement.** Scrypt runs in `spawn_blocking` with N=2^15, r=8, p=1 and 64 bytes. The throttle sits behind a `std::sync::Mutex` and is never held across an await.
- [ ] **Step 4: Run** the test again. Expected: PASS.
- [ ] **Step 5: Commit** `asnb-web: local sign-in with throttle, hashing slots and audited failures`.

### Task 5: Setup and "No access"

**Files:**
- Create:
  - `crates/asnb-web/src/routes/setup.rs`
  - `crates/asnb-web/src/auth/setup_token.rs`
  - `crates/asnb-web/templates/{setup.html,no_access.html}`
- Test: `crates/asnb-web/tests/setup.rs`

**Interfaces:**
- Produces:
  - `pub fn new_setup_token(state) -> Result<String, WebError>`: stores the SHA-256 hash and returns the token.
  - Routes:
    - `GET/POST /setup`;
    - `GET /no-access`.
  - The setup form offers three modes:
    - **Proxy:** user header and trusted proxies.
    - **Local:** username and password.
    - **OIDC:** issuer, client id, client secret, scopes, allowed users, allowed groups, groups claim, the explicit "any account at this provider may sign in" tick, and local fallback.
  - The trusted-proxy field is only sent and stored in proxy mode (H-8.2).
  - OIDC setup stores the settings and then sends the browser through the OIDC flow (Task 6). The mode is set only after a successful first sign-in. Until then, setup stays pending, and the token stays valid for 30 minutes after the OIDC attempt starts.

- [ ] **Step 1: Write the failing test `setup_flow`:**
  - A wrong token gives 403 "Wrong setup token (see the container log)". It is not throttled: 20 tries still give 403.
  - Once set up, the answer is 409 "Already set up".
  - Proxy mode with a blank or duplicated user header on the setup request is refused with the lock-out text (H-8.6).
  - A reserved header name is refused. The list is H-3.10 plus `proxy-authorization`, `transfer-encoding`, `expect`, `range`, `keep-alive`, `true-client-ip`, `cf-connecting-ip`, `x-forwarded-server` and anything starting with `if-` (H-8.9).
  - In local mode:
    - a password under 12 code points is refused;
    - success signs in;
    - the peer is not stored as a trusted proxy.
  - The token is single use.
  - **"No access":**
    - it shows the peer IP and name, whether the peer is trusted, and the header names received;
    - it never shows header values;
    - it never says whether the configured header was present (H-8.5);
    - its CLI hints read `docker exec asn-blocker asn-blocker trust-proxy …` and `… reset-auth`.
  - Setup is audited `setup.auth {mode}`.
- [ ] **Step 2: Run** `cargo test -p asnb-web --test setup`. Expected: FAIL.
- [ ] **Step 3: Implement.** The setup hash runs inside a hashing slot (H-8.8). The audit detail stores the mode only.
- [ ] **Step 4: Run** the test again. Expected: PASS.
- [ ] **Step 5: Commit** `asnb-web: setup in three modes and a No access page without oracles`.

### Task 6: OpenID Connect

**Files:**
- Create:
  - `crates/asnb-web/src/oidc/{mod.rs,provider.rs,flow.rs,fake.rs}`
  - `crates/asnb-web/templates/signin_error.html`
- Test: `crates/asnb-web/tests/oidc.rs`

**Interfaces:**
- Produces:
  - `Provider` (discovery document + JWKS, cached; a JWKS refetch on an unknown `kid` at most once per 60 s).
  - `pub async fn discover(http, issuer) -> Result<Provider, OidcError>`.
  - Routes:
    - `GET /auth/oidc/start` (also used by the login page button);
    - `GET /auth/oidc/callback`;
    - `POST /logout`, which ends the OIDC session and redirects to `end_session_endpoint` with `id_token_hint` and `post_logout_redirect_uri = public_url`.
  - `pub enum OidcError`, whose `Display` texts are shown on the error page. Variants:
    - `Unreachable`;
    - `BadResponse`;
    - `WrongSecret`;
    - `Denied { username }`;
    - `InvalidToken(&'static str)`;
    - `NotConfigured`;
    - `StateMismatch`.
  - `oidc::fake::FakeProvider`: an axum app on a random port with RS256 keys, configurable claims, delays and faults. It is used by the tests and by demo mode, behind the `test-support` feature.

- [ ] **Step 1: Write the failing tests.**
  - **`oidc_sign_in`:**
    - **Happy path:**
      - start sets `asnb_oidc` and redirects with `code_challenge_method=S256`, `state` and `nonce`;
      - the callback exchanges the code: `client_secret_basic` when the provider advertises it, `client_secret_post` otherwise, no secret for a public client;
      - the username comes from `preferred_username` → `email` → `sub`, or from the configured claim;
      - userinfo fills missing claims;
      - a session is created and `login {ip, mode: "oidc"}` is audited.
    - **Access rules:**
      - an allowed user and an allowed group both pass;
      - a user outside both lists is denied with `Denied { username }`, shown on the page and audited `login.denied`.
    - **Logout:** redirects to `end_session_endpoint`.
    - **Fallback:** local fallback works only when enabled.
  - **`oidc_rejects_bad_tokens_and_slow_providers`**, each case ending on the error page with no session:
    - `alg: none`;
    - HS256 signed with the client secret;
    - a wrong `iss`, `aud` or `nonce`;
    - several audiences without `azp`;
    - `exp` 61 s in the past;
    - `iat` 61 s in the future;
    - an unknown `kid` (one JWKS refetch, then fail);
    - a JWKS that is not JSON;
    - discovery taking 11 s (paused time), which gives `Unreachable` after the 10 s deadline;
    - a 401 from the token endpoint, which gives `WrongSecret`;
    - a mismatched or expired `state`;
    - a replayed callback.
- [ ] **Step 2: Run** `cargo test -p asnb-web --test oidc`. Expected: FAIL.
- [ ] **Step 3: Implement.**
  - **Library:** use `openidconnect` with a custom async HTTP client over the project's reqwest (rustls).
    - If its dependency tree pulls OpenSSL or a second reqwest major, implement discovery, token exchange and validation with `jsonwebtoken` instead, and note that in the report.
  - **Outbound HTTP:**
    - allowed: private addresses (the provider may be on the Docker network);
    - refused: link-local, multicast and unspecified addresses, the same rule as the LAPI URL (SSRF, H-7);
    - redirects: not followed;
    - responses: capped at 1 MiB.
  - **Redirect URI:** `<public_url>/auth/oidc/callback`.
- [ ] **Step 4: Run** the tests again. Expected: PASS.
- [ ] **Step 5: Commit** `asnb-web: OpenID Connect sign-in with PKCE and strict token checks`.

### Task 7: Sign-in settings and mode switching

**Files:**
- Create: `crates/asnb-web/src/routes/access.rs`
- Test: `crates/asnb-web/tests/access.rs`

**Interfaces:**
- Produces: `pub async fn save_access(state, ident, req: AccessForm, ctx: &RequestCtx) -> Result<(), WebError>`, behind `POST /settings/access`. Phase 5 builds the form markup on the Settings page. This task ships a plain form in `page_stub` style so the flow is testable.
- `AccessForm`:
  - `mode`;
  - proxy fields;
  - `public_url`;
  - OIDC fields:
    - an empty `oidc_client_secret` keeps the stored one;
    - the secret is reused only while issuer and client id are unchanged, as with the LAPI password rule.
- Lock-out rules:
  - **Switch to proxy:** the current request must come from a trusted peer with exactly one non-blank header.
  - **Switch to OIDC:**
    - `public_url` must be set;
    - an allow-rule or the explicit tick is required;
    - discovery must succeed now;
    - the switch only takes effect after a successful OIDC sign-in in this browser (the same pending state as setup). Meanwhile the old mode stays active.
  - **Switch to local:** needs a password if none is stored.
  - **Every save:** audits `settings.access` with the secret shown as `***`. Sessions of other modes are deleted on a mode change.

- [ ] **Step 1: Write the failing test `mode_switch_refuses_lockout`** covering each rule above, the kept or cleared secret, and the audit row content without the secret.
- [ ] **Step 2: Run** `cargo test -p asnb-web --test access`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the test again. Expected: PASS.
- [ ] **Step 5: Commit** `asnb-web: sign-in settings with lock-out checks`.

### Task 8: SSE and plain endpoints

**Files:**
- Create: `crates/asnb-web/src/routes/{events.rs,ranges.rs,transfer.rs}`
- Test: `crates/asnb-web/tests/endpoints.rs`

**Interfaces:**
- Consumes: `Engine::events()`, store `runs::applied`, `policies`, `watch`.
- Produces:
  - **`GET /events`:**
    - Format: `retry: 3000`; `event: state` with JSON data `{rev, applied_rev, running, run, version}`; one `event: apply-bar` per change carrying the rendered apply-bar fragment (a minimal template now, finished in phase 5); keep-alive every 15 s.
    - Changes are driven by `Events` (no polling ticks).
    - Lifetime:
      - the identity is re-checked every 30 s;
      - the stream ends at 3600 s;
      - in proxy mode the re-check also ends the stream when the peer stops being trusted;
      - the stream ends on server shutdown via a `CancellationToken` in `AppState`.
  - **`GET /ranges/ban.txt` and `GET /ranges/captcha.txt`** (H-4.3 format); `/api/ranges/{kind}.txt` answers 308 to the new path.
  - **`GET /export`:** version 2 is a superset of version 1. It adds:
    - `vpn_modes` always;
    - `lists`, e.g. `{"spamhaus_asndrop": {...}}`;
    - per rule `origin`.

    Document the format in `docs/export-format.md`.
  - **`POST /import`:** multipart upload, accepts versions 1 and 2:
    - everything is validated before any write, and written in one transaction;
    - VPN countries are upper-cased (H-8.20);
    - modes are merged (H-8.21);
    - rules get origin `import` (H-8.22);
    - an own-network hit needs a confirm field;
    - one `import` audit row.

- [ ] **Step 1: Write the failing test `events_and_transfer`:**
  - **Events:**
    - The stream starts with the state.
    - A config bump sends a new state within 100 ms (paused time).
    - Keep-alive arrives at 15 s.
    - Logout makes the stream end at the next 30 s re-check.
    - 3600 s ends the stream.
    - Cancelling the shutdown token ends the stream at once.
  - **Ranges:**
    - The files match the applied state.
    - The old path redirects.
  - **Export and import:**
    - A Python export fixture (copied from `tests/` data of 0.7.15) imports.
    - Export → import → export is stable.
    - A malformed VPN entry gives a 400 page or fragment and writes nothing.
    - A lowercase country is kept.
    - A partial `vpn_modes` merges.
    - Imported rules have origin `import`.
    - Imported rules are audited once.
- [ ] **Step 2: Run** `cargo test -p asnb-web --test endpoints`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the test again. Expected: PASS.
- [ ] **Step 5: Commit** `asnb-web: live events, ranges and export/import`.

### Task 9: Binary: serve, CLI, logging, shutdown

**Files:**
- Modify: `crates/asn-blocker/src/main.rs`.
- Create: `crates/asn-blocker/src/{serve.rs,cli.rs,logging.rs,wiring.rs}`.
- Tests: `crates/asn-blocker/tests/{cli.rs,serve.rs}`.

**Interfaces:**
- Consumes: everything above. The engine parts are the real `HttpSources`, `LapiClient` factory, `HttpNotifier` and system `Env`.
- Produces:
  - Subcommands:
    - `serve` (the default);
    - `healthcheck` (GET `http://127.0.0.1:8080/healthz` with a 4 s timeout; exit 0 only on 200);
    - `migrate --dry-run` (prints the steps and notes that would run, from a copy of the DB in a temp dir);
    - `reset-auth`;
    - `trust-proxy <entry>`;
    - `untrust-proxy <entry>`;
    - `protect [IP] [--asn|--asn-exempt] [--list]`;
    - `check-sources`;
    - `demo` (Task 10).
  - CLI output texts follow H-5, with `python -m app.cli` replaced by `asn-blocker`. All write commands are audited with user `cli`: `auth.reset`, `proxy.trust` (only when added), `proxy.untrust`, `protect.add` (H-8.31).
  - `reset-auth` works in every mode and deletes all sessions.
  - Logging:
    - `LOG_FORMAT=json` gives the H-2.3 JSON lines;
    - an invalid `LOG_LEVEL` logs a warning and uses `info` (H-8.35);
    - reqwest, hyper and h2 are forced to `warn`;
    - the access log skips exactly the path `/healthz` (H-8.14).
  - Startup order:
    1. open and migrate the DB;
    2. log every `MigrationReport` note and store them as one `migrate` audit row (phase 1 carry-forward);
    3. if `auth_mode` is unset, create a setup token and log it at WARN as `Initial setup: setup token = <token>`;
    4. `engine.startup()`;
    5. spawn the scheduler;
    6. serve.
  - Named time zones: `TZ` with an IANA name resolves via `jiff` with bundled tzdb (phase 3 carry-forward). The engine's `Env` takes a `jiff::tz::TimeZone`. Adjust the `with_tz` in `asnb-engine/src/env.rs` in the same commit.
  - SIGTERM or SIGINT:
    - cancels the shutdown token, which ends SSE;
    - stops the scheduler;
    - waits up to 5 s for in-flight requests and the current run's push to reach a safe point (an apply is not cancelled; the wait is bounded at 5 s);
    - calls `Db::close`.

- [ ] **Step 1: Write the failing tests:**
  - `cli_commands` (one temp data dir, run in sequence):
    - `reset-auth` prints a working token;
    - `trust-proxy` and `untrust-proxy` work, with the usage errors and exit 1;
    - `protect --list`;
    - `protect 8.8.8.8 --asn` with the fake lookup via `ASNB_FAKE_SOURCES=1`, a hidden test switch that is compiled only with the `test-support` feature;
    - each write leaves one audit row;
    - `migrate --dry-run` on the v5 fixture changes nothing on disk;
    - an unknown command prints usage and exits 2 (clap).
  - `first_start_on_python_data`:
    - start `serve` on a copy of the v5 fixture with a Python session row and the S-4.1 hash;
    - `GET /` with that cookie is signed in;
    - the migration audit row exists;
    - there is no setup token in the log, because the fixture is set up.
  - `shutdown_ends_streams_and_closes_db`:
    - start `serve` on a random port (`ASNB_LISTEN` test-only override) and open `/events`;
    - send SIGTERM;
    - the process exits 0 within 5 s;
    - no `asn-blocker.db-wal` remains.
- [ ] **Step 2: Run** `cargo test -p asn-blocker`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test -p asn-blocker` and `cargo test -p asnb-engine`, the latter for the TZ change. Expected: PASS.
- [ ] **Step 5: Commit** `asn-blocker: serve, CLI, logging and graceful shutdown`.

### Task 10: Demo mode and Dex in CI

**Files:**
- Create:
  - `crates/asn-blocker/src/demo.rs`
  - `crates/asnb-web/src/routes/demo.rs` (only with `WebConfig.demo`)
  - `ci/dex/config.yaml`
  - `crates/asnb-web/tests/dex_live.rs` (`#[ignore]`)
- Modify: `.github/workflows/<the rust workflow>` (add an `oidc` job next to `lapi`)

**Interfaces:**
- Produces:
  - `asn-blocker demo --data <dir> --port <port> [--auth local|proxy|oidc]`:
    - the real server over `FakeSources`, `FakeLapi`, a fake notifier, a fake resolver and, for `--auth oidc`, the in-process `FakeProvider`;
    - seeded with the same kind of data as `tests/ui/server.py` (read that file and port its seed);
    - scheduler off;
    - the local account `admin` / `demo-password-1`, printed on start.
  - `GET /__demo/state` returns JSON with rev, applied_rev, running, the last run, counts per table and the last 20 audit actions. It exists only in demo mode and is 404 otherwise.
  - Dex config:
    - a static client `asn-blocker` (confidential);
    - users `alice` (group `admins`) and `bob` (no group);
    - the issuer `http://127.0.0.1:5556/dex`.

- [ ] **Step 1: Write the tests:**
  - `demo_mode_serves_seeded_data` in `crates/asn-blocker/tests/serve.rs`:
    - start demo on a random port;
    - sign in;
    - `/__demo/state` has the seeded counts;
    - in a normal `serve`, `/__demo/state` is 404.
  - `dex_live` (`#[ignore]`):
    - alice signs in (driven by reqwest with a cookie jar, posting Dex's login form);
    - bob is denied with `login.denied`;
    - a wrong client secret gives `WrongSecret`;
    - logout redirects to Dex.
- [ ] **Step 2: Run** `cargo test -p asn-blocker --test serve demo_mode_serves_seeded_data`. Expected: FAIL.
- [ ] **Step 3: Implement** the demo wiring and the CI job:
  - The job starts the `ghcr.io/dexidp/dex` container, pinned by digest, with the config.
  - Then it runs `cargo test -p asnb-web --test dex_live -- --ignored`.
  - It checks for the line `test result: ok. 1 passed; 0 failed`, like the lapi job.
- [ ] **Step 4: Run** the demo test locally. Expected: PASS. The Dex job is checked in CI.
- [ ] **Step 5: Commit** `asn-blocker: demo mode; CI signs in against Dex`.

### Task 11: Phase wrap-up

- [ ] Push. Confirm CI is green, including the `oidc` job.
- [ ] Move phase 4's carried-forward lines in the roadmap to done. Add new carry-forwards for phases 5–7.
- [ ] Write the phase 5 plan (`2026-12-12-rust-rewrite-phase5-ui.md`), then start its prototype tasks (Overview and Networks). Stop at the owner review gate (spec §12).
