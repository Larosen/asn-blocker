# Security audit – 2026-12-08

Focused, source-first review of asn-blocker for a publicly reachable deployment (guidance mode of the
security-audit skill: one report, no full six-phase artifact set). Scope: authentication and sessions, CSRF,
input validation, SSRF, injection, secrets handling, container hardening, unsafe defaults.
Reviewed: `app/` (all modules), `Dockerfile`, `docker-compose.yml`, README/SECURITY/docs. Local checks only
(`TestClient`, scratch scripts); no live endpoint was probed.

## Attack surface

Unauthenticated: `GET /`, `/static/*`, `GET /healthz`, `GET /api/session`, `POST /api/setup/auth`,
`POST /api/login`, `POST /api/logout`. Every other route sits on a router with `Depends(require_user)`; a local
sweep of all router paths without a session returned 401 for every one of them.

## Confirmed findings

### 1. Unauthenticated thread and memory exhaustion via reverse DNS – Medium – fixed

- **Who / what:** any client that reaches the app directly while it is not set up yet, or in proxy mode
  without a valid sign-in (the "No access" page). `GET /api/session` → `auth.denied_details()` /
  `auth.reverse_name(peer)`.
- **Control crossed:** the container's resource limits (`pids_limit: 128`, `mem_limit: 256m` in the documented
  compose file) and availability of the scheduler and every other thread-using part of the app.
- **Cause:** each uncached peer address started a lookup thread with no upper bound; after a 1 s join the
  thread kept running for as long as the PTR lookup took. The forward confirmation of the PTR name ran in the
  request thread without timeout, and each PTR name was stored in `_names` (the trusted-proxy name cache), which
  has no size bound.
- **Evidence:** 400 parallel requests from distinct IPv6 addresses (one /64 is enough to supply them) with a 5 s
  PTR delay left **200** lookup threads alive at once; after the fix the peak is bounded (8 lookup slots).
- **Preconditions:** the port is reachable without the proxy (docs advise against it) or setup is not yet done;
  attacker controls reverse DNS of its address range. Hence medium, not high.
- **Fix:** commit "Bound reverse DNS lookups of unauthenticated requests": `auth.MAX_LOOKUPS = 8` concurrent
  lookups via a non-blocking `BoundedSemaphore` (no slot → no name, nothing cached); PTR and forward check run
  in the same timed thread; PTR names no longer enter `_names`. Follow-up after review, commit "Reverse lookups:
  one slot per address, own slots for proxy-name learning": requests for the same address share the running
  lookup (one address holds at most one slot), and proxy-name learning (`learn_proxy_name`, only after a valid
  proxy sign-in) uses two slots of its own.
  Tests: `tests/test_api.py::test_reverse_lookups_are_bounded`, `test_one_address_holds_one_lookup_slot`,
  `test_proxy_name_is_learned_while_lookups_are_saturated`.
- **Residual risk (accepted):** a client with at least 8 addresses (e.g. one IPv6 /64) and slow reverse DNS can
  still keep the 8 shared slots busy. The only effect is cosmetic: the setup and "No access" pages show no
  `peer_name` for new addresses while the slots are busy. Threads, memory, sign-in and proxy-name learning are no
  longer affected. Finding closed.

## Checked and found sound

- **Proxy auth:** the user header is accepted only from trusted peers (`--no-proxy-headers` keeps
  `request.client` the real peer), must occur exactly once, reserved header names are refused, and setup/settings
  refuse values that would lock the current request out. Name learning only after a real proxy sign-in.
- **Local auth:** scrypt (n=2^15) with constant work for unknown users, constant-time username compare, attempts
  counted before the check (5/15 min per IP, IPv6 per /64 and 20 per /48), two hashing slots taken before an
  attempt is counted, bounded throttle memory. Session tokens 256-bit, stored hashed, `HttpOnly`,
  `SameSite=Strict`, `Secure` behind HTTPS; password change drops all sessions; setup token 144-bit, hashed,
  rotated.
- **CSRF:** every state-changing `/api/` request needs `X-Requested-With: asn-blocker` (forces a preflight; no
  CORS is configured) and a matching `Origin` when present (`null` is rejected).
- **Headers:** strict CSP (`default-src 'none'`, no inline script), `frame-ancestors 'none'`, nosniff,
  `no-referrer`, `no-store` on the API; no OpenAPI/docs endpoints. Request bodies capped at 4 MiB, chunked
  bodies refused.
- **XSS:** the UI renders through Preact/htm (escaped); no `innerHTML`/`eval` outside the vendored libraries;
  external text (AS names, VPN lists, CrowdSec alerts) is also passed through `sources.clean()` for logs.
- **Injection:** SQL is parameterised; the few f-string fragments are fixed column/table names. Docker legacy
  mode uses argument lists (no shell). Run-log and stdout lines are stripped of control/bidi characters.
- **SSRF (outbound fetches):** source downloads are fixed HTTPS URLs, size- and time-limited, redirects only to
  HTTPS on the same host. Notification targets are resolved once, refused if link-local/multicast/unspecified
  (also IPv4-mapped), and the connection is pinned to the checked address (no DNS rebinding); TLS name
  verification stays on the original host.
- **Secrets:** LAPI password and notification token are never returned to the browser, the notification URL is
  masked, the stored token is only reused for the same scheme/host/port, the LAPI password only for the same URL
  and machine; database and routing table are 0600 under umask 077; `httpx` request logging is silenced.
- **Container:** non-root UID 10001, pip removed, setuid/setgid bits stripped, `PYTHONNOUSERSITE`, base image and
  dependencies pinned by digest/hash, single worker, no published port in the compose example, read-only root,
  `cap_drop: ALL`, `no-new-privileges`, memory/pids limits.

## Observations, not fixed (no boundary crossed or admin-only)

- **LAPI URL rebinding (admin-only):** the LAPI URL is checked against link-local targets only when it is saved;
  the LAPI client resolves it again on every request. Only a signed-in administrator can set it, and
  administrators hold all rights anyway (SECURITY.md: no roles).
- **Metadata endpoints outside link-local:** the notification/LAPI target check blocks link-local ranges as
  documented; some cloud metadata services live elsewhere (e.g. AWS IPv6 IMDS `fd00:ec2::254`, Alibaba
  `100.100.100.200`). Admin-configured only; deliberately allows internal services such as `http://ntfy`.
- **Blocking DNS in the async middleware:** for POSTs with an `Origin` header from a trusted peer, a trusted proxy
  *name* is resolved synchronously (cached 30 s). Only configured names are resolved; no attacker-controlled
  input reaches it.
- **Throttle key behind a proxy that passes client `X-Forwarded-For` through unchanged:** the rightmost
  untrusted entry is used, which is correct for appending proxies (Traefik, nginx `$proxy_add_x_forwarded_for`,
  Pangolin). A proxy that forwards the client's header verbatim would let a client choose its throttle bucket –
  proxy configuration, outside this repository.
