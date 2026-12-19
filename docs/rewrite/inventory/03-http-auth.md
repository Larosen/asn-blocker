# 03 – HTTP surface, authentication and authorization (asn-blocker 0.7.15)

This is the spec for reimplementing the HTTP layer of asn-blocker. It is based on the code on `main` at commit
`351af30`, version `0.7.15` (`app/__init__.py`). Sources: `app/main.py`, `app/auth.py`, `app/api/*.py`,
`app/cli.py`, `app/logs.py`, `app/events.py`, the store modules the routes call, the tests, and the docs.
Behaviour marked **(verified)** was checked against the running Python app with FastAPI's TestClient (the pinned
`requirements.txt` in a scratch venv; the repo was not changed).

Notation: `file:line` refers to the Python source. "ts" means a Unix timestamp in seconds, as a JSON float. "CC" means a
two-letter upper-case country code.

---

## 0. Conventions every route shares

### 0.1 Server and transport
- uvicorn command line (Dockerfile:35-36): `uvicorn app.main:app --host 0.0.0.0 --port 8080 --workers 1 --no-server-header --no-proxy-headers --timeout-graceful-shutdown 5`.
  - **One worker only.** The scheduler thread, the SSE change counter (`events.py`), the login throttle, the
    notification-test fingerprints and the DNS caches all live in process memory.
  - `--no-proxy-headers`: `request.client.host` is always the real TCP peer. `X-Forwarded-*` headers are only
    evaluated by the app itself (§3.3). `request.url.scheme` is therefore always `http` behind a TLS proxy.
  - No `Server` header. A `Date` header is sent (uvicorn default).
  - Open SSE streams must not block a stop: there is a 5 s graceful-shutdown timeout.
- Port 8080, IPv4 only (`0.0.0.0`). No TLS in the app.
- Docker `HEALTHCHECK` (Dockerfile:31-32): `GET http://127.0.0.1:8080/healthz` every 30 s, timeout 5 s (4 s client
  timeout), start period 20 s. Healthy if and only if the status is 200.
- FastAPI is created with `docs_url=None, redoc_url=None, openapi_url=None`, so `/docs`, `/redoc` and
  `/openapi.json` return 404 (`test_security_headers_and_no_docs`).

### 0.2 Response format and errors
- JSON responses are compact UTF-8 (`ensure_ascii=False`, separators `,` and `:`), `Content-Type: application/json`.
  The SSE `data:` payload is the exception: Python `json.dumps` defaults, i.e. `", "` and `": "`.
- Error body for every error raised by the app: `{"detail": "<message>"}`. The single exception is the own-network
  409 (§4.4), where `detail` is an object.
- Validation errors are 422 with `{"detail": [ {"type", "loc", "msg", "input", "ctx"?}, ... ]}` (Pydantic v2
  format). `loc` is e.g. `["body", 0, "action"]`, `["query", "limit"]` or `["path", "run_id"]`. The UI shows
  `msg` and strips a leading `"Value error, "` (`static/js/lib.js:132`). Custom validator messages appear as
  `"Value error, <text>"`.
- Framework defaults **(verified)**:
  - Unknown path: 404 `{"detail":"Not Found"}`.
  - Known path with the wrong method: 405 `{"detail":"Method Not Allowed"}`, with an `Allow:` header (e.g.
    `Allow: GET`).
  - A path with a trailing slash (e.g. `/api/asns/`) gets a 307 redirect. `Location` is the absolute URL without
    the slash, built from the Host header with scheme `http`.
  - `HTTPException(404)` with no message gives `{"detail":"Not Found"}`.
  - **HEAD is not answered on API routes, `/` or `/healthz`: they return 405.** Only `/static/*` supports HEAD.
  - JSON bodies are only parsed with `Content-Type: application/json`. Any other content type, or none, gives 422
    `model_attributes_type`.
  - Unknown JSON object keys are ignored everywhere (Pydantic `extra=ignore`). Numbers are coerced in lax mode:
    `"64500"` and `true` are accepted for an int field, and `1.0` for `Literal[1]`; `1.5` is rejected for an int,
    and `"1"` is rejected for `Literal[1]`.
  - Boolean query params (`confirm_own`) accept `1/0/true/false/t/f/yes/no/y/n/on/off` (case-insensitive);
    anything else gives 422.
- Order of checks for one request:
  1. the global guard (§2): CSRF, Origin, Transfer-Encoding, Content-Length;
  2. routing: 404, 405 or 307;
  3. malformed JSON syntax: 422 `json_invalid`. **This happens before authentication**, so an unauthenticated
     request with broken JSON gets 422, not 401 (verified);
  4. the `require_user` dependency on protected routers: 409 or 401;
  5. path, query and body validation: 422;
  6. the handler.

  For the public routes (`/api/setup/auth`, `/api/login`), body validation (5) comes before handler checks such as
  "already set up" or "local login not enabled".
- Unhandled exceptions become 500 `{"detail":"Internal error"}`, still carrying the security headers, and are logged
  with a traceback (`main.py:69-73`).

### 0.3 Authorization levels
- **Public** (no sign-in): `GET /`, `GET /static/*`, `GET /healthz`, `GET /api/session`, `POST /api/setup/auth`,
  `POST /api/login`, `POST /api/logout`.
- **Signed in**: every other `/api/*` route. They sit on routers with `dependencies=[Depends(require_user)]`
  (`api/deps.py:7-13`). `require_user`:
  - no `auth_mode` set (initial setup not done): **409** `"Initial setup not completed"`;
  - `auth.current_user(request)` is None: **401** `"Not signed in"`;
  - otherwise it returns the username string.
- There are no roles: every signed-in user has full rights (SECURITY.md).

---

## 1. Route list (exact, from `tests/contract.json`)

```
GET    /                               public   index.html
GET    /static/{path}                  public   static files (mount, not in contract)
GET    /healthz                        public
GET    /api/session                    public
POST   /api/setup/auth                 public
POST   /api/login                      public
POST   /api/logout                     public
PUT    /api/account/password
GET    /api/overview
GET    /api/check/{ip}
GET    /api/ranges/{typ}.txt           typ ∈ {ban, captcha}
GET    /api/audit
GET    /api/asn/search
GET    /api/asns
POST   /api/asns/stats
GET    /api/asns/suggestions
PUT    /api/asns
DELETE /api/asns/{asn}
POST   /api/asns/delete
POST   /api/asns/parse
GET    /api/vpn/providers
GET    /api/vpn/{pid}/countries
PUT    /api/vpn/{pid}
GET    /api/exemptions
POST   /api/exemptions
DELETE /api/exemptions/{kind}/{value:path}
GET    /api/watch
POST   /api/watch
DELETE /api/watch/{ip}
GET    /api/protect
POST   /api/protect
PUT    /api/protect/asn/{asn}
DELETE /api/protect/{kind}/{value:path}
GET    /api/attackers
PUT    /api/attackers/auto
POST   /api/attackers/refresh
GET    /api/attackers/{asn}
GET    /api/settings
PUT    /api/settings
POST   /api/notify/test
PUT    /api/notify
PUT    /api/crowdsec
POST   /api/crowdsec/cleanup
POST   /api/routing/refresh
POST   /api/runs
GET    /api/preview
GET    /api/runs
GET    /api/runs/{run_id}
GET    /api/export
POST   /api/import
GET    /api/events                     SSE
```

`tests/test_contract.py` pins this list and the JSON *shape* (keys and value types) of every read endpoint. The shapes
in §4 are the contract.

---

## 2. Global guard middleware (`app/main.py`)

A single HTTP middleware, `guard` (`main.py:65-86`), wraps **every** request: API, static, `/`, `/healthz`, 404s and
SSE.

### 2.1 Rejections (`_reject`, `main.py:41-62`)
These checks apply only if the method is **not** GET, HEAD or OPTIONS **and** the path starts with `/api/`. They run
in this order:

| # | Condition | Response |
|---|---|---|
| 1 | Header `X-Requested-With` is not exactly `asn-blocker` (case-sensitive value; missing counts) | 403 `{"detail":"Missing CSRF header"}` |
| 2 | An `Origin` header is present and non-empty, and `urlsplit(origin).netloc` ≠ the expected host | 403 `{"detail":"Origin mismatch"}` |
| 3 | A `Transfer-Encoding` header is present (any value) | 411 `{"detail":"Content-Length required"}` |
| 4 | `Content-Length` is not an integer | 400 `{"detail":"Invalid Content-Length"}` |
| 5 | `Content-Length` > `MAX_BODY` = 4 MiB = **4194304** bytes | 413 `{"detail":"Request body too large"}` |

How the expected host for (2) is computed:
- `host` = the `Host` header (`""` if missing).
- If the TCP peer is a trusted proxy (§3.3), `host` = the first `X-Forwarded-Host` header line, falling back to `Host`.
- Then `host.split(",")[0].strip()` is compared **case-sensitively and exactly** with the Origin's netloc
  (`host[:port]`).
- Consequences:
  - `Origin: null` is rejected, because its netloc is `""` (verified).
  - A port mismatch is rejected (`http://testserver:80` vs `testserver`).
  - An empty `Origin:` header skips the check.
  - A missing Origin skips the check. Browsers always send Origin on fetch POST/PUT/DELETE.
- The header requirement in (1) forces a CORS preflight for cross-origin requests. No CORS is configured: OPTIONS
  returns 405, so the preflight fails.
- A negative `Content-Length` passes check 5. A GET with a body is not limited.
- Checking whether the peer is trusted reads the DB and may resolve proxy names synchronously inside the async
  middleware (the audit accepted this; §7).

### 2.2 Headers added to every response (`main.py:74-85`)
Overwritten unconditionally:

```
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
X-Frame-Options: DENY
Cross-Origin-Opener-Policy: same-origin
Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=()
```

Cache-Control:
- path starts with `/api/`: `Cache-Control: no-store`, always overriding;
- any other path: `Cache-Control: no-cache`, unless the response already set one. Static files and `/` revalidate
  through ETag and get a 304 (`test_ui_files_are_revalidated`).

The app sends no HSTS, no CORP/COEP, and no `upgrade-insecure-requests`. TLS is terminated by the proxy.

### 2.3 Logging
- `logs.setup()` (`logs.py`) writes to stdout. The default is text:
  `"%(asctime)s %(levelname)-7s %(name)s: %(message)s"` with date format `%Y-%m-%d %H:%M:%S`.
- `LOG_FORMAT=json` gives one JSON object per line:
  `{"ts": ISO-8601 UTC with milliseconds, "level": lowercase, "logger", "msg", "run_id"? , "exc"?}`.
- `LOG_LEVEL` is the root level (default INFO).
- `httpx` and `httpcore` are forced to WARNING, because their request URLs can contain notification tokens.
- uvicorn loggers propagate to the root handler.
- The access log drops every line whose message contains `/healthz` (`main.py:18`).

---

## 3. Authentication and authorization

### 3.1 Persistent state
Settings are stored in the SQLite table `settings(key TEXT PRIMARY KEY, value TEXT)`, each value JSON-encoded:

| key | default | meaning |
|---|---|---|
| `auth_mode` | `null` | `"proxy"`, `"local"` or `null` (setup pending) |
| `auth_user_header` | `"Remote-User"` | identity header in proxy mode |
| `trusted_proxies` | `[]` | list of canonical CIDR strings and/or lowercase host names |
| `local_user` | `"admin"` | the single local username |
| `local_password_hash` | `null` | `scrypt$<salt hex>$<hash hex>` |
| `setup_token_hash` | (absent) | SHA-256 hex of the current setup token; `null` after setup |

Sessions are stored in `sessions(token_hash TEXT PRIMARY KEY, user TEXT NOT NULL, expires REAL NOT NULL)`.
`token_hash` = `sha256(token UTF-8).hexdigest()`. The DB file is mode 0600 under umask 077, and so are its WAL/SHM
files.

There are **no environment variables for authentication**. Everything is configured in the UI or the CLI.

### 3.2 `current_user(request)` (`auth.py:378-396`)
- `auth_mode == "proxy"`:
  1. The peer (`request.client.host`, `""` if absent) must be trusted (§3.3). Otherwise the result is None.
  2. `values = all header lines named auth_user_header`. If `len(values) != 1` or `values[0].strip() == ""`, the
     result is None. This rejects a missing header, a duplicate header (a client value with the proxy's value
     appended) and a blank header.
  3. If the peer matches an **IP/CIDR** entry (not a name entry), name learning is triggered in the background
     (§3.5).
  4. Return `values[0].strip()`. The username is not validated further: any string the proxy sends, used as-is in
     audit logs and `triggered_by`.
- `auth_mode == "local"`:
  - Read cookie `asnb_session`. If it is missing, the result is None.
  - Otherwise `SELECT user FROM sessions WHERE token_hash=sha256(token) AND expires > now`. Return `user`, or None.
- No mode: None.

### 3.3 Trusted proxies, client IP, HTTPS detection
**Entry format** (`normalize_proxy`, `auth.py:84-93`). Each entry is stripped, then:
- If `ipaddress.ip_network(entry, strict=False)` parses, the canonical network string is stored. A bare IP becomes
  `/32` or `/128`, and host bits are cleared (`10.1.2.3/8` → `10.0.0.0/8`).
- Otherwise, if it fully matches the name regex `_NAME` and is not all digits once the dots are removed, the
  lowercase name is stored. The regex is
  `[A-Za-z0-9](?:[A-Za-z0-9_-]{0,62})(?:\.[A-Za-z0-9_-]{1,63}){0,4}`: 1–5 labels, the first character
  alphanumeric, `_` and `-` allowed.
- Anything else raises `"<entry> is neither an IP/CIDR nor a host name"`. In the API this is a 422 validation error.
- Examples (`test_normalize_proxy_accepts_names_ips_and_cidrs`):
  - `" 172.18.0.7 "` → `172.18.0.7/32`; `Gerbil` → `gerbil`; `gerbil.pangolin` is kept.
  - `1.2.3`, `http://gerbil`, `a b`, `-x` and `""` are rejected.
- In the setup and settings bodies, blank entries are dropped. Duplicates are **not** removed.

**Matching** (`ip_in`, `auth.py:120-131`):
- The peer must parse as an IP address; otherwise it is not trusted (`""`, or `testclient` in tests).
- For a **name** entry, match if the address string is in `resolve_name(name)`.
- For a **CIDR** entry, match if `ip in network`. An IPv4 address against an IPv6 network is simply False. An
  IPv4-mapped IPv6 peer does not match IPv4 CIDRs; uvicorn listens on IPv4 only.
- `_trusted(ip)` re-reads `trusted_proxies` from the DB on every call, so CLI changes take effect immediately.

**Name resolution** (`resolve_name`, `auth.py:104-117`):
- Calls `getaddrinfo(name, None)` for all families, strips any `%zone`, and canonicalizes the addresses.
- Results are cached per name for `NAME_TTL` = **30 s**.
- **On a DNS failure the last answer is kept**, or an empty set if there was none, and the timestamp is refreshed
  (see the oddities, §8).
- Only configured entries (and CLI arguments) are resolved, never attacker input.

**Client IP** (`client_ip`, `auth.py:246-255`):
- If the peer is not trusted, return the peer.
- Otherwise take the **first** `X-Forwarded-For` header line, split it on `,`, strip and drop empty parts.
- Walk from the **right** and return the first entry that is not trusted.
- If every hop is trusted, return the peer: the leftmost entry is client-controlled
  (`test_all_trusted_xff_chain_falls_back_to_peer`).
- Entries are not parsed. A non-IP string such as `unknown` or `1.2.3.4:5678` counts as untrusted and is returned
  as-is.
- Uses: the login throttle key, `overview.me`, the own-network guard, and `protect.client_ip`.

**HTTPS** (`is_https`, `auth.py:258-260`): true if `request.url.scheme == "https"` (never true behind a proxy) **or**
the first `X-Forwarded-Proto` line, lowercased, contains `https`. This header is read from *any* peer. It only makes
the cookie stricter (`Secure`).

**Warnings exposed in `/api/overview`:**
- `untrusted_proxy` (`auth.py:263-268`), only in local mode: the peer IP if the request carries `X-Forwarded-For`
  and the peer is not trusted; otherwise null. The UI banner reads "Requests arrive through proxy {ip}, which is not
  a trusted proxy. Sign-in throttling then applies to everyone behind it together."
- `broad_proxies` (`auth.py:271-282`): names that resolve to more than one address, and CIDRs with more than one
  address, e.g. `["10.0.0.0/8"]`. The UI banner reads "Trusted proxies {nets} cover more than one address. Every
  host in them can claim any client IP or username – trust only the proxy's own IP."

### 3.4 Proxy-header SSO mode (recommended)
- The proxy authenticates the user and sets the identity header (default `Remote-User`).
- The app accepts the header only from trusted peers, and only when it occurs exactly once and is non-blank.
- There is no session cookie. Every request is authenticated by peer and header. `/api/logout` has no effect.
- `/api/login` and `/api/account/password` return 400 `"Local login is not enabled"` (verified).
- **Lock-out guards.** Setup (§3.8) and `PUT /api/settings` (§4.8) refuse settings under which the *current* request
  would not authenticate: the peer must be in the new `trusted_proxies`, and the new header must be present
  (`request.headers.get(h)` truthy).
- Docs: trust a single proxy address or container name, never a whole shared Docker network. The proxy must strip
  the header from client requests. Recommended headers are `Remote-User` (Pangolin/Badger ≥ 1.2.1, Authelia) and
  `X-authentik-username`.

### 3.5 Learning proxy names (`auth.py:188-235`)
The goal is that trust follows the proxy container when it is recreated with a new IP, and is not inherited by
whatever container gets the old IP. This is the security fix of 0.7.1 (CHANGELOG): a name is learned **only right
after a valid proxy sign-in** from that IP.

1. **Trigger.** A request authenticates in proxy mode, and the peer matches an IP/CIDR entry (any CIDR, not only a
   single IP). This calls `_learn_in_background(peer)`.
2. **Background start.** Skip if this IP is being learned right now, or was tried less than **600 s** ago. The
   tried-map is cleared entirely once it exceeds 256 IPs. Otherwise start a daemon thread running
   `learn_proxy_name(ip)`.
3. **`learn_proxy_name(ip)`:**
   - If the IP is **global** (public), keep the IP entry and stop.
   - `name = reverse_name(ip, timeout=2.0, slots=_learn_lookups)`. This uses two dedicated lookup slots (§3.6). If
     there is no name, stop.
   - In one DB transaction, look for the entry that equals exactly this IP's single-address network (`/32` or
     `/128`). If there is none, stop. CIDR-only matches are never converted.
   - Replace that entry with `name`, keeping the order and removing duplicates.
   - Audit `("system", "proxy.name_learned", {"ip", "name"})` and log at INFO:
     `"Trusted proxy %s is now identified by its container name %s"`.
4. Requests without a valid identity never teach a name (`test_proxy_name_is_learned_only_from_a_real_sign_in`).

### 3.6 Bounded reverse DNS (`reverse_name`, `auth.py:134-185`)
This was audit finding 1 (Medium, fixed). Reverse lookups are used for:
- `peer_name` on `/api/session` before setup (timeout 1.0 s);
- the "No access" details (timeout 1.0 s);
- name learning (2.0 s, own slots).

The algorithm:
- **Cache.** `_reverse[ip] = (name | None, time)` is valid for 30 s. The whole cache is cleared once it exceeds 256
  entries.
- **One lookup per address.** A request for an IP whose lookup is already running joins that lookup (`_inflight`),
  so one address holds at most one slot.
- **Slots.** A new lookup needs a slot from the given semaphore, taken without blocking:
  - the shared pool has `MAX_LOOKUPS` = **8** slots;
  - learning has `_learn_lookups` = **2** slots of its own.
  - If no slot is free, return None and cache **nothing**.
  - If no thread can be started, release the slot and return None.
- **The lookup thread:**
  - `gethostbyaddr(ip)[0]`, lowercased, trailing dot removed;
  - accepted only if it fully matches `_NAME` **and** `getaddrinfo(name)` contains `ip` (the forward check);
  - removes itself from `_inflight` and releases the slot in `finally`;
  - PTR names **never** enter the trusted-name cache `_names`.
- **The caller** waits up to `timeout`, then caches whatever it has. If the lookup is still running, that is None
  for 30 s.
- Accepted residual risk: 8 or more slow addresses (e.g. one IPv6 /64) can keep the shared slots busy. The only
  effect is that no `peer_name` is shown.

### 3.7 Local login

**Password hashing** (`auth.py:41-70`):
- `scrypt(password UTF-8, salt=16 random bytes, N=2^15, r=8, p=1, dklen=64)`, with Python `maxmem=64 MiB`. That is
  32 MiB per hash.
- Stored format: `scrypt$<32 hex chars salt>$<128 hex chars hash>`. Hex is lowercase.
- `verify_password(pw, stored)`:
  - always computes scrypt; if nothing is stored, it hashes against `_DUMMY` = `"scrypt$" + "00"*16 + "$" + "00"*64`;
  - compares the hex strings in constant time (`hmac.compare_digest`) **and** requires that a hash is stored;
  - any parse error returns False.
- Long multibyte passwords must hash the same bytes (`test_long_multibyte_password_still_verifies`): 1024 × `"ä"`.
- Length limits count Unicode code points: at most `MAX_PASSWORD` = **1024**; a new password needs at least 12.

**Hashing concurrency slot** (`hashing_slot`, `auth.py:50-59`):
- A `BoundedSemaphore(2)`, acquired **without blocking**.
- If no slot is free: **429** `"Too many concurrent sign-in attempts, please try again"`.
- The slot is taken *before* the attempt is counted. A flood that keeps both slots busy therefore only delays
  sign-ins and cannot use up the admin's attempts (`test_busy_hashing_does_not_use_up_attempts`).
- Login and password change use it. Setup does **not** (§8).

**Throttle buckets** (`auth.py:318-373`):
- Narrow bucket key `_bucket(ip)`:
  - IPv4: the address;
  - IPv4-mapped IPv6: the IPv4 address;
  - other IPv6: the `/64` network string (`2001:db8:1:2::/64`);
  - not an IP: the first 64 characters of the string (used for `account:<user>`).
- Wide bucket `_wide_bucket(ip)`: only for real IPv6, key `"w:" + /48 network`.
- `LIMITS = {"narrow": 5, "wide": 20}` attempts per **900 s** (15 min), as a sliding window.
- `attempt(ip)` runs **before** the password check, inside the slot, under a lock:
  - Memory bound: if the map has more than **10000** keys, first drop keys without an attempt in the last 900 s,
    then drop the least recently used until **9000** remain. A locked bucket survives rotation
    (`test_throttle_wide_ipv6_bucket_and_lru_eviction`).
  - For each bucket, keep only the timestamps of the last 900 s. If any bucket already has ≥ its limit, raise
    **429** `"Too many failed attempts, please try again later"`. The refused attempt is not recorded.
  - Otherwise append `now` to every bucket and return the keys.
  - The result: the 6th attempt within 15 minutes is refused, even with the right password
    (`test_login_logout_and_throttle`).
- `forgive(keys)` after a success: delete the narrow bucket entirely; remove the **last** timestamp from each wide
  bucket.
- The map is in memory only and is lost on restart.
- Every attempt counts until it is forgiven, successes included.

**Session cookie** (`session.py:78-80`, `auth.py:19-20,300-315`):
- The token is `secrets.token_urlsafe(32)`: 43 base64url characters, 256 bits. Only its SHA-256 hex is stored.
- `create_session(user)` deletes expired rows, then inserts `(hash, user, now + 43200)`.
- Lifetime: `SESSION_TTL` = **12 h** (43200 s). It is absolute: no sliding renewal and no idle timeout. There is no
  limit on the number of sessions.
- Set-Cookie (verified):
  `asnb_session=<token>; HttpOnly; Max-Age=43200; Path=/; SameSite=strict`, plus `; Secure` when `is_https`. There is
  no `Expires` and no `Domain`.
- Logout (verified):
  `asnb_session=""; expires=<now, RFC 1123 GMT>; Max-Age=0; Path=/; SameSite=lax`, with no HttpOnly and no Secure.

**`POST /api/login`** (`session.py:88-101`). Public; the CSRF header is required.
- Body: `{"username": str ≤64, "password": str ≤1024}`. Both are required and have no minimum length.
1. If `auth_mode != "local"`: 400 `"Local login is not enabled"`.
2. `ip = client_ip(request)`.
3. Take the hashing slot (429 if busy) → `attempt(ip)` (429 if throttled) → verify the password against
   `local_password_hash`. This always hashes, so there is no user enumeration.
4. If `compare_digest(username bytes, local_user bytes)` fails or the password is wrong: **401**
   `"Wrong username or password"`. This is not audited or logged.
5. `forgive`, create a session, set the cookie, audit `(username, "login", {"ip": ip})`. Response: `{"ok": true}`.

**`POST /api/logout`** (`session.py:104-108`). Public; the CSRF header is required.
- Deletes the session row of the presented cookie, if any, and clears the cookie.
- Always returns `{"ok": true}`. Not audited.

**`PUT /api/account/password`** (`session.py:111-130`). Signed in.
- Body: `{"current": str ≤1024, "new": str 12..1024}`. A short `new` gives a 422 validation error.
- If not in local mode: 400 `"Local login is not enabled"`.
- Inside the hashing slot:
  - `attempt("account:<user>")` uses bucket key `account:<user>` (truncated to 64 characters), 5 per 900 s, with no
    wide bucket;
  - verify the current password;
  - if it is correct, compute the new hash **inside the same slot**.
- Wrong current password: **400** `"Current password is wrong"`.
- Otherwise:
  - `forgive`;
  - store the new hash;
  - **delete all sessions**, the caller's included: the user has to sign in again, and an open SSE stream ends
    within 30 s;
  - audit `(user, "account.password")` with no detail.
- Response: `{"ok": true}`. The cookie is not cleared, but it is dead.
- The username cannot be changed, except through `reset-auth` and a new setup.

### 3.8 Setup token and initial setup
**Token** (`auth.py:399-413`):
- Generated by `secrets.token_urlsafe(18)`: 24 characters, 144 bits. Only its SHA-256 hex is stored, in
  `setup_token_hash`.
- Created when:
  - **the app starts while `auth_mode` is unset**. It is logged at WARNING: `Initial setup: setup token = <token>`
    (logger `asn_blocker`; README greps for "setup token"). Each restart before setup invalidates the previous token;
  - `cli reset-auth` runs (§5).
- Checked by `hmac.compare_digest(sha256(token or ""), stored)`. If wrong or none is stored: **403**
  `"Wrong setup token (see the container log)"`.
- **Deliberately not throttled.** 144 bits cannot be guessed, and a throttle would let anyone behind the same proxy
  IP lock the admin out (`test_setup_token_not_throttled_and_rotated`: 20 wrong attempts still give 403, never
  429).
- Single use: it is set to `null` on successful setup.

**`POST /api/setup/auth`** (`session.py:25-75`). Public; the CSRF header is required. The body:

| field | type / rule | default |
|---|---|---|
| `token` | str, required | |
| `mode` | `"proxy"` \| `"local"`, required | |
| `user_header` | `^[A-Za-z0-9-]{1,64}$`, not a reserved header (§3.10) | `"Remote-User"` |
| `trusted_proxies` | list of str, each normalized (§3.3), blanks dropped | `[]` |
| `username` | `^[\w.@-]{1,64}$` (`\w` is Unicode-aware) | `"admin"` |
| `password` | str ≤1024 | `""` |

Steps (after body validation):
1. `auth_mode` already set: **409** `"Already set up"`.
2. Token check: 403 (above).
3. If `mode == "proxy"`:
   - `trusted_proxies` empty: **422** `"At least one trusted proxy (container name, IP or CIDR) is required"`.
   - Peer not in `trusted_proxies`, or `request.headers.get(user_header)` empty: **422**
     `"This request came from {peer} {with|without} header {user_header}. These settings would lock you out. Open the setup through the reverse proxy with SSO."`
4. If `mode == "local"` and `len(password) < 12` (code points): **422** `"Password: at least 12 characters"`.
5. Local mode: hash the password. This is outside the hashing slot.
6. One transaction:
   - re-check `auth_mode`, and return 409 if a concurrent setup won;
   - set `setup_token_hash = null`, `auth_mode`, `auth_user_header`, `trusted_proxies`. **All of them are stored in
     either mode**;
   - local only: `local_user` and `local_password_hash`.
7. Local mode: create a session and set the cookie, which signs the user in. Proxy mode: no cookie.
8. Audit `(user, "setup.auth", {"mode": mode})`. `user` is the username, or the raw first header value in proxy
   mode.

Response: `{"ok": true}`. The UI then goes to `#/settings` (CrowdSec connection, step 2).

The UI setup form (`static/js/views/auth.js:6-41`):
- prefills `trusted` with `session.peer_name || session.peer_ip` and the header with `Remote-User`;
- **always sends `trusted_proxies` and `user_header`, even in local mode** (§8);
- has username `admin` and a password field with minlength 12.

### 3.9 `GET /api/session` and the "No access" page
`GET /api/session` is public (`session.py:15-22`). Response:

```json
{"setup_required": bool, "auth_mode": "proxy"|"local"|null, "user": str|null,
 "peer_ip": str|null, "peer_name": str|null,
 "denied": null | {"peer_ip": str, "peer_name": str|null, "peer_trusted": bool,
                   "user_header_present": bool, "headers": [str]},
 "crowdsec_configured": bool|null, "version": "0.7.15"}
```

- `setup_required` = no `auth_mode`.
- `peer_ip` is only set when nobody is signed in **and** setup is pending; then `peer_name = reverse_name(peer, 1.0)`.
- `denied` is only set in proxy mode when not signed in (`denied_details`, `auth.py:285-291`):
  - `peer_ip`;
  - `peer_name` (reverse lookup with 1.0 s timeout);
  - `peer_trusted`;
  - `user_header_present`: the configured header occurs exactly once, even if blank;
  - `headers`: the sorted, de-duplicated, lowercased **names** of the received headers, each truncated to 64
    characters, at most 60. **Header values are never returned** (`test_denied_page_shows_peer_and_header_names_but_no_values`).
- `crowdsec_configured` = `bool(crowdsec_mode)` when signed in, else null.

How the UI chooses its screen (`static/js/main.js:30-31`):
- `setup_required` → Setup;
- otherwise, no user and `auth_mode == "local"` → Login form;
- otherwise, no user → **"No access"** page (`views/auth.js:56-68`). It shows:
  - the title "No access";
  - "This instance expects authentication via the reverse proxy (SSO). The request did not come through a trusted
    proxy or lacked the user header.";
  - a list:
    - "Request from `<ip> (<name>)` – trusted proxy | **not a trusted proxy**";
    - "User header: present | **missing**";
    - "Headers received (names only): `a, b, …`";
  - if the peer is not trusted and the peer IP is known: "If {who} is your reverse proxy (e.g. it got a new IP after
    its container was recreated), trust it:", followed by
    `docker exec asn-blocker python -m app.cli trust-proxy <peer_name || peer_ip>`;
  - always: "Start over: `docker exec asn-blocker python -m app.cli reset-auth`".

Any API 401 (except on `/login`) sends the UI back to this session-driven screen choice.

### 3.10 Reserved identity headers (`auth.py:26-36`)
`check_user_header(name)` rejects (case-insensitively) these names, plus anything that starts with `sec-`:

```
host, user-agent, origin, referer, cookie, authorization, accept, accept-language, accept-encoding, content-type,
content-length, connection, x-requested-with, x-forwarded-for, x-forwarded-host, x-forwarded-proto,
x-forwarded-port, x-real-ip, forwarded, via, te, upgrade, cache-control, pragma, dnt
```

The error is `"<name> cannot be used as username header"`, a 422 validation error
(`test_reserved_identity_header_rejected`). It is also enforced by `PUT /api/settings`.

---

## 4. Routes in detail, by feature area

Unless stated otherwise:
- every route below requires sign-in (§0.3);
- POST, PUT and DELETE need the CSRF header (§2);
- the response is JSON;
- "audit" means one row in `audit_log` via `db.audit(user, action, detail)`.

### 4.1 UI shell, static files, health
- **`GET /`**: `app/static/index.html` (FileResponse).
  - Headers: `text/html; charset=utf-8`, `ETag`, `Last-Modified`, `Accept-Ranges: bytes`,
    `Cache-Control: no-cache`.
  - Conditional GET gives 304. HEAD gives 405. `/index.html` gives 404.
- **`GET|HEAD /static/{path}`**: Starlette `StaticFiles(directory=app/static)`.
  - Supports ETag (quoted md5 of `"<mtime>-<size>"`), Last-Modified, If-None-Match/If-Modified-Since (304) and
    Range.
  - Content types come from mimetypes: `.js` `text/javascript; charset=utf-8`, `.css` `text/css; charset=utf-8`,
    `.svg` `image/svg+xml`, `.woff2` `font/woff2`.
  - Directories and traversal attempts give 404. Other methods give 405 (not CSRF-checked, because the path is not
    `/api/`).
  - Everything under `app/static` is public, including `index.html`, vendor READMEs and licence files.
- **`GET /healthz`**: public; runs `SELECT 1` and returns `{"ok": true}`. A DB failure gives 500. Cache-Control is
  `no-cache`. HEAD gives 405. It is hidden from the access log.

### 4.2 Session and account
See §3.7–§3.9 for `/api/session`, `/api/setup/auth`, `/api/login`, `/api/logout` and `/api/account/password`.

### 4.3 Overview, IP check, applied ranges, audit log
**`GET /api/overview`** (`api/overview.py:16-38`):

```json
{"user": str, "auth_mode": str, "me": null | {"ip": str, "status": "ban"|"captcha"|null},
 "applied": {"ban": int, "captcha": int},
 "rules": {"asns": int, "vpn": int, "exemptions": int, "watch": int},
 "pending": bool, "rev": int, "running": bool, "next_run": ts|null,
 "last_apply": null | {"id", "status", "started_at", "finished_at", "summary": {...}|null, "triggered_by"},
 "crowdsec_mode": "lapi"|"docker"|null, "interval_hours": int, "asn_names": int,
 "attackers_recommended": int, "untrusted_proxy": str|null, "broad_proxies": [str]}
```

- `me`: `client_ip` (§3.3) if it parses as an IP, with its status against the applied ranges.
- `pending` = `config_rev != applied_rev`.
- `next_run`: the `started_at` of the last *finished* apply plus `interval_hours*3600` if its status was ok or
  blocked, or plus 3600 if it failed. Null if no apply ever finished or no CrowdSec connection is set up.
- `last_apply` is the newest apply run, including one still running.
- `asn_names` is the size of the local ASN-name list.
- `untrusted_proxy` is computed in local mode only.

**`GET /api/check/{ip}`** (`engine.check_ip`):
- Invalid IP: 422 `"Not a valid IP address"`. IPv4-mapped IPv6 is unmapped first
  (`test_check_ip_treats_ipv4_mapped_as_ipv4`).
- Response:

```json
{"ip": str, "status": "ban"|"captcha"|null, "ranges": {"ban"?: [cidr], "captcha"?: [cidr]},
 "exempt": [label], "asns": [{"asn", "name", "rule": "ban"|"captcha"|null, "class"}], "global": bool,
 "prefix"?: str, "lookup_error"?: str,
 "vpn_near"?: [{"provider", "name", "country", "selected": bool, "mode"}],
 "explain": {"decision": "allow"|"ban"|"captcha"|null, "implicit": [str],
             "matches": [{"id", "source", "value", "effect", "locked", "name", "note", "origin", "expires_at", "via", "wins"}],
             "problems": [str], "capped": bool}}
```

- `prefix`, `lookup_error` and `vpn_near` only appear for global IPs. `vpn_near` holds at most 10 entries.
- `ranges` only has keys with hits.
- `exempt` holds the labels from the last run's exemption index, or `["Manual"]` if a manual CIDR exemption covers
  the IP.

**`GET /api/ranges/{typ}.txt`**:
- `typ` must be `ban` or `captcha`; anything else is a 422 validation error.
- `text/plain; charset=utf-8`, `Cache-Control: no-store`.
- The body is every applied CIDR of that type followed by `\n`, sorted as **text** (SQL `ORDER BY value`), or empty.
- No Content-Disposition. The UI uses it as a plain link (`<a href="/api/ranges/ban.txt">`).

**`GET /api/audit?limit=`**:
- `limit` is an int from 1 to 1000, default 200; out of range gives 422.
- Response: `[{"id": int, "ts": ts, "user": str, "action": str, "detail": str|null}]`, newest first.
- **`detail` is a JSON-encoded *string*** (`json.dumps(..., ensure_ascii=False)`, default separators), not an
  object.
- Only the newest 20000 entries are kept (daily prune).
- All actions:
  - `setup.auth`, `login`, `account.password`;
  - `asn.put`, `asn.delete`, `vpn.put`;
  - `exemption.add`, `exemption.delete`, `watch.add`, `watch.delete`;
  - `protect.add`, `protect.mode`, `protect.delete`;
  - `attackers.auto.put`, `settings.put`, `notify.put`, `crowdsec.put`, `crowdsec.cleanup`, `routing.refresh`;
  - `run.apply`, `import`;
  - with special users: `proxy.name_learned` (user `system`), `proxy.trust` and `proxy.untrust` (user `cli`),
    `asn.expired` (user `scheduler`), `attackers.auto` (user `automatic`).

### 4.4 ASN rules (`api/rules.py`)
Rule model `AsnRule`:

| field | rule | default |
|---|---|---|
| `asn` | int, 0 < asn < 2^32 | required |
| `name` | str ≤200 | `""`; empty is filled from the local ASN list |
| `action` | `"ban"` \| `"captcha"` | required |
| `note` | str ≤500 | `""` |
| `expires_at` | float, 0 < x < 4102444800 (2100-01-01), or null = permanent | null |

A past expiry is accepted. The scheduler removes expired rules and audits `asn.expired`.

- **`GET /api/asn/search?q=`**: `q` is required and at most 100 characters (422 otherwise).
  - If `q.strip()` parses as an IP:
    - not global: 422 `"{ip} is not a public address"`;
    - otherwise ip_info (RIPE or local routing; a SourceError gives 502):
      - no ASNs: `[{"asn": null, "rule": null, "via": {"ip", "prefix": null, "holder": str}}]` (holder from whois;
        errors give `""`);
      - otherwise `[{"asn", "name", "class", "cc", "rule", "via": {"ip", "prefix"}}]`.
  - Otherwise a name or number search: `[{"asn", "name", "class", "cc", "rule"}]`, at most 25. An empty `q` gives
    `[]`. Source errors give 502 with the message.
- **`GET /api/asns`**:
  - `[{"asn", "name", "action", "note", "source", "updated_at", "expires_at", "class"|null, "cc"|null, "stats"}]`,
    sorted by ASN.
  - `stats` = `{"v4": n, "v6": n, "addresses": sum of IPv4 sizes, not collapsed}` from the routing table or a
    7-day prefix cache, else null.
  - `source` is the rule's origin: `manual`, `import`, `attackers`, …
- **`POST /api/asns/stats`**: no body. Loads prefixes for all rule ASNs (502 on SourceError). Response:
  `{"<asn>": stats|null}`, with JSON object keys as strings.
- **`GET /api/asns/suggestions`**: `{"spamhaus": "ban"|"captcha"|null, "lists": [{"id", "title", "description", "warning", "action", "asns": [{"asn", "name", "note", "present": bool, "protected": bool}]}]}`.
  The list ids are `cloud`, `vps` and `bytedance` (`app/suggestions.py`).
- **`PUT /api/asns?confirm_own=bool`**. Body: a JSON **array** of AsnRule.
  - More than 5000 rules: 422 `"At most 5000 rules per request"`.
  - **Self-protection guard** (422):
    - an ASN protected as `exempt`: `"Self-protection: AS1, AS2 is protected and cannot be blocked"`;
    - `ban` for an ASN protected as `captcha`: `"Self-protection: AS… is protected against bans – use Captcha"`.
  - **Own-network guard:** ASNs not already ruled ∩ the ASNs of `client_ip` (only if it is global and the lookup
    succeeds; otherwise the guard is skipped). If the intersection is non-empty and `confirm_own` is false: **409**
    with
    `{"detail": {"code": "own_asn", "asns": [int], "ip": str, "message": "AS<n> is the network you are connected from (<ip>). Blocking it can lock you out of this page."}}`.
    The UI repeats the request with `?confirm_own=1` after the user confirms.
  - Upsert replaces existing rules of these ASNs and keeps the others.
  - Audit `asn.put` with the list of rules, plus `{"confirmed_own_network": true}` if confirmed.
  - Response: `{"ok": true}`.
- **`DELETE /api/asns/{asn}`**: `asn` must be an int (422 otherwise). Audit `asn.delete {"asn"}`. Always
  `{"ok": true}`.
- **`POST /api/asns/delete`**: `{"asns": [int] ≤5000}`. Audit `asn.delete {"asns"}`. Response: `{"ok": true}`.
- **`POST /api/asns/parse`**: `{"text": str ≤200000, "action": "ban"|"captcha"}`. Free-text preview; nothing is
  stored.
  - Lines whose trimmed form starts with `#` are skipped.
  - Each other line is matched with `^\s*(?:AS)?(\d{1,10})\b[\s,;]*(?:#\s*)?(.*)$` (case-insensitive), and the ASN
    must satisfy 0 < asn < 2^32.
  - Output: `[{"asn", "name", "note": rest ≤500, "action"}]`. Example: `"  15169    # Google"` gives note
    `Google`; `AS8075 Microsoft` gives note `Microsoft`.

### 4.5 VPN exemptions (`api/vpn.py`)
- **`GET /api/vpn/providers`**: `[{"id", "name", "note", "exit_asn": int|null, "mode": "exact"|"net", "countries": [CC]}]`
  in a fixed order. The ids are `nordvpn`, `mullvad`, `surfshark`, `ivpn`, `pia`, `airvpn`, `protonvpn`,
  `windscribe`, `ipvanish`, `privado`, `ovpn`, `purevpn`, `expressvpn`, `cyberghost`, `torguard`, `privatevpn`,
  `vyprvpn`, `fastestvpn`, `vpnunlimited` and `vpnsecure`. The mode defaults to `exact`.
- **`GET /api/vpn/{pid}/countries`**:
  - unknown provider: 404 `"Unknown provider"`;
  - otherwise `[{"code": CC, "name", "servers": int, "continent": str}]`, sorted by name;
  - source errors: 502.
- **`PUT /api/vpn/{pid}`**: `{"countries": [str] ≤300, "mode": "exact"|"net" = "exact"}`.
  - Countries are upper-cased, de-duplicated and sorted, and each must match `[A-Z]{2}`; otherwise 422
    `"Country codes must have two letters"`.
  - Unknown pid: 404. This is checked after body validation.
  - Sets exactly this country set and the provider's mode.
  - Audit `vpn.put {"provider", "countries", "mode"}`. Response: `{"ok": true}`.

### 4.6 Exemptions, watched IPs, self-protection (`api/exemptions.py`)
- **`GET /api/exemptions`**: `[{"kind": "asn"|"cidr", "value": str, "note": str, "name"?: str}]`. `name` is only
  present for `asn`, `""` if unknown. All `asn` rows come first, then `cidr`, each sorted by value as text.
- **`POST /api/exemptions`**: `{"kind": "asn"|"cidr", "value": str ≤64, "note": str ≤300 = ""}`.
  - `asn`: strip, upper-case, remove an `AS` prefix, then require `[0-9]{1,10}` and 0 < n < 2^32. It is stored as a
    decimal string. Unicode digits are rejected.
  - `cidr`: `ip_network(value.strip(), strict=False)`; host bits are cleared.
  - Invalid: 422 `"Invalid: <value>"`.
  - A prefix shorter than /8 (IPv4) or /16 (IPv6): 422 `"<net> is too large for an exemption (at most /<n>)"`.
  - Response: `{"ok": true, "value": "<normalized>"}`. Audit `exemption.add`.
- **`DELETE /api/exemptions/{kind}/{value:path}`**: `value` may contain `/`. Deletes only if `kind` is `asn` or
  `cidr` and the value matches the stored spelling exactly. **Always** returns `{"ok": true}` and is always audited.
- **`GET /api/watch`**: `[{"ip", "note", "last_status": "ban"|"captcha"|"clear"|null}]`, sorted by ip as text.
- **`POST /api/watch`**: `{"ip": str ≤64, "note": str ≤300 = ""}`.
  - The IP is stored as `str(ip_address(ip.strip()))`; IPv4-mapped is kept as written, e.g. `::ffff:1.2.3.4`.
  - Invalid: 422 `"Not a valid IP: <ip>"`.
  - `INSERT OR REPLACE` (it resets `last_status`). Audit `watch.add`. Response: `{"ok": true}`.
- **`DELETE /api/watch/{ip}`**: an exact-match delete. Always `{"ok": true}`, always audited.
- **`GET /api/protect`**:

  ```json
  {"utmp": "ok"|"not mounted"|"not readable: …",
   "sessions": [{"ip", "user", "line", "since": int, "status": "ban"|"captcha"|null,
                 "asns": [{"asn", "name", "protected": "exempt"|"captcha"|null}]}],
   "protected": [{"kind": "ip"|"asn", "value", "note", "created": ts, "mode": "exempt"|"captcha", "name"?}],
   "client_ip": str|null}
  ```

  - `name` is only present for `asn` rows.
  - `client_ip` is `client_ip()` if it is global, else null.
- **`POST /api/protect`**: `{"ip": str (no max length), "with_asn": bool = false, "asn_mode": "exempt"|"captcha" = "captcha", "note": str ≤200 = ""}`.
  1. Protect the IP: it is unmapped to IPv4 if mapped. The note is `note` or `"by <user>"`.
  2. If `with_asn` and the IP is global, protect each origin ASN with `asn_mode` and the note `"<note> (<ip>)"`.
  3. Apply the protection to existing rules: `exempt` deletes the ASN's block rules; `captcha` turns `ban` into
     `captcha`.

  Errors:
  - invalid IP: 422 `"Not a valid IP address"`;
  - a source error while looking up the ASN: 502. The IP is already protected at that point.

  Response: `{"ok": true, "asns": [int]}`. Audit `protect.add {"ip": raw body ip, "asns", "asn_mode"|null}`.
- **`PUT /api/protect/asn/{asn}`**: `{"mode": "exempt"|"captcha"}`.
  - Not protected: 404 `"AS<asn> is not protected"`.
  - Otherwise switch the mode and apply it to existing rules as above. Audit `protect.mode`. Response:
    `{"ok": true}`.
- **`DELETE /api/protect/{kind}/{value:path}`**: deletes the locked policies of that source and value; `kind` is
  not validated. Always `{"ok": true}`, always audited.

### 4.7 Attackers (`api/attackers.py`)
- **`GET /api/attackers?days=`**: `days` is an int, default 7; values other than 7, 30 or 90 silently become 7. A
  non-int gives 422.

  ```json
  {"days": int, "rows": [{"asn", "name", "class", "cc", "ips", "alerts", "last_seen", "first_day": "YYYY-MM-DD",
     "size": int|null, "rule": "ban"|"captcha"|null, "protected": bool, "capped": bool,
     "scenarios": [{"name", "n"}], "recommendation": {"kind": "active"|"protected"|"watch"|"recommend", "action"?: "ban"|"captcha", "reason": str}}],
   "history_since": "YYYY-MM-DD"|null, "updated": ts|null, "error": str|null, "recommended": int,
   "auto": {"mode": "captcha"|"recommended"|null, "days": int}}
  ```

  At most 100 rows; `scenarios` holds the top 3.
- **`PUT /api/attackers/auto`**: `{"mode": "captcha"|"recommended"|null (key required), "days": 7|30|90}`.
  - Other `days` values: 422 `"days must be one of (7, 30, 90)"`.
  - Saves the setting, audits `attackers.auto.put`, then immediately runs `auto_rules()`.
  - Response: `{"ok": true, "added": n}`.
- **`POST /api/attackers/refresh`**:
  - global throttle of 30 s, in memory, set **before** collecting: 429
    `"Updated a moment ago – please wait a few seconds"`;
  - a CrowdSec error gives 502 (e.g. `"CrowdSec connection is not set up yet"`);
  - response: `{"ok": true, "new_alerts": n}`. Not audited.
- **`GET /api/attackers/{asn}?days=`**: `[{"ip", "alerts", "last_seen", "scenarios": [str ≤5]}]`, at most 500,
  sorted by alerts descending.

### 4.8 Settings, notifications, CrowdSec, routing (`api/settings.py`)
**`GET /api/settings`**:

```json
{"interval_hours": int, "decision_hours": int, "include_ipv6": bool, "sanity_percent": int,
 "notify_url": "<scheme>://<host>[:port]/***" | "", "notify_format": "ntfy"|"gotify"|"webhook",
 "trusted_proxies": [str], "auth_user_header": str, "auth_mode": str, "crowdsec_mode": str|null,
 "lapi_url": str, "lapi_machine_id": str, "docker_container": str, "local_user": str,
 "lapi_password_set": bool, "notify_token_set": bool,
 "routing": {"updated": ts|null, "prefixes": int, "source": url, "error": str|null, "active": bool, "refreshing": bool},
 "spamhaus_asndrop": "ban"|"captcha"|null}
```

The LAPI password and the notification token are never returned. The notification URL is masked. `public_url` is not
returned.

**`PUT /api/settings`**. All keys are required:

| field | rule |
|---|---|
| `interval_hours` | 6..336 |
| `decision_hours` | 24..26280 |
| `include_ipv6` | bool |
| `sanity_percent` | 5..100 |
| `spamhaus_asndrop` | `ban` \| `captcha` \| null |
| `trusted_proxies` | [str], normalized |
| `auth_user_header` | pattern + reserved check |

- `decision_hours < 2*interval_hours`: 422 `"Decision duration must be at least twice the interval"`.
- In proxy mode: peer not in the new `trusted_proxies`, or the new header missing on this request: 422
  `"These proxy settings would lock you out"`. There is no such check in local mode.
- Writes everything:
  - a changed `include_ipv6` bumps `config_rev`;
  - a changed Spamhaus effect becomes a policy change.
- Audit `settings.put` with the full body. Response: `{"ok": true}`.

**Notification config body** `NotifyCfg`, used by both routes below:

| field | rule | default |
|---|---|---|
| `notify_url` | `""` or `^https?://\S+$`, ≤500 | `""` |
| `notify_format` | `ntfy` \| `gotify` \| `webhook` | `ntfy` |
| `notify_token` | null = keep stored, `""` = remove, else `^[\x21-\x7e]*$` ≤256 | null |
| `public_url` | null, or `^https?://([A-Za-z0-9.-]+\|\[[0-9A-Fa-f:.]+\])(:\d{1,5})?$` ≤200 (IDN rejected) | null |

How the effective values are resolved (`_notify_values`):
- **URL:** if `notify_url` equals the mask of the stored URL, the stored URL is used.
- **Token:** if `notify_token` is null, the stored token is used, but only if the URL has the same scheme, host and
  port as the stored URL (default ports normalized); otherwise `""`.
- **Public URL:** `public_url`, or the stored one.

- **`POST /api/notify/test`**:
  - global limit of 10 per 60 s, counted before any validation: 429
    `"Too many test notifications, please wait a minute"`;
  - empty URL: 422 `"Enter a notification URL first"`;
  - sends a test message. Any failure is 502 with the message, e.g. `"ntfy server answered HTTP 403 – check the
    access token and the topic's permissions"`, `"… not reachable: <ExcName>"`, or `"<host> resolves to <ip>,
    which is not allowed as a notification target"` (link-local, multicast or unspecified; also IPv4-mapped);
  - on success the fingerprint `sha256(url\nfmt\ntoken\nbase)` is remembered for **1800 s**, in memory;
  - response: `{"ok": true}`.
- **`PUT /api/notify`**:
  - a non-empty URL whose exact effective values were not successfully tested in the last 30 min: 409
    `"Send a successful test notification with these settings first – nothing was saved"`;
  - otherwise store the URL, format, token (`""` if no URL) and public URL;
  - audit `notify.put {"url": masked, "format", "token_set"}`;
  - an empty URL switches notifications off without a test;
  - response: `{"ok": true}`.

**`PUT /api/crowdsec`**: `{"mode": "lapi"|"docker", "lapi_url": ^https?://(host|[v6])(:port)?/?$ = "http://crowdsec:8080", "machine_id": ≤128 = "", "password": ≤512 = "", "container": ^[\w.-]{1,128}$ = "crowdsec"}`.
The URL pattern rejects a path, a query, a fragment and userinfo.
- An empty password reuses the stored one, **only if both the URL and the machine ID are unchanged**.
- LAPI mode without a password: 422 `"Enter the machine password (required when URL or machine ID change)"`.
- LAPI target resolving to link-local and the like: 422, worded "…not allowed as a LAPI address".
- Connection test: LAPI login plus `GET /v1/alerts?limit=1`, or for docker `cscli version`. Failure: 422 with the
  message, e.g. `"LAPI not reachable (http://127.0.0.1:1/v1): ConnectError"`. Response bodies are never echoed.
- Stores mode, URL, machine ID, password and container. Audit `crowdsec.put {"mode", "url", "machine"}`.
- Response: `{"ok": true, "message": "Connected" | first line of cscli version}`.

**`POST /api/crowdsec/cleanup`**: `{"reason": str 3..200}`.
- If the reason, stripped and casefolded, is `asn-blocker ban` or `asn-blocker captcha`: 422
  `"Decisions owned by asn-blocker are managed through runs"`.
- Otherwise deletes the decisions with that scenario whose origin is `cscli` or `cscli-import`. A CrowdSec error
  gives 502.
- Response: **`{"deleted": n}`** (no `ok` key). Audit `crowdsec.cleanup`.

**`POST /api/routing/refresh`**:
- a load is already running: 409 `"The routing table is being loaded right now"`;
- `routes_tried` (persisted) less than 600 s ago: 429 `"Tried a moment ago – please wait a few minutes"`;
- otherwise set `routes_tried = now`, start a background load, audit `routing.refresh`, and return `{"ok": true}`.

### 4.9 Runs and preview (`api/runs.py`)
- **`POST /api/runs`**: `{"kind": "plan"|"apply", "confirm": int|null}`. Extra keys such as `force` are ignored.
  - A run is in progress: 409 `"A run is already in progress"`.
  - `apply` without `crowdsec_mode`: 409 `"CrowdSec connection is not set up yet"`.
  - `confirm` given, but the kind is not `apply`, or `confirm` is not the id of the **latest** apply run, or that
    run's status is not `blocked`: 409 `"Only the latest stopped run can be confirmed"`.
  - Starts the run in a background thread and returns `{"ok": true}` at once. A concurrent `Busy` is silently
    swallowed.
  - Audit `run.apply` (apply only), with `{"confirmed_run": id}` when confirming.
- **`GET /api/preview`**: one of
  - `{"rev": int, "ban": {"total", "add", "remove"}, "captcha": {...}}`;
  - `{"busy": true}` if another preview is being computed;
  - `{"error": str}` on a source error.

  The result is cached by `(config_rev, routes_updated, last finished apply id)`.
- **`GET /api/runs?limit=`**: an int from 1 to 500, default 30, **capped at 100**. Response:
  `[{"id", "kind", "status": "running"|"ok"|"failed"|"blocked", "triggered_by", "started_at", "finished_at"|null, "summary": {...}|null, "phase": str|null, "progress": float|null}]`,
  newest first.
- **`GET /api/runs/{run_id}`**: as above, plus `"log": str` (lines joined with `\n`) and
  `"changes": [{"op": "+"|"-", "type": "ban"|"captcha", "value": cidr}]` (at most 500). Unknown id: 404
  `{"detail":"Not Found"}`.
- Summary keys:
  - `ban`, `captcha` (desired counts);
  - `<t>_added`, `<t>_removed`, `<t>_refreshed`;
  - `watch_hits: [ip]`;
  - apply only: `<t>_active`;
  - blocked runs: `stopped: [reasons]`.

### 4.10 Export and import (compatibility-critical)
**`GET /api/export`** (`api/transfer.py:20-23`): `application/json`, `Cache-Control: no-store`, no
Content-Disposition. The UI downloads it with `<a href="/api/export" download="asn-blocker.json">`. Exact
structure:

```json
{
  "version": 1,
  "asns":       [{"asn": 24940, "name": "Hetzner Online GmbH", "action": "ban", "note": "", "expires_at": null}],
  "vpn":        [{"provider": "nordvpn", "country": "DE"}],
  "vpn_modes":  {"nordvpn": "exact"},
  "exemptions": [{"kind": "asn", "value": "13335", "note": "cdn"},
                 {"kind": "cidr", "value": "203.0.113.0/24", "note": "partner"}],
  "watch":      [{"ip": "198.51.100.1", "note": ""}]
}
```

- `version`: always the integer `1`.
- `asns`: manual and automatic block rules (unlocked ASN policies with effect ban or captcha), **sorted by `asn`**.
  The keys are exactly `asn` (int), `name` (str), `action` (`ban`|`captcha`), `note` (str) and `expires_at` (a float
  ts or null; Python writes e.g. `4000000000.0`). The rule origin (`source`) is **not** exported.
- `vpn`: every selected pair, sorted by provider and then country. `country` is upper-case CC.
- `vpn_modes`: the stored mapping provider → `exact`|`net`. It may contain providers without countries, because
  every `PUT /api/vpn` writes a mode. An empty mapping is `{}`.
- `exemptions`: unlocked allow policies. First every `asn` row (value = decimal string), then every `cidr` row
  (canonical network), each ordered by value **as text**. Keys: `kind`, `value`, `note`.
- `watch`: `ip` (as stored) and `note`, in table order (unsorted).
- **Not exported:** self-protection (protected IPs and ASNs), the Spamhaus ASN-DROP setting, all settings
  (interval etc.), notification, CrowdSec and auth configuration, runs and audit log.

**`POST /api/import?confirm_own=bool`** (`api/transfer.py:26-56`). Accepted schema; unknown keys are ignored at
every level:

| key | type | limit / rule | default |
|---|---|---|---|
| `version` | `Literal[1]` | required. `1` or `1.0` accepted; `"1"` and `2` rejected | — |
| `asns` | [AsnRule] (§4.4) | ≤5000 | `[]` (null rejected) |
| `vpn` | [{`provider`: str ≤64, `country`: str ≤8}] | ≤5000; both fields must be strings | `[]` |
| `vpn_modes` | {str: `exact`\|`net`} or null | an invalid mode value gives 422 | null |
| `exemptions` | [{`kind`: `asn`\|`cidr`, `value`: str ≤64, `note`: str ≤300 = ""}] | ≤5000 | `[]` |
| `watch` | [{`ip`: str ≤64, `note`: str ≤300 = ""}] | ≤1000 | `[]` |

Processing: **everything is validated before anything is written, then written in one transaction**
(`test_import_is_validated_before_writing`).
1. Self-protection guard on `asns`: 422, as for `PUT /api/asns`.
2. Own-network guard: 409 `own_asn`, unless `confirm_own`. Only ASNs without an existing rule count.
3. Each exemption is normalized like `POST /api/exemptions`. The first invalid one gives 422 (`"Invalid: …"` or
   `"… is too large …"`).
4. Each watch IP is normalized. An invalid one gives 422 `"Not a valid IP: …"`.
5. `vpn` entries with an **unknown provider** or a country not matching `^[A-Z]{2}$` (no upper-casing here) are
   **silently skipped**. Malformed entries (e.g. a provider that is a list) give 422
   (`test_import_rejects_malformed_vpn_entries`).
6. `vpn_modes`: unknown providers are dropped. If the result is non-empty it **replaces** the stored mapping. Null
   or `{}` leaves the stored modes unchanged.
7. Write, merging with existing data. Nothing absent from the file is deleted.
   - Rules are upserted per ASN; an empty name is filled from the ASN list; the origin becomes `manual`.
   - Exemptions are upserted.
   - Watch entries are written with INSERT OR REPLACE.
   - VPN pairs that are new are added.
   - `config_rev` is bumped.
8. Audit `import {"asns": n, "exemptions": n, "watch": n, "vpn": n_kept, "confirmed_own_network": bool}`. Response:
   `{"ok": true}`.

### 4.11 Live updates: SSE `GET /api/events` (`api/events.py`, `app/events.py`)
- **Auth:** signed in. 409 or 401 JSON before the stream starts (`test_live_updates_need_a_session`).
- **Response:** 200, `Content-Type: text/event-stream; charset=utf-8`, `Cache-Control: no-store`,
  `X-Accel-Buffering: no` (for nginx), plus the security headers.
- **Wire format.** First `retry: 3000\n\n`, then:
  ```
  event: state
  data: {"rev": <config_rev>, "applied_rev": <applied_rev>, "running": <bool>, "run": <null | {"id": int, "kind": "plan"|"apply", "phase": "sources"|"plan"|"push"|"verify", "progress": float|null}>, "version": "0.7.15"}

  ```
  and keep-alive comments `: keep-alive\n\n`. There is only one event type, `state`, and no `id:` lines, so there
  are no Last-Event-ID semantics: every new stream starts with the full state.
- **Loop**, with `TICK` = 0.5 s:
  - the first `state` event is sent immediately;
  - afterwards a `state` event is sent whenever the in-process version counter has changed since the last one sent;
  - otherwise a keep-alive is sent if nothing was written for `KEEPALIVE` = 15 s;
  - every `RECHECK` = 30 s, `current_user(request)` is evaluated again. If the session is gone (logout, password
    change, reset), the stream **ends** (`test_live_updates_end_after_sign_out`);
  - the stream ends after `MAX_AGE` = 3600 s or when the client disconnects.
- **What bumps the version** (`events.changed()`):
  - every config change (`db.bump_rev`: any policy upsert, delete or expiry, VPN select or import, a change of
    `include_ipv6`);
  - run start (`run_state(id, kind, phase="sources", progress=0.0)`), every run log line, every phase change, and
    run finish (`run_state()` clears `run`).
  - Not bumped by: watch-list changes, settings other than IPv6 and Spamhaus, notification and CrowdSec settings,
    routing or attacker loads.
- **Reconnect semantics:**
  - when the stream ends normally (MAX_AGE), the browser's EventSource reconnects after `retry` = 3000 ms;
  - when the reconnect is refused (401/409), EventSource closes. The UI then reconnects with its own backoff:
    3 s, doubling up to 30 s. It warns after 10 s without a connection and announces when updates are back
    (`static/js/app-state.js:49-77`);
  - when an event's `version` differs from `session.version`, the UI shows "asn-blocker was updated – reload";
  - on a change of `rev`, `applied_rev` or `running`, the UI reloads `/api/overview`. While the stream is healthy it
    polls the overview every 120 s; otherwise every 30 s, or every 2 s while a run is running.
- There is no per-client thread: each stream is an async loop. State reads go through `asyncio.to_thread`.

---

## 5. CLI (`app/cli.py`)
Invocation: `docker exec asn-blocker python -m app.cli <command> [args]`. Each command:
- first runs `db.init()` (migrations, umask 077, DB chmod 0600);
- shares the SQLite DB with the running server. The server sees changes at once (trusted proxies and auth mode are
  read per request);
- does not touch the server's in-memory caches.

Exit code: 0 on success, 1 on failure. With no command or an unknown one, it prints the module docstring (usage) and
exits 1.

| Command | Behaviour and output |
|---|---|
| `reset-auth` | In one tx: `auth_mode = null` and **delete all sessions**. Then a new setup token (stored hashed; any older one is invalid). It does not clear `local_user`, the password hash, `trusted_proxies` or the header. Prints `Sign-in reset. Open the web UI and complete the setup with this setup token:\n  <token>\n(Any older setup token is no longer valid.)`. Exit 0. No restart is needed (`test_cli_reset_auth_prints_working_token`). Not audited. |
| `trust-proxy <entry>` | Exactly one argument, else prints `Usage: python -m app.cli trust-proxy <container name \| IP \| CIDR>   e.g. trust-proxy gerbil` and exits 1. Normalizes (§3.3); on error prints the message and exits 1. A **name** must resolve now, else `"<entry> does not resolve from inside this container – is the proxy on a shared Docker network?"` and exit 1; if it resolves, prints `<entry> -> <addr>, <addr>` (sorted). Appends the entry if missing (tx). Audit `("cli", "proxy.trust", {"entry"})`, even if it was already present. Prints `Trusted proxies: <comma list>`. If other IP/CIDR entries exist, also prints `If <list> no longer belongs to your proxy, remove it under Settings → Access: whatever gets that address next would be trusted.` Exit 0 (`test_cli_trust_proxy`). |
| `untrust-proxy <entry>` | Exactly one argument, else `Usage: python -m app.cli untrust-proxy <entry as listed>` and exit 1. Normalizes it (an error prints and exits 1). Not present: `"<entry> is not a trusted proxy. Trusted proxies: <list or ->"` and exit 1. Otherwise removes it, audits `("cli", "proxy.untrust")`, prints `Trusted proxies: <list or ->` and exits 0. There is no lock-out check. |
| `protect --list` | Prints `SSH sessions (<status>):`, then `  <ip padded to 40> <user>@<line>`; then `Protected:`, then `  <kind padded to 4> <value padded to 40> <mode padded to 16> <note>`. The mode text, for ASNs only, is `never blocked` or `at most captcha`. External text is sanitized (`sources.clean`). Exit 0. |
| `protect [IP] [--asn \| --asn-exempt]` | IP = the first argument that does not start with `--`, else the first token of `$SSH_CLIENT`, else `$SSH_CONNECTION`. No IP: prints how to run it with `docker exec -e SSH_CLIENT …` and exits 1. Not global: prints a hint to protect the public IP and exits 1. `--asn-exempt`: mode `exempt` (never blocked); otherwise `captcha` (at most captcha). The ASN is protected only with `--asn` or `--asn-exempt`. The note is `"SSH (CLI)"`. Invalid IP: `Not a valid IP: <ip>`, exit 1. A source error: `IP <ip> protected, could not determine ASN: <err>`, exit 1 (the IP stays protected). Then applies to existing rules and prints `Protected: <ip>[, AS<n> <name> (never blocked\|at most captcha)]…`, plus `Removed block rules: AS…` (exempt) or `Block rules changed to captcha: AS…`, plus `Takes effect on the next run – click 'Apply' in the web UI.` Exit 0. **Not audited.** Unknown flags are ignored. |
| `check-sources` | Live check of every external source through the real code paths: the bgp.tools routing table (**downloads it**, ~80 MB), RIPEstat announced-prefixes, network-info and searchcomplete, bgp.tools asns.csv (refreshes the ASN-name list), Spamhaus ASN-DROP, and each VPN provider. Prints `OK  ` or `FAIL` + `<name padded>  <seconds, 5.1f>s  <detail, at most 200 characters>` per source, then `\n<ok>/<total> sources OK`. Exit 0 only if all pass. |

---

## 6. Configuration relevant to HTTP and auth

**Environment variables.** They are all optional; none of them configure auth.

| Variable | Default | Effect |
|---|---|---|
| `DATA_DIR` | `/data` | DB `$DATA_DIR/asn-blocker.db`, routing table `$DATA_DIR/routes.db` |
| `LOG_FORMAT` | `text` | `json` gives JSON lines (§2.3) |
| `LOG_LEVEL` | `INFO` | root log level; an invalid value fails at import (§8) |
| `USER_AGENT` | `asn-blocker (+https://github.com/larosen/asn-blocker)` | outbound HTTP User-Agent (sources, notifications) |
| `HOST_UTMP` | `/host/utmp` | utmp file for SSH-session self-protection |
| `HOST_SESSIONS` | `/host/sessions` | systemd-logind sessions dir |
| `SSH_CLIENT` / `SSH_CONNECTION` | — | CLI `protect` default IP |
| `DOCKER_HOST` etc. | — | only for legacy docker mode (`docker.from_env()`) |

The image sets `PYTHONDONTWRITEBYTECODE=1`, `PYTHONUNBUFFERED=1`, `PYTHONNOUSERSITE=1`, `HOME=/tmp` and
`DATA_DIR=/data`. It runs as UID 10001 with `/data` as a volume.

The listen address and port are hard-coded in CMD (`0.0.0.0:8080`).

The documented compose hardening, which should be kept:
- `read_only: true`;
- tmpfs `/tmp` 16 MB with `noexec,nosuid,nodev`;
- `cap_drop: ALL`, `no-new-privileges`;
- `mem_limit: 256m`, `pids_limit: 128`, `cpus: 1`;
- **no published port** (reached through the proxy's Docker network; for tests, `127.0.0.1:18080:8080` with an SSH
  tunnel).

**DB settings relevant to HTTP and auth:** see §3.1, plus:
- `notify_*` and `public_url`;
- `lapi_*`, `crowdsec_mode`, `docker_container`;
- `config_rev` and `applied_rev` (drive `pending` and SSE).

---

## 7. Security properties to preserve (from the audit, CHANGELOG and tests)

**Audit 2026-12-08** (`docs/plans/2026-12-08-security-audit.md`). The one confirmed finding was **unauthenticated
thread and memory exhaustion via reverse DNS** (Medium), now **fixed**:
- 8 shared lookup slots, taken without blocking; when none is free there is no name and nothing is cached;
- the forward check runs inside the timed thread;
- PTR names are kept out of the trusted-name cache;
- one slot per address (lookups are shared);
- 2 dedicated slots for name learning.
- Tests: `test_reverse_lookups_are_bounded`, `test_one_address_holds_one_lookup_slot`,
  `test_proxy_name_is_learned_while_lookups_are_saturated`.

**Checked and found sound by the audit. The rewrite must keep all of these:**
- **Unauthenticated surface:** only `GET /`, `/static/*`, `/healthz`, `GET /api/session`, `POST /api/setup/auth`,
  `/api/login` and `/api/logout`. A sweep of every other route without a session returns 401.
- **Proxy auth:**
  - the header is accepted only from trusted peers; `--no-proxy-headers` keeps the peer real;
  - it must occur exactly once (`test_duplicate_identity_header_rejected`) and is stripped of whitespace;
  - reserved names are refused;
  - setup and settings refuse lock-out configurations;
  - names are learned only after a real sign-in (0.7.1 fix), never from a stale IP, and never for public IPs;
  - a name entry follows a recreated proxy container
    (`test_proxy_trusted_by_container_name_follows_new_ip`; another IP on the network gives 401).
- **Local auth:**
  - scrypt N=2^15 r=8 p=1 with constant work for unknown users (dummy hash);
  - constant-time username compare;
  - attempts counted **before** the check: 5 per 15 min per IP, IPv6 per /64, plus 20 per /48 (0.5.1 fix:
    parallel requests used to get ~9× the guesses and spike memory above 1 GB);
  - 2 hashing slots taken **before** counting;
  - bounded throttle memory (10000 → 9000);
  - 256-bit session tokens stored as SHA-256;
  - `HttpOnly`, `SameSite=Strict`, and `Secure` behind HTTPS;
  - a password change drops all sessions;
  - a 144-bit setup token, stored hashed, single use, rotated on every start before setup and on reset-auth, and
    deliberately not throttled (`test_setup_token_not_throttled_and_rotated`).
- **CSRF:** every state-changing `/api/` request needs `X-Requested-With: asn-blocker` and a matching Origin when
  present (`null` rejected); no CORS (`test_csrf_header_and_origin`, `test_security_headers_on_csrf_rejection`).
- **Headers:** the strict CSP above (no inline script or style), `frame-ancestors 'none'`, nosniff, no-referrer,
  X-Frame-Options DENY, COOP; `no-store` on the API; `no-cache` plus ETag on UI files; headers present on **every**
  response, rejections and 500s included. There are no OpenAPI or docs endpoints.
- **Body limits:** 4 MiB; chunked bodies refused (`test_body_size_limit`).
- **XSS:** all external text is escaped when rendered (AS names, VPN lists, CrowdSec alerts, the proxy username);
  log and run-log lines are stripped of control and bidi characters (`sources.clean`). A server-rendered rewrite
  must auto-escape every interpolation.
- **SSRF:**
  - notification and LAPI targets must not resolve to link-local, multicast or unspecified addresses, IPv4-mapped
    included;
  - a notification POST is pinned to the checked IP, keeping the original Host and SNI, so DNS rebinding cannot
    redirect it (`test_notifications_go_to_the_checked_address`);
  - no redirects are followed.
  - The LAPI URL pattern forbids path, query, fragment and userinfo.
- **Secrets:**
  - the LAPI password and notification token are never returned;
  - the notification URL is masked in the API and the audit log;
  - the stored token is reused only for the same scheme, host and port (`test_notify_token_bound_to_scheme_host_port`);
  - the LAPI password is reused only for the same URL and machine ID (`test_lapi_password_not_reused_for_new_url`);
  - DB and WAL are mode 0600;
  - httpx request logging is silenced;
  - LAPI errors never reflect response bodies.
- **Notification save requires a successful test** of exactly the same values (`test_notify_requires_successful_test_before_save`).
  Tests are rate-limited to 10 per minute (`test_notify_rejects_link_local_and_limits_tests`).
- **Imports are validated completely before writing.** Malformed VPN entries give 422, never 500 (bugfix plan
  task 2).
- **IPv4-mapped addresses are treated as IPv4** in the IP check and watch (bugfix plan task 3).
- **The own-network confirmation** is a safety net, not a boundary (SECURITY.md).
- **Container:** non-root, no pip, no setuid binaries, `PYTHONNOUSERSITE`, pinned digests and hashes, one worker.

Audit observations that were **deliberately not fixed** (accepted):
- the LAPI URL is SSRF-checked only at save time (admin-only);
- non-link-local metadata endpoints are allowed (e.g. `fd00:ec2::254`, `100.100.100.200`);
- blocking DNS in the async middleware for name entries when an Origin header is present;
- the throttle key is client-chosen behind a proxy that forwards a client's XFF verbatim.

Bugfix plan, deliberately not fixed:
- a delete with a non-canonical spelling silently matches nothing;
- `decision_hours < 3×interval` renews every decision on every run;
- past `expires_at` is accepted.

---

## 8. Oddities, inconsistencies and possible weaknesses (with file:line)

Security-relevant:
1. **Only the first `X-Forwarded-For` header line is read** (`auth.py:251`, Starlette `headers.get`). Some
   proxies, e.g. HAProxy `option forwardfor`, add a *separate* XFF line instead of appending to the client's one.
   Then the client-supplied first line wins, so the client IP is spoofable. That allows a throttle bypass through
   chosen buckets and a wrong `me` and own-ASN guard (verified: two lines `6.6.6.6` + `84.150.3.10` give
   `6.6.6.6`). `X-Forwarded-Host` and `X-Forwarded-Proto` also use only the first line (`main.py:51`,
   `auth.py:260`). The rewrite should join all lines in order.
2. **Local-mode setup stores the requesting peer as a trusted proxy.** The UI always submits the hidden
   `trusted_proxies` field, prefilled with the peer name or IP (`static/js/views/auth.js:14,29`), and the server
   stores it in either mode (`api/session.py:67`). If the peer is a NAT gateway rather than a real proxy, e.g. the
   Docker bridge gateway with a published port and userland-proxy, every client looks like that trusted IP. Any
   client can then choose its throttle bucket via XFF and get effectively unlimited login guesses, bounded only by
   the 2 scrypt slots.
3. **DNS failure keeps the last answer forever** (`auth.py:111-116`). If a trusted proxy *name* stops resolving,
   e.g. the container was removed (NXDOMAIN raises `gaierror`, an `OSError`), the old addresses stay trusted and
   their timestamp is refreshed every 30 s until restart. Whatever container gets that IP next is trusted, which
   is the exact situation the 0.7.1 fix tried to avoid.
4. **No Host allowlist.** The Origin check compares with the request's own `Host` (`main.py:47-53`), so a
   DNS-rebinding page passes it. Impact is limited: the host-bound cookie, the setup token and proxy trust still
   protect, so only public endpoints are usable. A rebinding page could still drive `/api/login` guesses from the
   victim's IP bucket, or read `/api/session` peer info.
5. **The "No access" page is a header-name oracle** (`auth.py:290`). `user_header_present` lets an unauthenticated
   client find the configured identity header name by trying candidates. It also reveals the peer's internal
   reverse-DNS name. Low impact, because the proxy must strip the header anyway.
6. **Setup's proxy lock-out check is weaker than the real auth check.** `api/session.py:53` and
   `api/settings.py:54` use `headers.get()` (truthy, first line). `current_user` requires exactly one non-blank
   value (`auth.py:383-384`). A blank-but-present or duplicated header passes setup and settings but then fails
   sign-in (lock-out edge case).
7. **Failed sign-ins and lockouts are never logged or audited** (`api/session.py:96-97`, `auth.py:359-361`).
   Logout is not audited either. Only successful logins are recorded.
8. **The setup password hash is computed outside the hashing slot** (`api/session.py:60`). It requires the token,
   so impact is negligible, but it is inconsistent with login and password change.
9. **The reserved-header list is a denylist and incomplete** (`auth.py:27-30`). For example `proxy-authorization`,
   `transfer-encoding`, `expect`, `range`, `if-*`, `keep-alive`, `true-client-ip`, `cf-connecting-ip` and
   `x-forwarded-server` are not listed. The setup and settings check partly compensates, because the header must
   be present on the current request.
10. **The logout cookie has different attributes** (`api/session.py:107`, Starlette default): `SameSite=lax`, no
    `HttpOnly`, no `Secure`. Harmless, but inconsistent.
11. **No session rotation on login.** An existing session cookie is not dropped when a new one is issued
    (`api/session.py:99`). Sessions have no idle timeout and no count limit.
12. **In proxy mode, an SSE stream outlives an SSO logout.** The 30 s re-check reuses the original request's
    headers (`api/events.py:32-35`), so it only ends on a trust or config change, or after 1 h.
13. **The audit stores the raw `body.ip`** for `protect.add` (`api/exemptions.py:139`), and `Protect.ip` has no
    `max_length` (`api/exemptions.py:124`). Megabytes of whitespace around a valid IP land in the audit log
    (admin-only). The `asn.put` audit stores up to 5000 full rules.
14. **Access-log evasion.** The filter drops every access-log line containing `/healthz` (`main.py:18`), so
    `GET /api/session?/healthz` is never logged.
15. A **lone surrogate** (`"\ud800"`) in a JSON string makes FastAPI's 422 renderer crash, which becomes a 500 with
    a traceback in the log. This works unauthenticated, e.g. `POST /api/login` (verified). It is a robustness
    issue, not an exploit.
16. **Unauthenticated malformed JSON gives 422, not 401**: body parsing comes before `require_user` (verified,
    framework ordering).
17. **Trailing-slash 307 redirects use an absolute `http://<Host>` Location**, even behind TLS (Starlette
    `redirect_slashes`).
18. **HEAD gives 405** on `/`, `/healthz` and every API route, while `/static/*` supports HEAD.

Functional and consistency:
19. **An empty or no-op change still bumps `config_rev`.**
    - `policies.upsert([])` always calls `bump_rev` (`store/policies.py:81`);
    - `vpn.select` and `vpn.add` always bump (`store/vpn.py:33,43`).

    So `PUT /api/asns []`, an empty import, or re-saving an unchanged VPN selection marks the configuration
    "not applied" (verified: five empty PUTs gave `rev` 5 and `pending: true`).
20. **Import does not upper-case VPN countries** (`api/transfer.py:47`). Lower-case codes are silently skipped,
    while `PUT /api/vpn` upper-cases them.
21. **Import `vpn_modes` replaces the stored mapping instead of merging** (`store/vpn.py:41-42`), so a partial
    mapping resets other providers to `exact`. An empty `{}` is treated as "not given"
    (`api/transfer.py:48`, `if data.vpn_modes`).
22. **Imported rules get origin `manual`, not `import`.** `rows()` does not set `source` (`api/rules.py:103-105`,
    `store/rules.py:46`). `"asn": true` is accepted and imported as AS1 (Pydantic lax int).
23. **Delete endpoints always answer `{"ok": true}` and write an audit entry**, even when nothing matched:
    exemptions, watch, protect, ASN (`api/exemptions.py:60-64,92-96,156-160`, `api/rules.py:129-133`).
    `DELETE /api/protect/{kind}` does not validate `kind`.
24. **`POST /api/protect` can return 502 after partially succeeding.** The IP is already protected when the ASN
    lookup fails (`api/exemptions.py:132-137`). The CLI behaves the same way (`cli.py:133-135`).
25. **The attacker-refresh throttle is set before collecting** (`api/attackers.py:45-47`), so a failed attempt
    (502) also blocks the next 30 s. It is global, not per user. The same applies to the notify-test counter
    (`api/settings.py:92-97`), consumed before validation.
26. **`POST /api/runs` can answer 200 without starting anything.** The `is_running()` check and the thread start
    race; `Busy` is swallowed (`api/runs.py:20-41`).
27. **`GET /api/runs` accepts `limit` up to 500 but caps it at 100 silently** (`api/runs.py:50-52`).
    `GET /api/attackers` silently maps invalid `days` to 7 (`app/attackers.py:241,282`).
28. **`/api/crowdsec/cleanup` answers `{"deleted": n}` without `ok`**, unlike every other write
    (`api/settings.py:173`). It strips and casefolds the reason for the own-reason check, but sends the unstripped
    reason to CrowdSec (`api/settings.py:166-169`).
29. **`GET /api/settings` returns `local_user` but not `public_url`** (`api/settings.py:16-18`).
30. **The password change is not atomic.** The new hash is written outside a transaction, then sessions are
    dropped in a separate one (`api/session.py:127-128`).
31. **CLI `protect` is not audited**, while `trust-proxy` and `untrust-proxy` are (`cli.py:106-142` vs
    `cli.py:165,191`). `trust-proxy` audits even when the entry already existed. `reset-auth` is not audited.
32. **`reset-auth` keeps `local_password_hash`, `local_user`, `trusted_proxies` and `auth_user_header`**
    (`cli.py:199-204`). They are overwritten by the next setup.
33. **Stale docstrings and comments:**
    - `events.py:3-4` says background loads bump the SSE version, but routing and attacker loads never call
      `events.changed()`;
    - `static/js/app-state.js:49` mentions a 503 refusal, but the server never sends 503.
34. **`ASN_LINE` uses Unicode `\d` and `\s`** (`api/rules.py:152`), so `POST /api/asns/parse` accepts e.g. Arabic-Indic
    digits as an ASN. `POST /api/exemptions` restricts to `[0-9]`. The setup username pattern `\w` is also
    Unicode-aware (`api/session.py:30`).
35. **An invalid `LOG_LEVEL` raises at import**, so the app does not start (`logs.py:29`).
36. **A concurrent `PUT /api/settings` can undo a just-learned proxy name.** The form still holds the old IP entry
    and replaces the list wholesale (`api/settings.py:61-62` vs `auth.py:203-214`).
37. **`_learn_in_background` starts a thread for every new IP inside a trusted CIDR that signs in** (`auth.py:387-388`,
    `226-235`), even though only exact single-IP entries can ever be converted.

---

## 9. Notes for the axum / server-rendered rewrite
- **CSRF for HTML forms.** The current CSRF defence depends on JavaScript `fetch` adding `X-Requested-With`. Plain
  HTML form posts cannot send it. Keep the Origin/Host check (with trusted `X-Forwarded-Host`, every XFH line
  considered) and add a per-session synchronizer token, or a double-submit token, for form posts. If the JSON API is
  kept, keep `X-Requested-With: asn-blocker` for it. `form-action 'self'` in the CSP already allows same-origin
  forms. Keep the CSP free of `unsafe-inline`: no inline `<script>`, no `style=` attributes.
- **Byte-for-byte compatible:**
  - the cookie name `asnb_session` and its attributes;
  - the SHA-256-hex session hashes;
  - the `scrypt$salthex$hashhex` format (N=32768, r=8, p=1, 64-byte output, UTF-8 password bytes);
  - the setup-token hash;
  - the JSON-encoded settings values;
  - the export JSON (§4.10);
  - the `/api/ranges/*.txt` format;
  - the SSE event shape, if the live updates stay.
- **Keep all numeric limits:**
  - 4 MiB body; 5/20 attempts per 900 s; 10000 → 9000 throttle eviction; 2 hashing slots; 8 + 2 lookup slots;
  - 30 s name and PTR caches; 256-entry PTR cache; 600 s learn interval;
  - 12 h sessions; a password of 12 to 1024 code points; 144-bit setup token;
  - SSE retry 3000 ms, tick 0.5 s, keep-alive 15 s, re-check 30 s, maximum age 3600 s.
- **Use the TCP peer address** (the equivalent of `--no-proxy-headers`). Never trust a framework's forwarded-header
  handling.
- A HEAD handler for `/healthz` and `/` would be harmless; the Docker healthcheck uses GET.
