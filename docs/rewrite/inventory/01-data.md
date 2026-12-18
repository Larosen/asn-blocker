# 01 – Persistent data inventory (asn-blocker, Python → Rust)

Source of truth: `origin/main` at `351af30`, app `VERSION = "0.7.15"` (`app/__init__.py`), SQLite schema
`PRAGMA user_version = 5`. Everything below was read from the code. Claims about *older* versions come from
`git log` / `git show` of this repository (history starts at 0.2.0, 2026-10-15). Migration results were checked by
running the Python migrator against synthetic old databases in a scratch directory.

Paths like `app/db.py:120` are relative to the repo root.

---

## 0. Quick facts

* One volume, `DATA_DIR` (default `/data`). The main state is **one SQLite file**, `asn-blocker.db`, in **WAL mode**.
  Next to it are the WAL sidecars, upgrade backups, a separate routing-table database `routes.db` (a cache that can be
  rebuilt), two temp files used while that table loads, and possibly a `config.json` left over from the prototype.
* Schema version = `PRAGMA user_version`. Current is **5**. Databases from before 0.7.6 have version **0** but
  already contain tables.
* 13 application tables + `sqlite_sequence`: `settings`, `policies`, `watch_ips`, `runs`, `run_log`, `run_changes`,
  `applied`, `exempt_index`, `audit_log`, `cache`, `asn_names`, `sessions`, `attack_ips`.
* `settings` is a key/value table. Every **value is JSON text** (`json.dumps`). **A fresh database has zero rows**:
  defaults exist only in code (`db.DEFAULTS`). If a key has no row, the code default is used. A row holding JSON
  `null` reads as `null`, *not* as the default.
* Secrets: the LAPI password, notification URL and notification token are stored **in plain text** (JSON strings
  in `settings`). The local password is stored as **scrypt** (`scrypt$<salt hex>$<hash hex>`, N=2^15, r=8, p=1,
  dklen=64). Session tokens and the setup token are stored as **unsalted SHA-256 hex**.
* All timestamps are **float seconds since the Unix epoch** (Python `time.time()`), stored as SQLite REAL or JSON
  numbers. The exceptions are `attack_ips.day` (`'YYYY-MM-DD'`, UTC) and the `HH:MM:SS` prefix of each run-log
  line (container local time).

---

## 1. Where data lives

### 1.1 Files in `DATA_DIR`

| File (in `DATA_DIR`) | Written by | Format | Lifecycle | Notes for Rust |
|---|---|---|---|---|
| `asn-blocker.db` | `app/db.py` (`DB_FILE = DATA_DIR / "asn-blocker.db"`) | SQLite 3, `journal_mode=WAL` (persisted in the header), `user_version` 5 | Permanent. `chmod 0600` on every start (`db.init`); errors are ignored | Take over in place. |
| `asn-blocker.db-wal`, `asn-blocker.db-shm` | SQLite | WAL sidecars | Exist while a connection is open. They are checkpointed and removed when the last connection closes cleanly. They can hold **committed data that is not yet in the main file** | Never copy or move the `.db` file without them. Open it with SQLite so the WAL is replayed. Contain the same secrets. |
| `asn-blocker.db.schema-v<N>.bak` | `db.migrate()` (0.7.9+) | Standalone SQLite copy made with `VACUUM INTO` at schema version N | Made only if migrations are pending **and N > 0**. An existing file of the same name is deleted first. Never cleaned up | Leave alone. It is the rollback path to the older image. Contains plain-text secrets. |
| `asn-blocker.db.before-v4` | 0.7.8 only (`before-v{last pending version}`) | `VACUUM INTO` copy of a schema-v3 database | Never cleaned up | Legacy file that may exist on volumes upgraded by 0.7.8. Leave alone. |
| `routes.db` | `app/routing.py` `refresh()` | SQLite, built with `journal_mode=OFF`, `synchronous=OFF`, no `user_version` (0) | Rebuilt about once a day and swapped in with an atomic `os.replace`. `chmod 0600`. Read with `file:…?mode=ro` | A rebuildable cache: Rust can reuse it read-only or rebuild it. Its metadata is in the `settings` keys `routes_*`. Schema in §2.4. |
| `routes.jsonl.part` | `routing.refresh()` (`path().with_suffix(".jsonl.part")`) | The raw `https://bgp.tools/table.jsonl` download (cap 256 MiB) | Temp file, deleted in `finally` | Can be deleted if left behind by a crash. |
| `routes.db.new` | `routing.refresh()` (`path().with_suffix(".db.new")`) | SQLite being built | Temp file, deleted in `finally`; renamed to `routes.db` on success | Same as above. |
| `config.json` | The 0.1.0 prototype. The current code **only reads it** (`db._migrate_prototype`) | JSON (§3.6) | Never deleted or renamed. Imported once, guarded by the setting `migrated_v1` | Decide whether to support this import (§3.6). |

Nothing else is written to the volume. Legacy Docker mode (`crowdsec.DockerCli.add`) writes a temp file
`/tmp/asn-blocker-<16 hex>.txt` **inside the CrowdSec container** and removes it afterwards. That file is not on
our volume.

Process and permission details:
* `db.init()` calls `os.umask(0o077)` **before** opening or migrating, so the DB, `-wal`/`-shm` and `.bak` files are
  created as 0600. `routes.db` is `chmod`ed to 0600 explicitly.
* The container runs as uid 10001 with a read-only root fs. Only `/data` and the `/tmp` tmpfs (16 MiB) are writable.
* `DATA_DIR.mkdir(parents=True, exist_ok=True)` runs on the first connection.

### 1.2 SQLite connection conventions (`app/db.py:conn/tx`)

* `sqlite3.connect(DB_FILE, timeout=30, isolation_level=None)` gives autocommit mode with a 30 s busy timeout.
  There is one connection per thread.
* Every connection runs `PRAGMA journal_mode=WAL` and `PRAGMA foreign_keys=ON`. No foreign keys are declared, so
  the second pragma has no effect.
* Writes go through `tx()`: a process-wide `threading.RLock` plus `BEGIN IMMEDIATE … COMMIT/ROLLBACK`. Some
  single-statement writes (`db.put` without a cursor, `routes_tried`) run in autocommit.
* **A second process writes the same file:** the CLI (`python -m app.cli …`) runs `db.init()` (including
  migrations) and writes settings, sessions, policies and audit rows while the server is running. The Rust version
  must tolerate concurrent writers (WAL + busy timeout) or provide an equivalent CLI.
* `routes.db` is opened read-only through URI `file:<path>?mode=ro` and reopened when its inode or mtime changes.

### 1.3 Environment variables

Read directly by code in `app/`:

| Variable | Read at | Default | Meaning |
|---|---|---|---|
| `DATA_DIR` | `app/db.py:10` (import time) | `/data` (the Dockerfile also sets `ENV DATA_DIR=/data`) | Directory for every file in §1.1 (`routing.path()` uses `db.DATA_DIR`). |
| `LOG_FORMAT` | `app/logs.py:23` | `text` | `json` (any case) gives one JSON object per line: `{"ts": ISO-8601 UTC with ms, "level": lower-case, "logger", "msg", "run_id"?, "exc"?}`. Anything else gives text: `"%(asctime)s %(levelname)-7s %(name)s: %(message)s"`, date format `%Y-%m-%d %H:%M:%S`. |
| `LOG_LEVEL` | `app/logs.py:29` | `INFO` | Root log level, upper-cased (Python level names). The `httpx`/`httpcore` loggers are forced to WARNING because their request URLs can contain tokens. |
| `USER_AGENT` | `app/sources.py:23` | `asn-blocker (+https://github.com/larosen/asn-blocker)` | User-Agent of all outbound HTTP requests (data sources and notifications). Undocumented. |
| `HOST_UTMP` | `app/selfprotect.py:17` | `/host/utmp` | Host utmp file (read-only bind mount) used to detect active SSH sessions. |
| `HOST_SESSIONS` | `app/selfprotect.py:19` | `/host/sessions` | Host systemd-logind session directory (`/run/systemd/sessions`, read-only) used to detect SSH sessions. |
| `SSH_CLIENT`, then `SSH_CONNECTION` | `app/cli.py:118` (CLI `protect` only) | unset | When no IP argument is given, the first space-separated field is the IP to protect. |

Set in the Dockerfile but not read by app code: `PYTHONDONTWRITEBYTECODE=1`, `PYTHONUNBUFFERED=1`,
`PYTHONNOUSERSITE=1`, `HOME=/tmp`, `PIP_NO_CACHE_DIR=1`, `PIP_DISABLE_PIP_VERSION_CHECK=1`.

Used only by tests: `ASNB_DEMO_RICH` and `ASNB_DEMO_SLOW` (`tests/ui/server.py`). `tests/conftest.py` sets `DATA_DIR`
to a temp directory.

Read implicitly by libraries (not referenced in app code; listed for behaviour parity):
* httpx clients are created with the default `trust_env=True`, so `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY`
  (and, depending on the httpx version, `SSL_CERT_FILE`/`SSL_CERT_DIR`) affect data-source, LAPI and notification
  requests.
* In legacy Docker mode, the docker SDK's `docker.from_env()` reads `DOCKER_HOST`, `DOCKER_TLS_VERIFY` and
  `DOCKER_CERT_PATH`.
* `TZ` / the container's local time zone sets the `HH:MM:SS` prefix of run-log lines (`time.strftime`).
* uvicorn takes its settings from CMD flags (`--host 0.0.0.0 --port 8080 --workers 1 --no-proxy-headers
  --no-server-header --timeout-graceful-shutdown 5`), not from env.

### 1.4 Other inputs (read-only, not migrated)

* `/host/utmp`: glibc `struct utmp`, 384 bytes per record, `USER_PROCESS` = 7. Only `ut_addr_v6` is trusted.
* `/host/sessions/*`: logind key=value files. Uses `REMOTE_HOST`, `STATE`, `USER`, `TTY`, `REALTIME`; `*.ref`
  files are skipped.
* Bundled data: `app/data/continents.json` and `app/data/country_names.json` (`{"codes": {lower name: ISO2},
  "names": {ISO2: name}}`).

### 1.5 State that is *not* persisted (lost on restart, nothing to migrate)

* Login throttle buckets (`auth._failed`) and the scrypt concurrency slots.
* "Notification was tested" fingerprints (`notify._tested`, valid 30 min). After a restart, notification settings
  must be tested again before they can be saved.
* Proxy DNS caches (`auth._names`, `_reverse`, `_learn_tried`).
* Live-update version counter and current-run snapshot (`events.py`), the preview cache (`engine._preview`) and the
  recommended-count cache (`attackers._recommended`).
* `attackers.added`: automatic rules waiting to be applied immediately. They are already in `policies`; after a
  restart they are applied at the next regular run instead.
* The setup token itself (only its hash is stored). A new token is created at every start while setup is not
  complete.
* Browser-side only: `localStorage["asnb-theme"]` (UI theme).

---

## 2. SQLite schema at `user_version = 5`

### 2.1 Exact DDL (from `sqlite_master` of a freshly initialised database)

A fresh database and one migrated from version 0 or 3 produce the **same objects**, checked by running the
migrator on a fresh DB and on a synthetic 0.2.0-era DB. The stored DDL text can differ only in whitespace, because
SQLite rewrites `CREATE TABLE runs` after `ALTER TABLE`. A fresh database also passes through steps 2–5: it creates
the legacy tables, converts zero rows, and drops them.

```sql
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE policies (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      source TEXT NOT NULL CHECK (source IN ('asn','cidr','ip','vpn','list')),
      value TEXT NOT NULL,
      effect TEXT NOT NULL CHECK (effect IN ('ban','captcha','cap','allow')),
      locked INTEGER NOT NULL DEFAULT 0 CHECK (locked IN (0,1)),
      name TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', origin TEXT NOT NULL DEFAULT 'manual',
      created REAL NOT NULL DEFAULT 0, updated REAL NOT NULL DEFAULT 0, expires_at REAL);
CREATE UNIQUE INDEX policies_one_per_kind ON policies(source, value, locked, CASE WHEN effect IN ('ban','captcha') THEN 'block' ELSE effect END);
CREATE INDEX policies_effect ON policies(effect, source);

CREATE TABLE watch_ips (ip TEXT PRIMARY KEY, note TEXT NOT NULL DEFAULT '', last_status TEXT);

CREATE TABLE runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, status TEXT NOT NULL, triggered_by TEXT NOT NULL,
  started_at REAL NOT NULL, finished_at REAL, summary TEXT, phase TEXT, progress REAL);
CREATE TABLE run_log (run_id INTEGER NOT NULL, seq INTEGER NOT NULL, line TEXT NOT NULL, PRIMARY KEY (run_id, seq)) WITHOUT ROWID;
CREATE TABLE run_changes (run_id INTEGER NOT NULL, op TEXT NOT NULL, type TEXT NOT NULL, value TEXT NOT NULL);
CREATE INDEX run_changes_run ON run_changes(run_id);

CREATE TABLE applied (type TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (type, value));
CREATE TABLE exempt_index (cidr TEXT NOT NULL, label TEXT NOT NULL);

CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, user TEXT NOT NULL,
  action TEXT NOT NULL, detail TEXT);
CREATE TABLE cache (key TEXT PRIMARY KEY, value TEXT NOT NULL, fetched_at REAL NOT NULL);
CREATE TABLE asn_names (asn INTEGER PRIMARY KEY, name TEXT NOT NULL, class TEXT, cc TEXT);
CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, user TEXT NOT NULL, expires REAL NOT NULL);

CREATE TABLE attack_ips (day TEXT NOT NULL, ip TEXT NOT NULL, asn INTEGER, as_name TEXT NOT NULL DEFAULT '',
  alerts INTEGER NOT NULL, scenarios TEXT NOT NULL DEFAULT '[]', last_seen REAL NOT NULL, PRIMARY KEY (day, ip));
CREATE INDEX attack_ips_asn ON attack_ips(asn, day);

-- implicit: CREATE TABLE sqlite_sequence(name,seq)  (AUTOINCREMENT tables: runs, audit_log, policies)
-- implicit autoindexes: sqlite_autoindex_{applied,attack_ips,cache,sessions,settings,watch_ips}_1
```

Notes:
* `PRIMARY KEY AUTOINCREMENT` matters: ids of `runs`, `audit_log` and `policies` are **never reused**. Run ids
  appear in notification links (`<public_url>/#/runs/<id>`) and in the audit detail `{"confirmed_run": id}`.
  `sqlite_sequence` must be kept.
* `policies_one_per_kind` is an **expression index**. For each (source, value, locked) there is at most one "block"
  policy (ban *or* captcha), one `cap` and one `allow`.
* There are no foreign keys. `run_log` and `run_changes` reference `runs.id` only by convention.
* The legacy tables `asn_rules`, `exemptions`, `vpn_rules` and `protected` **no longer exist** from v4 on (§3).

### 2.2 Tables, columns, writers and readers

#### `settings` (owner `app/db.py`: `get`, `put`, `bump_rev`)
| Column | Type | Meaning |
|---|---|---|
| `key` | TEXT PK | Setting name (§4). |
| `value` | TEXT NOT NULL | `json.dumps(value)` (default `ensure_ascii=True`, so non-ASCII text is `\uXXXX`-escaped). Read with `json.loads`. |

Upsert SQL: `INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`.
Read SQL: `SELECT value FROM settings WHERE key=?`. No row means `DEFAULTS.get(key)`; keys missing from DEFAULTS
give `None`.

#### `policies`: every rule (owner `app/store/policies.py`)
Facades: `store/rules.py` (ASN block rules), `store/exemptions.py`, `store/vpn.py`, `store/protection.py`
(self-protection) and `store/lists.py` (Spamhaus). Also written by migration step 4 and by the prototype import.
Read by `policy.py` (`evaluate`, `explain`, `guard_ips`), `engine.py`, `attackers.py` and the API routers.

| Column | Type / constraint | Meaning and value domain |
|---|---|---|
| `id` | INTEGER PK AUTOINCREMENT | Opaque id. Shown by Check-IP "why" (`wins`). Protection changes delete and re-insert rows, so ids change. |
| `source` | TEXT, CHECK in `asn,cidr,ip,vpn,list` | Kind of network source. |
| `value` | TEXT NOT NULL | Depends on `source`. `asn`: decimal ASN without the `AS` prefix (`'24940'`); readers use `int(value)`. `cidr`: Python-canonical network (`str(ipaddress.ip_network(v, strict=False))`, e.g. `'203.0.113.0/24'`, `'2001:db8::/48'`); exemptions need prefix ≥ /8 (v4) or ≥ /16 (v6). `ip`: one canonical IP with no prefix length; IPv4-mapped IPv6 is converted to IPv4. `vpn`: `'<provider id>:<CC>'`, e.g. `'nordvpn:DE'`. `list`: only `'spamhaus-asndrop'`. |
| `effect` | TEXT, CHECK in `ban,captcha,cap,allow` | `ban` = block, `captcha` = captcha, `cap` = at most captcha (never banned), `allow` = never blocked. Precedence per address: allow > cap > ban > captcha (`RANK = {"allow":3,"cap":2,"ban":1,"captcha":0}`). |
| `locked` | INTEGER 0/1 | 1 = self-protection. Contradicting rules are rejected, and a run fails instead of running without it. |
| `name` | TEXT '' | ASN rules: the AS name (filled from `asn_names` if empty). Spamhaus: `'Spamhaus ASN-DROP'`. Otherwise `''`. |
| `note` | TEXT '' | Free text. Automatic rules: `'automatic: <reason>'`. ASN protection: `'<note> (<ip>)'`. CLI protection: `'SSH (CLI)'`. Web protection default: `'by <user>'`. |
| `origin` | TEXT 'manual' | `'manual'` (default), `'import'` (only the prototype `config.json` import), `'attackers'` (automatic rules). The API exposes it as the rule's `"source"`. |
| `created` | REAL 0 | Epoch seconds at insert. Kept when an upsert updates the row. Rows from migration step 4: ASN rules get the old `updated_at`, protections get the old `created`, exemptions/VPN/Spamhaus get `0`. |
| `updated` | REAL 0 | Epoch of the last change (`upsert`, `set_effect`). |
| `expires_at` | REAL NULL | Epoch seconds, NULL = permanent. Only ASN block rules get one (API `AsnRule.expires_at`, must be > 0 and < 4102444800; values in the past are accepted; automatic rules use now + days·86400). Readers treat `expires_at <= now` as inactive. The scheduler deletes them (`policies.expire`). |

Combinations the current code **writes**:

| source | effect | locked | Written by | UI concept |
|---|---|---|---|---|
| asn | ban / captcha | 0 | `store/rules.upsert` (API `PUT /api/asns`, import, automatic rules), `rules.apply_protection` (ban→captcha via `set_effect`) | ASN rule |
| asn | allow | 0 | `store/exemptions.add` | Exempt ASN |
| cidr | allow | 0 | `store/exemptions.add` | Exempt network |
| vpn | allow | 0 | `store/vpn.select/add` | VPN exemption |
| list | ban / captcha | 0 | `store/lists.set_spamhaus` (from `PUT /api/settings`) | Spamhaus ASN-DROP |
| ip | allow | 1 | `store/protection.add` | Protected IP |
| asn | allow | 1 | `store/protection.add/set_mode` (mode `exempt`) | Protected ASN, never blocked |
| asn | cap | 1 | `store/protection.add/set_mode` (mode `captcha`) | Protected ASN, at most captcha |

The evaluator also handles `cidr` ban/captcha, unlocked `ip` allow, unlocked `asn` cap, locked `cidr` allow and
locked `vpn` allow, but **nothing writes these today** (see Oddities).

Key SQL (`store/policies.py`):
```sql
-- upsert: look up the row of the same kind
SELECT id, created FROM policies WHERE source=? AND value=? AND locked=? AND effect IN (?[,?]);   -- ('ban','captcha') or (effect)
UPDATE policies SET effect=?, name=?, note=?, origin=?, updated=?, expires_at=? WHERE id=?;
INSERT INTO policies(source, value, locked, effect, name, note, origin, updated, expires_at, created) VALUES(?,?,?,?,?,?,?,?,?,?);  -- created = updated = now
-- active filter
... WHERE (expires_at IS NULL OR expires_at > ?)
-- expiry (scheduler, every ~30 s)
SELECT ... FROM policies WHERE expires_at <= ?;  DELETE FROM policies WHERE id=?;
```
Every write calls `db.bump_rev(c)` (`config_rev += 1`) in the same transaction.

#### `watch_ips` (owner `app/store/watch.py`)
| Column | Type | Meaning |
|---|---|---|
| `ip` | TEXT PK | `str(ipaddress.ip_address(input.strip()))`. IPv4-mapped spellings are stored **as typed** (`'::ffff:1.2.3.4'`). |
| `note` | TEXT '' | Free text (≤ 300 chars at the API). |
| `last_status` | TEXT NULL | Result of the last successful apply: `'ban'`, `'captcha'` or `'clear'`. NULL = not checked yet. **Legacy `'frei'`** (German, before 0.5.0) is possible; the UI shows anything that is not `ban`/`captcha` as clear. |

Writers: `watch.add` (`INSERT OR REPLACE INTO watch_ips(ip,note) VALUES(?,?)`, which **resets `last_status` to
NULL**), `watch.set_status` (from `runs.commit_apply`), `watch.delete`. Readers: engine (status check after every
run), overview, exemptions API, export.

#### `runs` (owner `app/store/runs.py`, driven by `engine.run`)
| Column | Type | Meaning |
|---|---|---|
| `id` | INTEGER PK AUTOINCREMENT | Run id. |
| `kind` | TEXT | `'plan'` (compute only) or `'apply'`. No CHECK. |
| `status` | TEXT | `'running'`, `'ok'`, `'failed'` or `'blocked'` (stopped by the sanity check). No CHECK. |
| `triggered_by` | TEXT | Username (local user or proxy header value) or `'scheduler'`. |
| `started_at` | REAL | Epoch. |
| `finished_at` | REAL NULL | Epoch. NULL while running. |
| `summary` | TEXT NULL | JSON object (`json.dumps`). NULL while running and for runs marked interrupted at startup. Keys: `ban`, `captcha` (number of desired ranges); `ban_added`, `ban_removed`, `ban_refreshed`, `captcha_added`, `captcha_removed`, `captcha_refreshed`; `watch_hits` (list of IPs); for apply runs that pushed: `ban_active`, `captcha_active`; for blocked runs: `stopped` (list of reason strings). Failed runs keep whatever was filled in, possibly `{}`. Runs from before 0.6.2 have no `stopped` key. |
| `phase` | TEXT NULL | Added in v5: `'sources'` → `'plan'` → `'push'` → `'verify'`. NULL once finished. |
| `progress` | REAL NULL | Added in v5: 0..1 within the phase (set during `push`), else NULL or 0.0. |

Behaviour that depends on stored runs: `engine.next_due()` uses the **latest finished apply run**. The next run is
at `started_at + interval_hours·3600` if its status is `ok` or `blocked`, otherwise `started_at + 3600`. It is None
if there was never an apply or `crowdsec_mode` is unset. "Apply anyway" reads the last blocked apply's
`summary.ban/captcha` (`api/runs.py`, `engine._sanity`). On startup, `runs.mark_interrupted()` appends a log line
`"<HH:MM:SS> ERROR: interrupted by a restart"` to every `running` run and sets `status='failed', finished_at=now,
phase=NULL, progress=NULL`.

#### `run_log` (owner `store/runs.py`, added in v5)
| Column | Type | Meaning |
|---|---|---|
| `run_id` | INTEGER | `runs.id`. |
| `seq` | INTEGER | 0-based line number. PK (`run_id`, `seq`), `WITHOUT ROWID`. |
| `line` | TEXT | `"<HH:MM:SS local> <message>"`. The message goes through `sources.clean(msg, 600)`: control and bidi characters become `?`, and it is cut to 600 chars + `…`. |

The API joins lines with `"\n"` (`runs.log_text`). Each line is inserted in its own transaction while the run
progresses.

#### `run_changes` (owner `store/runs.py`)
| Column | Type | Meaning |
|---|---|---|
| `run_id` | INTEGER | `runs.id` (index `run_changes_run`). |
| `op` | TEXT | `'+'` (new range) or `'-'` (removed range). |
| `type` | TEXT | `'ban'` or `'captcha'`. |
| `value` | TEXT | Canonical CIDR. |

Written once per run (plan and apply) after the plan phase. The API returns at most 500 per run
(`LIMIT 500`, no ORDER BY). There is no PK. This table can be large (one row per changed range, up to 150,000 per
type per run, 100 runs kept).

#### `applied`: last state pushed to CrowdSec (owner `store/runs.py`)
| Column | Type | Meaning |
|---|---|---|
| `type` | TEXT | `'ban'` or `'captcha'`. |
| `value` | TEXT | Canonical CIDR (`str(ipaddress.ip_network)`). PK (type, value). |

Replaced completely in one transaction after a successful apply (`commit_apply`: `DELETE FROM applied`, insert,
then `exempt_index`, `watch_ips.last_status` and `applied_rev`). Read by Check IP, the overview counts and "me"
status, `GET /api/ranges/{ban|captcha}.txt`, the preview, the sanity check (previous space/count), the protect page
and plan runs without a backend.

#### `exempt_index`: what the last apply exempted and why (owner `store/runs.py`)
| Column | Type | Meaning |
|---|---|---|
| `cidr` | TEXT | Exempted network (canonical). No PK; duplicates are possible. |
| `label` | TEXT | One of: `'VPN <Provider name> <CC>'`, `'Exempt AS<n>'`, `'Manual'` / `'Manual: <note>'`, `'Self-protection'` / `'Self-protection: <note>'`, `'Self-protection AS<n>'`, `'Non-public range'`, `'SSH session <user>@<line>'`. |

Replaced on each successful apply. Read only by `engine.check_ip`.

#### `audit_log` (owner `app/db.py`: `audit()` / `audit_log()`)
| Column | Type | Meaning |
|---|---|---|
| `id` | INTEGER PK AUTOINCREMENT | |
| `ts` | REAL | Epoch. |
| `user` | TEXT | A username, the proxy header value, or a system actor: `'cli'`, `'system'`, `'automatic'`, `'scheduler'`. |
| `action` | TEXT | §5.3. |
| `detail` | TEXT NULL | `json.dumps(detail, ensure_ascii=False)` (UTF-8 kept, unlike settings), or NULL. The API returns it **as the raw JSON string** and the UI parses it. |

Written in its own transaction, *after* the change it records (not atomic with it).

#### `cache` (owner `app/db.py`: `cache_get` / `cache_put`)
| Column | Type | Meaning |
|---|---|---|
| `key` | TEXT PK | §6.1. |
| `value` | TEXT | JSON (`json.dumps`, ASCII-escaped). |
| `fetched_at` | REAL | Epoch of the write. Freshness is checked by the *reader's* `max_age`. |

Write: `INSERT OR REPLACE INTO cache(key,value,fetched_at) VALUES(?,?,?)`.

#### `asn_names`: local copy of bgp.tools `asns.csv` (written by `app/sources.py`; read by `sources.py` and `attackers.py`)
| Column | Type | Meaning |
|---|---|---|
| `asn` | INTEGER PK | ASN (< 2^32). |
| `name` | TEXT NOT NULL | AS name (`''` if missing). |
| `class` | TEXT | bgp.tools class (e.g. contains "Eyeball", "Content", "Carrier"/"Transit"); `''` if missing. Lower-cased and substring-checked for recommendations. |
| `cc` | TEXT | Country code; `''` if missing. |

Fully replaced (`DELETE FROM asn_names` + insert of more than 10,000 rows) about weekly; the time is stored in
`asn_names_updated`. Used for search, names and type warnings. RIPEstat is the fallback when the table is empty.
It is a cache that can be rebuilt.

#### `sessions` (owner `app/auth.py`)
| Column | Type | Meaning |
|---|---|---|
| `token_hash` | TEXT PK | `sha256(token.encode()).hexdigest()` (64 lower-case hex chars) of the cookie value. |
| `user` | TEXT | Username at sign-in. |
| `expires` | REAL | Epoch: creation + 43,200 s (12 h). Fixed, not extended on use. |

Details in §5.1.

#### `attack_ips`: attacker history (owner `app/attackers.py`)
| Column | Type | Meaning |
|---|---|---|
| `day` | TEXT | `'YYYY-MM-DD'` in UTC, from the alert's `start_at` or `created_at` (ISO; `Z` accepted). If unparsable, today (UTC). |
| `ip` | TEXT | Canonical global IP (IPv4-mapped converted to IPv4). PK (day, ip). |
| `asn` | INTEGER NULL | From CrowdSec enrichment `source.as_number`, else a RIPE or routing-table lookup. NULL until backfilled. |
| `as_name` | TEXT '' | `source.as_name`, cleaned to ≤ 120 chars. |
| `alerts` | INTEGER | Number of alerts that day (accumulates). |
| `scenarios` | TEXT '[]' | JSON array of scenario names `author/name`, sorted, at most 20 (union of old and new). |
| `last_seen` | REAL | Epoch of the newest alert. |

Upsert SQL (`attackers.collect`):
```sql
INSERT INTO attack_ips(day, ip, asn, as_name, alerts, scenarios, last_seen) VALUES(?,?,?,?,?,?,?)
ON CONFLICT(day, ip) DO UPDATE SET alerts=alerts+excluded.alerts, scenarios=excluded.scenarios,
  last_seen=max(last_seen, excluded.last_seen), asn=coalesce(excluded.asn, asn),
  as_name=CASE WHEN excluded.as_name<>'' THEN excluded.as_name ELSE as_name END
```
Backfill: `UPDATE attack_ips SET asn=? WHERE ip=? AND asn IS NULL`. The reports use
`day >= date('now', '-<days-1> days')` with SQLite's UTC `date()`.

### 2.3 Table ownership (enforced by `tests/test_architecture.py`)
`policies`→`store/policies.py`, `watch_ips`→`store/watch.py`,
`runs`/`run_changes`/`applied`/`exempt_index`→`store/runs.py` (`run_log` too, though it is not listed),
`attack_ips`→`attackers.py`, `routes`→`routing.py`, `sessions`→`auth.py`,
`settings`/`cache`/`audit_log`→`db.py`. `asn_names` is **not** in the map: `sources.py` writes and reads it, and
`attackers.py` reads it.

### 2.4 `routes.db` (separate file; owner `app/routing.py`)
```sql
CREATE TABLE routes (prefix TEXT NOT NULL, asn INTEGER NOT NULL, PRIMARY KEY (prefix, asn)) WITHOUT ROWID;
CREATE INDEX routes_asn ON routes(asn);
```
* Rows come from `https://bgp.tools/table.jsonl` lines `{"CIDR": "...", "ASN": int, "Hits": int}`. A row is kept
  if the CIDR parses strictly, `0 < ASN < 2^32`, prefix ≥ /8 (v4) or ≥ /16 (v6), the network is global, and
  `Hits ≥ 5` (a missing `Hits` counts as 5). `prefix` is the canonical CIDR string. Inserted with `INSERT OR IGNORE`.
* A load is rejected unless it has at least 500,000 IPv4 **and** 100,000 IPv6 prefixes.
* Used only when `fresh()` holds: `routes_updated` is within 3 days (`MAX_AGE` = 259,200 s), `routes_count` is
  truthy, and the file exists. Otherwise RIPEstat is asked.
* Lookup of an IP: candidate prefixes from /32 (or /128) down to /8 (or /16); the most specific match wins and all
  ASNs announcing it are returned.

---

## 3. Migration history

### 3.1 Mechanism (`app/db.py:migrate`)
```
MIGRATIONS = [(1,"base schema",BASE_SCHEMA), (2,"self-protection mode per ASN",_m2_protection_mode),
              (3,"lifetime of ASN rules",_m3_rule_lifetime), (4,"all rules in one policy table",_m4_policies),
              (5,"append-only run log, run phase and progress",_m5_run_log)]
```
1. `v = PRAGMA user_version`. If any step is pending **and `v > 0`**, the database is copied first:
   `DELETE <DB>.schema-v<v>.bak` if it exists, then `VACUUM INTO '<DATA_DIR>/asn-blocker.db.schema-v<v>.bak'`.
   (0.7.8 named it `asn-blocker.db.before-v4`.) **Version-0 databases are never backed up.**
2. For each step with version > current: `BEGIN IMMEDIATE`, re-read `user_version` and `ROLLBACK`/skip if another
   process already migrated, run the step, `PRAGMA user_version = <n>`, `COMMIT`. Any error rolls back that step
   and is re-raised, so startup fails. Each step is its own transaction, so a crash leaves the DB at the last
   completed step.
3. Step 1 is a SQL script split on `;` (there are no `;` inside comments or strings). The other steps are Python
   functions.
4. After the migrations, `db.init()` runs `chmod 0600` and then the prototype import (§3.6).
5. A database newer than the code (`user_version > 5`) is not detected: nothing runs and the app starts.

### 3.2 App version → schema state found in the wild

| App versions | `user_version` | Shape |
|---|---|---|
| 0.1.0 | – | Prototype: `config.json` only, no SQLite. |
| 0.2.0 – 0.3.x | 0 | BASE tables **without** `protected` and `attack_ips`; `asn_rules` without `expires_at`. |
| 0.4.0 – 0.7.2 | 0 | Adds table `protected` (no `mode`). |
| 0.7.3 – 0.7.5 | 0 | Adds `attack_ips` + index, `asn_rules.expires_at`, `protected.mode`. Fresh DBs had `mode … CHECK (mode IN ('exempt','captcha'))` inline. DBs upgraded from ≤ 0.7.2 got `ALTER TABLE protected ADD COLUMN mode TEXT NOT NULL DEFAULT 'exempt'` **without** the CHECK. |
| 0.7.6 – 0.7.7 | 3 | Numbered migrations 1–3. Still the legacy rule tables. |
| 0.7.8 | 4 | `policies` table; legacy tables dropped; backup `*.before-v4`. |
| 0.7.9 – 0.7.15 (current) | 5 | `run_log`, `runs.phase/progress`, `runs.log` dropped; backup `*.schema-v<N>.bak`. |

Versions 1 and 2 appear only if a migration crashed between steps. They must still be supported.

### 3.3 The steps, exactly

**Step 1: base schema** (idempotent, `CREATE … IF NOT EXISTS`; on a v0 DB it only creates missing tables and does
not change existing ones):
```sql
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS asn_rules (
  asn INTEGER PRIMARY KEY, name TEXT NOT NULL DEFAULT '', action TEXT NOT NULL CHECK (action IN ('ban','captcha')),
  note TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT 'manual', updated_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS vpn_rules (provider TEXT NOT NULL, country TEXT NOT NULL, PRIMARY KEY (provider, country));
CREATE TABLE IF NOT EXISTS exemptions (
  kind TEXT NOT NULL CHECK (kind IN ('asn','cidr')), value TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (kind, value));
-- Self-protection: IPs/ASNs that must never be blocked
CREATE TABLE IF NOT EXISTS protected (kind TEXT NOT NULL CHECK (kind IN ('asn','ip')), value TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '', created REAL NOT NULL DEFAULT 0, PRIMARY KEY (kind, value));
CREATE TABLE IF NOT EXISTS watch_ips (ip TEXT PRIMARY KEY, note TEXT NOT NULL DEFAULT '', last_status TEXT);
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, status TEXT NOT NULL, triggered_by TEXT NOT NULL,
  started_at REAL NOT NULL, finished_at REAL, summary TEXT, log TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS run_changes (run_id INTEGER NOT NULL, op TEXT NOT NULL, type TEXT NOT NULL, value TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS run_changes_run ON run_changes(run_id);
-- last applied target state (for IP checker, downloads, lockout warning)
CREATE TABLE IF NOT EXISTS applied (type TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (type, value));
-- exemptions with their origin from the last run
CREATE TABLE IF NOT EXISTS exempt_index (cidr TEXT NOT NULL, label TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, user TEXT NOT NULL,
  action TEXT NOT NULL, detail TEXT);
CREATE TABLE IF NOT EXISTS cache (key TEXT PRIMARY KEY, value TEXT NOT NULL, fetched_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS asn_names (asn INTEGER PRIMARY KEY, name TEXT NOT NULL, class TEXT, cc TEXT);
CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user TEXT NOT NULL, expires REAL NOT NULL);
-- Attackers seen by CrowdSec's own detections, one row per IP and day (CrowdSec itself keeps alerts ~7 days)
CREATE TABLE IF NOT EXISTS attack_ips (day TEXT NOT NULL, ip TEXT NOT NULL, asn INTEGER, as_name TEXT NOT NULL DEFAULT '',
  alerts INTEGER NOT NULL, scenarios TEXT NOT NULL DEFAULT '[]', last_seen REAL NOT NULL, PRIMARY KEY (day, ip));
CREATE INDEX IF NOT EXISTS attack_ips_asn ON attack_ips(asn, day);
```

**Step 2: self-protection mode** (only if `PRAGMA table_info(protected)` has no `mode`):
```sql
ALTER TABLE protected ADD COLUMN mode TEXT NOT NULL DEFAULT 'exempt' CHECK (mode IN ('exempt','captcha'));
```
`'exempt'` = never blocked. `'captcha'` = may get a captcha but is never banned. Only ASNs use it.

**Step 3: lifetime of ASN rules** (only if `asn_rules` has no `expires_at`):
```sql
ALTER TABLE asn_rules ADD COLUMN expires_at REAL;   -- NULL = permanent
```

**Step 4: all rules in one `policies` table** (not idempotent; data transform):
```sql
CREATE TABLE policies ( ...exactly as in §2.1... );
CREATE UNIQUE INDEX policies_one_per_kind ON policies(source, value, locked, CASE WHEN effect IN ('ban','captcha') THEN 'block' ELSE effect END);
CREATE INDEX policies_effect ON policies(effect, source);
-- ins := INSERT OR IGNORE INTO policies(source, value, effect, locked, name, note, origin, created, updated, expires_at) VALUES(?,?,?,?,?,?,?,?,?,?)
```
then, in this order (each `SELECT *` in rowid order):

| From | Row inserted (source, value, effect, locked, name, note, origin, created, updated, expires_at) |
|---|---|
| each `asn_rules` r | (`'asn'`, `str(r.asn)`, `r.action`, 0, `r.name`, `r.note`, `r.source`, `r.updated_at`, `r.updated_at`, `r.expires_at`) |
| each `exemptions` r | (`r.kind`, `r.value`, `'allow'`, 0, `''`, `r.note`, `'manual'`, 0, 0, NULL) |
| each `vpn_rules` r | (`'vpn'`, `r.provider || ':' || r.country`, `'allow'`, 0, `''`, `''`, `'manual'`, 0, 0, NULL) |
| each `protected` r | (`r.kind`, `r.value`, `'cap'` if `r.kind='asn' AND r.mode='captcha'` else `'allow'`, **1**, `''`, `r.note`, `'manual'`, `r.created`, `r.created`, NULL) |
| setting `spamhaus_asndrop` if `json.loads(value)` ∈ {`"ban"`,`"captcha"`} | (`'list'`, `'spamhaus-asndrop'`, that value, 0, `'Spamhaus ASN-DROP'`, `''`, `'manual'`, 0, 0, NULL) |

```sql
DELETE FROM settings WHERE key='spamhaus_asndrop';
DROP TABLE asn_rules; DROP TABLE exemptions; DROP TABLE vpn_rules; DROP TABLE protected;
```
Tricky parts:
* `settings.spamhaus_asndrop` is a **JSON-encoded** string (`'"ban"'`, `'"captcha"'` or `'null'`). Decode it before
  comparing. The key is deleted in every case.
* `asn_rules.source` was always the default `'manual'` in every released version (no code wrote another value).
* `INSERT OR IGNORE` also silently skips rows that would violate a constraint. The old PKs make collisions
  impossible: an ASN that is both a rule and an exemption gives two rows (block group and allow group); an ASN that
  is both exempted and protected gives two rows (locked 0 and 1).
* `config_rev` is **not** bumped (the rules do not change).

**Step 5: append-only run log, run phase and progress** (not idempotent):
```sql
CREATE TABLE run_log (run_id INTEGER NOT NULL, seq INTEGER NOT NULL, line TEXT NOT NULL, PRIMARY KEY (run_id, seq)) WITHOUT ROWID;
-- for each row of: SELECT id, log FROM runs WHERE log != ''
--   for (i, line) in enumerate(log.split("\n")):  INSERT INTO run_log VALUES(id, i, line)
ALTER TABLE runs DROP COLUMN log;        -- needs SQLite >= 3.35.0
ALTER TABLE runs ADD COLUMN phase TEXT;
ALTER TABLE runs ADD COLUMN progress REAL;
```
Tricky parts:
* Before 0.7.9 the whole log was rewritten as `"\n".join(lines)` (no trailing newline). Split on `\n` only, with
  `seq` starting at 0. An empty log gives no rows.
* Logs before 0.5.0 are in German and their lines were not cleaned. Embedded newlines become extra lines, which is
  harmless.

### 3.4 Startup sequence that depends on data (server, `main.lifespan`)
1. `db.init()`: umask 077 → migrate → `chmod 0600` → prototype import.
2. `runs.mark_interrupted()` (§2.2 `runs`).
3. If `auth_mode` is falsy: `auth.new_setup_token()` stores a new `setup_token_hash` and the plain token is logged
   at WARNING: `Initial setup: setup token = <token>`.
4. The scheduler thread starts (§6.3).

The CLI (`python -m app.cli`) runs `db.init()` as well, so migrations can also run from the CLI.

### 3.5 Recommended Rust migrator (behaviour-equivalent)
```
v = user_version
if v > 5: refuse or handle explicitly (Python would silently start)
if v in 1..=4: VACUUM INTO "<db>.schema-v{v}.bak" (delete an existing file first)   // Python skips this for v = 0
if v < 1: step1 (CREATE IF NOT EXISTS ...);                          set user_version=1   // fresh or legacy v0
if v < 2: if !has_column(protected, mode)      { ALTER ... ADD mode }; set 2
if v < 3: if !has_column(asn_rules, expires_at){ ALTER ... ADD expires_at }; set 3
if v < 4: step4 (transform as above);                                 set 4
if v < 5: step5;                                                      set 5
each step: BEGIN IMMEDIATE; re-check user_version; step; PRAGMA user_version=n; COMMIT
then: chmod 0600; prototype import (if supported); mark interrupted runs
```
Fixtures to port as Rust tests: `tests/test_architecture.py::test_database_from_before_numbered_migrations` (v0,
0.7.2 shape) and `::test_migration_to_policies_keeps_every_rule_and_a_backup` (v3 with every rule kind and
Spamhaus); `tests/test_expiry.py::test_old_database_gets_the_expiry_column` (v0 DB that has only `asn_rules`);
`tests/test_selfprotect.py::test_old_database_gets_the_mode_column` (v0 DB that has only `protected`).
For Rust-only schema changes, use `user_version` 6+ and keep the `.bak` convention. The Python image would start
on a v6 database without noticing (see 3.1.5), so rolling back to Python needs the backup.

### 3.6 Prototype import (`db._migrate_prototype`, not versioned, runs on every start)
Runs if `DATA_DIR/config.json` exists **and** `settings.migrated_v1` is not truthy. Invalid JSON returns silently
and is retried at the next start. Keys read:
```json
{"asns": [{"asn": 24940, "name": "HETZNER", "action": "ban", "note": "x"}],
 "vpn_whitelist": [{"provider": "nordvpn", "country": "DE"}],
 "exempt_asns": [207137], "manual_exempt": ["198.51.100.7"], "include_ipv6": false, "widen_vpn_ips": true}
```
In one transaction:
* `policies.upsert` of `asns` → (asn, `str(asn)`, `action`, name, note, origin `'import'`); `vpn_whitelist` →
  (vpn, `'provider:country'`, allow); `exempt_asns` → (asn, `str(a)`, allow); `manual_exempt` →
  (cidr, the value **as given, not normalised**, allow).
* `include_ipv6 = bool(cfg.include_ipv6)`.
* If `widen_vpn_ips` is set: `vpn_modes = {"nordvpn":"net","mullvad":"net","surfshark":"net"}`.
* `migrated_v1 = true`, `config_rev += 1`. Together with the bump of `policies.upsert` the import raises `config_rev` by **2**
  (corrected in phase 6; this file first said 1).

`policies.upsert` accepts all four effects (`ban`, `captcha`, `cap`, `allow`; corrected in phase 6) and raises `ValueError` for any other effect, which aborts startup (see Oddities).

---

## 4. Settings key/value store

**Encoding:** `settings.value` = `json.dumps(v)`. Python `json` writes `true`/`false`/`null`, ints, floats via
`repr` (for example `1765540000.123456`), and strings with `\uXXXX` escapes for non-ASCII. Reads accept any JSON.
`db.get(key)` returns the decoded row if one exists (including JSON `null`), else `DEFAULTS.get(key)`, else `None`.
A fresh DB has **no rows**. Only the keys in the table below are ever written.

Legend: **S** = secret. "W" = writers, "R" = readers (module / API).

| Key | Default (in code) | JSON type / domain | Meaning | W | R |
|---|---|---|---|---|---|
| `auth_mode` | `None` | `null` \| `"proxy"` \| `"local"` | Sign-in mode. Falsy = setup not done (API 409, setup token issued at start). | `api/session.setup_auth`; CLI `reset-auth` writes `null` | auth, api/deps, session, settings, overview, main |
| `auth_user_header` | `"Remote-User"` | string `^[A-Za-z0-9-]{1,64}$`, not a reserved header and not `sec-*` | Header that carries the username in proxy mode. | setup_auth; `PUT /api/settings` (always) | auth |
| `trusted_proxies` | `[]` | array of strings: canonical CIDR (`"10.9.9.9/32"`, `"172.18.0.0/16"`) or lower-case host/container names (`"gerbil"`, `"gerbil.pangolin"`, since 0.7.0) | Peers whose user header and `X-Forwarded-For` are trusted. | setup_auth; `PUT /api/settings`; CLI `trust-proxy`/`untrust-proxy`; `auth.learn_proxy_name` (replaces a `/32` or `/128` entry with the learned container name) | auth, main (CSRF origin), overview |
| `local_user` | `"admin"` | string `^[\w.@-]{1,64}$` | Username for local login. | setup_auth (local mode only) | session login, settings |
| `local_password_hash` | `None` | `null` \| string `scrypt$<32 hex>$<128 hex>` | **S (hashed)**. Local password (§4.1). | setup_auth (local); `PUT /api/account/password` | session login and password change |
| `setup_token_hash` | *(not in DEFAULTS → None)* | `null` \| 64 lower-case hex | **S (hashed)**. SHA-256 of the current setup token. `null` after setup. | `auth.new_setup_token` (each start while not set up; CLI reset-auth); setup_auth writes `null` | `auth.check_setup_token` |
| `crowdsec_mode` | `None` | `null` \| `"lapi"` \| `"docker"` | CrowdSec backend. Falsy = not configured: no scheduler runs, no attacker collection, apply refused. | `PUT /api/crowdsec` | crowdsec, engine, api runs/session/overview |
| `lapi_url` | `"http://crowdsec:8080"` | string `^https?://(host\|[v6])(:port)?/?$` | LAPI base URL (`/v1` is appended). | `PUT /api/crowdsec` | crowdsec, settings |
| `lapi_machine_id` | `""` | string ≤ 128 | LAPI machine login. | `PUT /api/crowdsec` | crowdsec, settings |
| `lapi_password` | `""` | string ≤ 512 | **S, plain text.** LAPI machine password. Never returned (only `lapi_password_set`). Reused only when URL and machine id are unchanged. | `PUT /api/crowdsec` | crowdsec |
| `docker_container` | `"crowdsec"` | string `^[\w.-]{1,128}$` | CrowdSec container name for legacy Docker mode. | `PUT /api/crowdsec` | crowdsec |
| `interval_hours` | `48` | int 6..336 | Hours between scheduled apply runs (1 h retry after a failure). | `PUT /api/settings` | engine, overview |
| `decision_hours` | `168` | int 24..26280, and ≥ 2 × interval | Lifetime of CrowdSec decisions (spread −20 %, at least 3 intervals). | `PUT /api/settings` | engine |
| `include_ipv6` | `False` | bool | Also block IPv6 prefixes of ASNs. Changing it bumps `config_rev`. | `PUT /api/settings`; prototype import | policy |
| `sanity_percent` | `30` | int 5..100 | Largest change a run may make without confirmation. | `PUT /api/settings` | engine `_sanity` |
| `vpn_modes` | `{}` | object provider id → `"exact"` \| `"net"` | Per VPN provider: exact server IPs, or the /24 (IPv6 /64) around them. A missing key means `"exact"`. | `store/vpn.select/add` (API `PUT /api/vpn/{pid}`, import); prototype import | store/vpn, policy, engine |
| `notify_url` | `""` | string `^(https?://\S+)?$` ≤ 500 | **S, plain text** (ntfy topic, Gotify path or webhook path carries the secret). Shown only masked as `scheme://host[:port]/***`. `""` = notifications off. | `PUT /api/notify` | notify, attackers (`_notify_new` gate), settings |
| `notify_format` | `"ntfy"` | `"ntfy"` \| `"gotify"` \| `"webhook"` | Payload format. | `PUT /api/notify` | notify |
| `notify_token` | `""` | string of printable ASCII `[\x21-\x7e]` ≤ 256 | **S, plain text.** Sent as `Authorization: Bearer …` (ntfy, webhook) or `X-Gotify-Key` (Gotify). If the form leaves the token field empty (`null` = keep), the stored token is kept only when the new URL has the same scheme, host and port; otherwise it becomes `""`. It is always `""` when the URL is empty. | `PUT /api/notify` | notify |
| `public_url` | `None` | `null` \| string `^https?://(host\|[v6])(:port)?$` ≤ 200 | UI address used for links in notifications. Can be set but not cleared through the API. A `null` row is written when it was never known (both form and DB empty). | `PUT /api/notify` (always writes it); 0.5.4–0.5.5 settings PUT likewise | notify |
| `config_rev` | `0` | int | Configuration revision. +1 on every rule or relevant settings change (`db.bump_rev`). | every policy write, vpn select/add, settings PUT (ipv6), prototype import | overview, events (SSE), engine (applied_rev, preview key), attackers cache key |
| `applied_rev` | `0` | int | The `config_rev` read at the **start** of the last successful apply. `config_rev != applied_rev` means changes are not applied yet. | `runs.commit_apply` | overview, events |
| `attackers_last_id` | `0` | int | Highest CrowdSec alert id seen (including filtered alerts). Collections only count alerts with a larger id. | attackers.collect | attackers.collect |
| `attackers_updated` | `None` | `null` \| float epoch | Last successful collection. Sets the look-back (`max(2, min(168, hours since + 2))` h, 168 h when `null`) and the hourly schedule. | attackers.collect | attackers, engine scheduler, recommended cache key |
| `attackers_error` | `None` | `null` \| string (uncleaned `str(CrowdSecError)`) | Why the last collection failed. | attackers.collect | attackers.report |
| `attackers_notified` | `{}` | object `"<asn>"` → float epoch | Last "keeps attacking" notification per ASN. Entries older than 30 days are pruned on the next notify pass, which only runs when `notify_url` is set. | attackers `_notify_new`, `auto_rules` | same |
| `attackers_auto` | `None` | `null` \| `"captcha"` \| `"recommended"` | Automatic rules from attackers (off when `null`). | `PUT /api/attackers/auto` | attackers |
| `attackers_auto_days` | `30` | int ∈ {7, 30, 90} | Lifetime of automatic rules. | `PUT /api/attackers/auto` | attackers |
| `attackers_auto_added` | `{}` | object `"<asn>"` → float epoch | When an automatic rule was added. The ASN is not re-added within its lifetime. Pruned on each auto pass. | attackers.auto_rules | same |
| `routes_updated` | `None` | `null` \| float epoch | Last complete routing-table load. | routing.refresh | routing (`fresh`, `due`), engine preview key, policy log |
| `routes_count` | `0` | int | Prefixes in `routes.db` (v4 + v6). | routing.refresh | routing |
| `routes_tried` | `None` | `null` \| float epoch | Last load attempt (hourly retry after a failure; on-demand reload refused within 600 s). | routing.refresh; `POST /api/routing/refresh` | routing, settings API |
| `routes_error` | `None` | `null` \| string ≤ 300 chars (+`…`), cleaned | Last load error. Cleared on success. | routing.refresh | routing.status |
| `asn_names_updated` | *(not in DEFAULTS → None, used as 0)* | float epoch | Last refresh of `asn_names`. On failure it is set to now − 6 days (retry in 1 day). | sources.refresh_asn_names; engine scheduler | engine scheduler |
| `migrated_v1` | *(not in DEFAULTS → None)* | `true` | The prototype `config.json` has been imported. | db._migrate_prototype | same |

**Legacy key:** `spamhaus_asndrop` (`null` \| `"ban"` \| `"captcha"`, default `None`, in DEFAULTS up to 0.7.7). It
existed until schema v3, was converted to a `list` policy and **deleted by step 4**. No code reads it after
migration. A v ≤ 3 database may hold it as `'null'`. No other keys were ever written in any released version: the
set of keys written across all of git history equals the table above plus `spamhaus_asndrop`.

Settings PUT details (`api/settings.put_settings`): it writes exactly `interval_hours`, `decision_hours`,
`include_ipv6`, `sanity_percent`, `trusted_proxies` and `auth_user_header` (also in local mode). `spamhaus_asndrop`
is in the request body but is stored as a policy (`lists.set_spamhaus`). From 0.2.0 to 0.5.5, `notify_url` and
`notify_format` were written by the same generic loop; in 0.5.4–0.5.5 so were `notify_token` and `public_url`.
None of this changes the key set.

### 4.1 Password hash (`app/auth.py:hash_password/verify_password`), unchanged since 0.2.0
* Format: `"scrypt$" + salt.hex() + "$" + dk.hex()`, 168 chars. Salt = 16 random bytes (32 lower-case hex chars).
  dk = 64 bytes (128 lower-case hex chars).
* KDF: `hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**15, r=8, p=1, maxmem=64 MiB)`; dklen is the
  Python default of **64**. In Rust (`scrypt` crate): `Params::new(15, 8, 1, 64)`.
* Stored in `settings` as a JSON string: `local_password_hash = "\"scrypt$…$…\""`.
* Verify: split on `$` into exactly 3 parts (the first part is **not** checked against `"scrypt"`). Recompute
  with `bytes.fromhex(salt)` and compare `calc.hex()` with the stored hash part using constant-time string compare.
  The stored hex must therefore be lower case. With no hash stored, a dummy hash (`"scrypt$" + "00"*16 + "$" +
  "00"*64`) is computed so the timing is the same, and the result is false.
* Password limits: 12..1024 chars at setup and change; ≤ 1024 at login.
* Test vector (computed with Python `hashlib.scrypt` using exactly these parameters): password `correct horse battery`, salt bytes `00 01 … 0f`:
  `scrypt$000102030405060708090a0b0c0d0e0f$c72e940880b3f15bff3fa26a3a49140f80ce9a1c4dd2d5d27bab10014071ba940e69017c5b87f1c53e2d2f784748418b61923aa2cf494de3caf64e37f21c96d6`

---

## 5. Sessions, setup token, audit log

### 5.1 Sessions (local mode only; proxy mode uses no sessions)
* Token: `secrets.token_urlsafe(32)` (43-char base64url, 256 bits). Cookie `asnb_session`: `HttpOnly`,
  `SameSite=Strict`, `Path=/`, `Max-Age=43200`, `Secure` when the request is https (scheme or any
  `X-Forwarded-Proto` containing `https`).
* Stored: `INSERT INTO sessions VALUES(sha256_hex(token), user, now + 43200)`. Before each insert:
  `DELETE FROM sessions WHERE expires < now` (the only cleanup; there is no scheduled job).
* Validate: `SELECT user FROM sessions WHERE token_hash=? AND expires>?`. The expiry is fixed (not sliding), and the
  row's `user` is trusted as the identity.
* Invalidation: logout deletes the row. Password change and CLI `reset-auth` run `DELETE FROM sessions`.
* Existing sessions stay valid after the upgrade if Rust uses the same hash (unsalted SHA-256 of the UTF-8 cookie
  value, lower-case hex) and the same cookie name.

### 5.2 Setup token
* `secrets.token_urlsafe(18)` (24 chars, 144 bits). Only `sha256_hex(token)` is stored, in setting
  `setup_token_hash`. The plain token is printed in the container log at each start while `auth_mode` is unset, and
  by CLI `reset-auth`. Each new token replaces the previous one.
* Check: `hmac.compare_digest(sha256_hex(token or ""), stored)`; missing or null hash → 403. Not throttled.
* Single use: successful setup writes `setup_token_hash = null` in the same transaction as `auth_mode`.
* `reset-auth` (CLI) sets `auth_mode = null`, deletes all sessions and issues a new token. It does **not** clear
  `local_user`, `local_password_hash`, `trusted_proxies` or `auth_user_header`.

### 5.3 Audit log
Row format in §2.2. `ts` = epoch float. `detail` = JSON text with `ensure_ascii=False`, or NULL. Every action
written by the current code:

| action | user | detail |
|---|---|---|
| `setup.auth` | username (local) or the proxy header value | `{"mode": "proxy"\|"local"}` |
| `login` | username | `{"ip": "<client ip>"}` |
| `account.password` | user | NULL |
| `settings.put` | user | `{"interval_hours", "decision_hours", "include_ipv6", "sanity_percent", "spamhaus_asndrop", "trusted_proxies", "auth_user_header"}` |
| `notify.put` | user | `{"url": "<masked>", "format": "...", "token_set": bool}` |
| `crowdsec.put` | user | `{"mode", "url" (LAPI URL), "machine"}` |
| `crowdsec.cleanup` | user | `{"reason", "deleted": int}` |
| `routing.refresh` | user | NULL |
| `run.apply` | user | `{"confirmed_run": <run id>}` or NULL |
| `asn.put` | user | `[{"asn","name","action","note","expires_at"}, …]`, plus `{"confirmed_own_network": true}` appended if confirmed |
| `asn.delete` | user | `{"asn": n}` or `{"asns": [n, …]}` |
| `asn.expired` | `scheduler` | `[{"asn", "action"}, …]` |
| `attackers.auto` | `automatic` | `[{"asn", "action", "expires_at"}, …]` |
| `attackers.auto.put` | user | `{"mode": null\|"captcha"\|"recommended", "days": int}` |
| `exemption.add` / `exemption.delete` | user | `{"kind", "value"}` |
| `watch.add` / `watch.delete` | user | `{"ip"}` |
| `protect.add` | user | `{"ip": <as submitted>, "asns": [int], "asn_mode": "exempt"\|"captcha"\|null}` |
| `protect.mode` | user | `{"asn", "mode"}` |
| `protect.delete` | user | `{"kind", "value"}` |
| `vpn.put` | user | `{"provider", "countries": [CC], "mode": "exact"\|"net"}` |
| `import` | user | `{"asns", "exemptions", "watch", "vpn": counts, "confirmed_own_network": bool}` |
| `proxy.trust` / `proxy.untrust` | `cli` | `{"entry"}` |
| `proxy.name_learned` | `system` | `{"ip", "name"}` |

Legacy actions and shapes that may exist in old rows (retention is by count, not age):
* `proxy.names_learned` (0.7.0): `{ "<ip>": "<name>", … }`. The current UI still has a label for it.
* `settings.put` from 0.2.0–0.5.0: the detail contains the **unmasked `notify_url`** (secret) plus `notify_format`.
  From 0.5.1 the URL is masked; 0.5.4–0.5.5 also include `public_url` and `notify_token_set`.
* `import` from 0.2.0: `{"asns": n}` only.
* Pre-0.5.0 rows may carry German texts in other places (run logs); audit action names were English from the start.

---

## 6. Cached data, retention and cleanup jobs

### 6.1 `cache` table keys

| Key | Value (JSON) | Written by | Max age used when read |
|---|---|---|---|
| `prefixes:<asn>` | sorted unique list of prefix strings as RIPEstat returns them (not re-normalised) | `sources.asn_prefixes`, **only in RIPEstat fallback mode** (no fresh routing table) | 6 h (`PREFIX_TTL`) for runs; 7 days for the size column in `GET /api/asns` |
| `ipinfo:<ip>` | `{"asns": [int], "prefix": "<cidr or ''>"}` (prefix ≤ 64 chars) | `sources.ip_info` (RIPEstat fallback only) | 24 h |
| `holder:<ip>` | string ≤ 200 chars (whois org/descr/netname) or `""` | `sources.ip_holder` | 24 h |
| `spamhaus_asndrop` | `[{"asn": int, "name": str, "cc": str}]`, 1..20,000 entries | `sources.spamhaus_asndrop` | 6 h (bypassed for apply runs, which use `fresh=True`) |
| `vpn:<provider id>` | `[[CC (≤2, upper), country name (≤60), ip-or-hostname (≤255)], …]` ≤ 50,000 | `sources.Provider.entries` | 1 h (`PROVIDER_TTL`); **unbounded** (`inf`) for Check-IP's "VPN neighbours" |
| `asnsize:<asn>` | int (IPv4 addresses after collapse) | `attackers._fetch_sizes` (top 30 attacking ASNs) | 7 days |

`<ip>` is the address text as passed in, normally canonical. VPN provider ids (used in `vpn:` keys, policy values
and `vpn_modes`): `nordvpn, mullvad, surfshark, ivpn, pia, airvpn, protonvpn, windscribe, ipvanish, privado, ovpn,
purevpn, expressvpn, cyberghost, torguard, privatevpn, vyprvpn, fastestvpn, vpnunlimited, vpnsecure`. None were
renamed or removed in the repository's history.

The whole `cache` table can be emptied on upgrade without losing data (it only makes the first run slower). The
same holds for `asn_names` and `routes.db`.

### 6.2 Retention rules

| Data | Rule | Where |
|---|---|---|
| `cache` | `DELETE FROM cache WHERE fetched_at < now - 7*86400` | `db.prune()`, daily |
| `audit_log` | `DELETE FROM audit_log WHERE id <= (SELECT max(id) FROM audit_log) - 20000` (keep the newest 20,000) | `db.prune()`, daily |
| `attack_ips` | `DELETE FROM attack_ips WHERE day < date('now', '-180 days')` (UTC) | `db.prune()`, daily |
| `runs` (+ `run_changes`, `run_log`) | Keep the newest 100 runs (`KEEP = 100`, plan and apply together). On every `runs.finish`: `DELETE FROM run_changes WHERE run_id IN (SELECT id FROM runs ORDER BY id DESC LIMIT -1 OFFSET 100)`, the same for `run_log`, then `DELETE FROM runs WHERE id IN (… OFFSET 100)` | `store/runs.finish` |
| `sessions` | Expired rows are deleted only when a new session is created | `auth.create_session` |
| `policies` with `expires_at <= now` | Deleted, `config_rev` bumped, audit `asn.expired` for the ASN block rules among them, then an immediate apply run (only if an apply has happened before, §6.3) | `engine.expire_rules`, every scheduler tick (~30 s) |
| `applied`, `exempt_index` | Replaced on each successful apply | `runs.commit_apply` |
| `asn_names` | Replaced weekly | scheduler |
| `routes.db` | Replaced daily (old file kept on failure; stops being used after 3 days) | scheduler |
| `attackers_notified` / `attackers_auto_added` | Entries older than 30 days / the rule lifetime are dropped whenever they are rewritten | attackers |
| `.bak` backups, `config.json` | Never cleaned | – |

### 6.3 Scheduler (`engine.scheduler`, one thread in the server, 30 s ticks; the CLI has none)
Each tick, in order:
1. `expire_rules()`. If anything expired, a "release" is pending, which forces the next step at once.
2. If `next_due()` is not None and has passed (or a release is pending) and no run is active:
   `run("apply", "scheduler")`. `next_due()` is None until there has been at least one apply run and while
   `crowdsec_mode` is unset, so expiry and automatic rules do not trigger a run before the first manual apply.
3. `db.prune()` if more than 86,400 s since the last prune. It is held in memory, so the first prune runs in the
   first tick after every start.
4. If `crowdsec_mode` is set, `attackers_updated` is more than 3,600 s old, and the last attempt was more than
   900 s ago: `attackers.collect()`. This chains `_backfill`, `_fetch_sizes`, `auto_rules` and `_notify_new`.
5. If automatic rules were added: an apply is due at once.
6. `routing.due()` (`routes_updated` more than 24 h old **and** `routes_tried` more than 1 h old):
   `routing.refresh()`.
7. If `asn_names_updated` is more than 7 days old: `refresh_asn_names()`; on failure,
   `asn_names_updated = now - 6 d`.

---

## 7. Export / import file (user-held data, version 1)

`GET /api/export` returns, and `POST /api/import` accepts:
```json
{"version": 1,
 "asns": [{"asn": 24940, "name": "...", "action": "ban|captcha", "note": "...", "expires_at": null}],
 "vpn": [{"provider": "nordvpn", "country": "DE"}],
 "vpn_modes": {"nordvpn": "net"},
 "exemptions": [{"kind": "asn|cidr", "value": "...", "note": "..."}],
 "watch": [{"ip": "...", "note": "..."}]}
```
The export does **not** include self-protection, Spamhaus, settings or secrets. Import limits: 5,000 asns, vpn
entries and exemptions each, 1,000 watch entries. Unknown providers and non-`[A-Z]{2}` countries are skipped.
Everything is written in one transaction. Users may hold such files from any version; the format has not changed.

---

## 8. Oddities, inconsistencies and dead data

**Legacy data that may exist in old databases or volumes**
1. `asn-blocker.db.before-v4` (0.7.8) and `asn-blocker.db.schema-v<N>.bak` files hold **plain-text secrets** and
   are never deleted. A second upgrade from the same version overwrites the earlier backup.
2. **Version-0 databases (≤ 0.7.5) get no backup** before migration (`schema_version(c) > 0` guard), even though
   step 4 is destructive (it drops four tables).
3. `watch_ips.last_status = 'frei'` from before 0.5.0. It renders as "clear". It is overwritten at the next
   successful apply only if the IP is still watched.
4. `audit_log` rows from 0.2.0–0.5.0 can contain the **unmasked notification URL** (`settings.put` detail).
   Retention is 20,000 rows, so on quiet installations these can survive for a long time.
5. `audit_log` action `proxy.names_learned` (0.7.0) has a different detail shape (`{ip: name}`).
6. `trusted_proxies` on installations that ran 0.7.0 may contain container names that are **not** the proxy (the
   0.7.0 name-learning bug; the 0.7.1 changelog asks users to check).
7. `runs` from before 0.6.2 have no `summary.stopped`. Run logs before 0.5.0 are German and uncleaned.
   Interrupted runs have `summary = NULL`.
8. `config.json` (prototype) is never removed. If `migrated_v1` is missing (for example the DB was deleted but
   `config.json` was kept), it is imported again.
9. In ≤ 0.7.5 databases the `protected.mode` column may lack its CHECK constraint (added by an ad-hoc `ALTER`
   without CHECK). This only matters to code that reads `protected` before step 4.
10. ASN exemptions written by 0.2.0–0.5.0 used `str(int(value))` without a range check, so `'0'` or negative values
    are possible in theory. Step 4 carries them into `policies`. An exempt ASN without prefixes makes every run
    fail closed (`Exempt AS<n>: no prefixes`), so such a row would already have been noticed.

**Inconsistencies and bugs**
11. `db.get()` treats a stored JSON `null` as a real value, not as "use the default". This works for today's
    nullable keys, but a Rust port must not "fill in defaults" for null rows.
12. `setup_token_hash`, `asn_names_updated` and `migrated_v1` are missing from `DEFAULTS` (they read as `None`).
13. `verify_password` ignores the scheme prefix (any `x$salt$hash` with 3 parts is accepted as scrypt) and needs
    lower-case hex in the stored hash.
14. A prototype `config.json` with an `action` other than ban/captcha, or an `asns` entry without `asn`, makes
    `db.init()` raise, so **the app does not start**. The 0.2.x code skipped such rows (`INSERT OR IGNORE` with a
    CHECK). Prototype `manual_exempt` values are stored unnormalised (e.g. `'198.51.100.7'` with no `/32`); prototype
    ASN values are `str()`-ed without validation, and a non-numeric one would crash every `int(value)` reader.
15. `public_url` cannot be cleared through the API (`c.public_url or db.get("public_url")`).
16. Switching from local to proxy mode (via `reset-auth`) leaves the old `local_user`/`local_password_hash` in
    place. This is dead but still-secret data.
17. `attackers_notified` is pruned only when `notify_url` is set. Without notifications, stale entries written by
    `auto_rules` stay.
18. `attackers_last_id` never goes backwards. If CrowdSec's database is reset and alert ids restart at 1, new alerts
    are ignored until their ids pass the stored value.
19. `attackers_error` stores an uncleaned and unbounded `str(e)`, unlike `routes_error` (cleaned, ≤ 300).
20. `watch.add` uses `INSERT OR REPLACE`: re-adding or importing an existing watched IP resets `last_status` to NULL.
    Watched IPs keep IPv4-mapped spellings (`::ffff:a.b.c.d`), which other tables do not.
21. Deletes of watch, exemption and protection entries with a non-canonical spelling silently match nothing
    (`docs/plans/2026-12-08-bugfix-plan.md`, deliberately not fixed). ASN rules accept an `expires_at` in the past;
    such a rule is inactive at once and deleted within about 30 s.
22. `policies.expire()` deletes **any** expired policy, but only ASN block rules can have `expires_at` today, and only
    those are reported in `asn.expired`.
23. Audit rows are written after, and separately from, the change they describe, so a crash in between loses the
    audit row.
24. Run-log timestamps use container local time with no date. Everything else is UTC or epoch.
25. `asn_names` is missing from the architecture test's OWNERS map, and `attackers.py` reads it directly.
26. `run_changes` has no PK and one row per added or removed range per run. Changes are recorded before the sanity
    check, so stopped runs and plan runs are not limited by the 150,000-range cap. 100 runs are kept. The API shows
    only 500 per run, in unspecified order. Expect a large table on busy installations.
27. `exempt_index` has no PK or index. It holds every exempt network of the last apply (non-public ranges, every VPN
    server IP, SSH sessions).
28. Migration step 5 needs SQLite ≥ 3.35 (`DROP COLUMN`). Steps 4 and 5 are not idempotent, so they rely entirely on
    `user_version` and the per-step transaction.
29. The migrator ignores `user_version > 5` (it starts normally on an unknown newer schema).

**Dead or never-written data paths**
30. The evaluator supports policy combinations that nothing writes: `cidr` + ban/captcha (CIDR block rules),
    unlocked `ip` + allow (labelled "Manual"), unlocked `asn` + cap, locked `cidr` + allow, locked `vpn` + allow.
    `exemptions.listing()` would not show an unlocked `ip` allow row. The schema CHECKs allow all of them.
31. `origin = 'import'` is produced only by the prototype import. API and file imports store `'manual'`, so the
    rules' `"source"` field does not tell file imports apart.
32. `PRAGMA foreign_keys=ON` is set but no foreign keys exist.
33. `asn_rules.source` (legacy) was never written with anything but its default `'manual'`.
34. `prefixes:<asn>` and `ipinfo:<ip>` cache entries are only written in RIPEstat fallback mode. With a fresh routing
    table they stop being refreshed and age out after 7 days.
