# Changelog

## Unreleased

### Changed
- The map on the overview shows the blocked share of a tile as a continuous scale up to 100 %. Before, everything over
  10 % had the same red, and 1 to 10 % was almost as strong.

## 0.8.1 (2026-12-21)

The navigation and the design of the web interface are reworked. The database, the commands and the Docker setup do
not change.

### Changed
- **Navigation** is a sidebar with the groups Rules, Monitor and System. It shows the number of network rules and
  recommended attackers, marks problems, and updates live. Phones get a tab bar at the bottom. VPN providers have
  their own entry.
- **One search field** for pages, actions, networks and IP addresses (Ctrl+K, Cmd+K on macOS).
- **The map on the overview** has one tile per /8 network, red by the share that is blocked, with a disc for captcha.
  Select a tile to see its /16 networks and the blocked ranges, each with "Why?".
- The bar with Preview and Apply no longer covers the content.
- Attacking IPs open in a side panel.

### Fixed
- A change made in the web interface updates the Apply bar in open pages at once, not only on the next page load.
- Small ranges no longer disappear from the map because their share was rounded to zero.
- The map legend called reserved address space "Not blocked".
- The page for changing the password was not linked anywhere. It opens from the user name in the navigation.

## 0.8.0 (2026-12-19)

asn-blocker is rewritten in Rust. Read [docs/release-notes-0.8.0.md](docs/release-notes-0.8.0.md) first: it starts
with what you have to change in your Docker setup, then describes the migration and how to roll back.

### Before you update
- **Docker socket mode is removed.** Remove the `docker.sock` mount; connect CrowdSec through the LAPI (Settings →
  CrowdSec). The first apply after that takes over the decisions the old mode had written with `cscli`.
- **Commands**: `docker exec asn-blocker asn-blocker <command>` instead of `python -m app.cli <command>`.
- A custom `command:`, `entrypoint:` or Python-based `healthcheck:` in your compose file must go; the image starts
  `asn-blocker serve` and has its own health check. There is no shell in the image.
- `USER_AGENT` is no longer read.
- Image, volume, port, UID 10001 and the other environment variables are unchanged.

### Upgrade and rollback
- The database is migrated in place on the first start (schema 5 to 6), after a backup
  (`asn-blocker.db.schema-v<N>.bak`, and `schema-v5.bak` for every upgrade). A backup is now made for version-0
  databases too. A database from a newer release is refused without touching it.
- Rollback: restore `asn-blocker.db.schema-v5.bak`, delete `asn-blocker.db-wal` and `-shm`, start 0.7.16 or newer.
  0.8 writes the log back on a clean stop. CI tests the rollback after a clean stop and after a kill.
- The prototype import of a 0.1 `config.json` keeps the valid entries and notes the rest. 0.7 imported all or nothing.
- A stored `spamhaus_asndrop` value that is not JSON is removed, with a note.
- The decision lifetime is raised to three times the update interval if it was shorter. The hard limits (ranges,
  IPv4 addresses, IPv6) are settings now; an upgrade raises a limit to the last applied state plus 10 % where that
  state is already above it.
- Notification URLs in old audit rows are masked, and `proxy.names_learned` is renamed `proxy.name_learned`.

### New
- **OpenID Connect sign-in** (authorization code flow with PKCE) next to reverse-proxy and local sign-in: issuer, client,
  claims, allowed users and groups, optional local fallback. ID tokens are checked for signature (RS256/384/512,
  ES256/384, EdDSA), issuer, audience, expiry and nonce. Discovery and token handling are implemented in asn-blocker
  itself, not through the `openidconnect` crate.
- **A new web interface**, server-rendered with live updates, themes (auto, light, dark, OLED) and a phone layout.
- `asn-blocker migrate --dry-run`, `healthcheck`, `untrust-proxy`, `protect --asn-exempt` and `--list`.
- Images for linux/amd64 and linux/arm64, built natively; a static musl binary on a distroless base.

### Changed
- **Apply** applies exactly the state you previewed, if nothing changed since. Otherwise it says so.
- Preview, explanation and run share one code path.
- Runs that were confirmed still stop at the hard limits, and the address space is compared, not only the number of
  ranges.
- Plan runs fall back to the applied state when the LAPI is unreachable and run the sanity check.
- Expired rules count as inactive everywhere.
- Writing the same configuration again no longer marks it as "not applied".
- Notifications for the same failure are sent once, again on recovery and after 24 hours.
- Failed sign-ins, lockouts and logouts are audited. The local-mode setup no longer stores the requesting address as a
  trusted proxy.
- Import errors answer 400 (0.x: 422). Single-IP rules cannot block or captcha: an import with such a rule is refused.
- The CrowdSec LAPI URL may not carry a query or fragment.
- `trust-proxy` writes an audit row only when it adds an entry. `migrate` without `--dry-run` is a usage error.
- The scheduler's refreshes of the AS name list and the attacker data write no `names.refresh` or `attackers.refresh`
  audit rows.
- The access log leaves out the query string (it can carry sign-in codes).
- The JSON API under `/api` is gone with the old front end; `/api/ranges/<file>` redirects to `/ranges/<file>`. The
  event stream is `/events`.
- The 0.7 web pages "Paste list" and "Suggestions" are not part of 0.8.0.

## 0.7.17 (2026-12-12)
- **Complete instructions for going back**: the message shown when the database was upgraded by a newer release now
  also says to delete `asn-blocker.db-wal` and `asn-blocker.db-shm` after restoring the backup. If the newer release
  was not shut down cleanly, these files still hold its changes and would undo the restore.

## 0.7.16 (2026-12-12)
- **Safe way back from a newer release**: if the database was already upgraded by a newer release (such as the
  coming 0.8), asn-blocker no longer starts on it but stops with a message naming the backup to restore
  (`asn-blocker.db.schema-v5.bak`). Before, it started and worked on a database it did not understand.

## 0.7.15 (2026-11-14)
- **Buttons show what they do**: while a change is being saved the button shows a spinner and keeps its size, a second
  click or a held Enter is swallowed (one request, not two), and afterwards the button briefly turns green or red
- **Clearer messages**: they stack (four at most), identical ones are not doubled, errors stay for 12 seconds, every message
  has a close button, and one under the pointer or with focus stays until you are done reading. Warnings and notes have
  their own colour
- **Readable errors**: no connection, a timeout, "busy" (503) and "not reachable" (502/504) are said in plain words instead
  of "Failed to fetch" or an HTML error page. Requests time out (30 s reading, 90 s changing); changes are never repeated
  automatically
- **Lists that load** show grey placeholders instead of a bare "Loading …"; if loading fails the page says why and offers
  "Try again"
- **Live updates** reconnect by themselves with a growing wait, also after the server refused the stream; after 10 seconds
  without them a message says so, and another when they are back
- **After an update** an open tab shows "asn-blocker was updated" with a Reload button instead of running the old version
- A dialog's answer (for example "Apply") shows its progress on the button that opened the dialog

## 0.7.14 (2026-10-30)
- Overview: the map's end label (255.255.255.255) is at the top right, where the curve really ends, instead of the
  bottom right

## 0.7.13 (2026-10-30)
- Shorter README: what is needed first (CrowdSec, a bouncer, Docker), installation and how it works; details moved
  to `docs/`, development to `CONTRIBUTING.md`. New screenshots, including the Attackers view, the IP check and a phone
- The tab bar on phones is nearly opaque, so text scrolling underneath no longer shows through
- Overview: "One network keeps attacking" instead of "1 networks"

## 0.7.12 (2026-10-30)
- **New navigation**: grouped by Monitor, Rules and System, with icons and counts; the current page is a raised key.
  At the top of the sidebar a status card shows the connection to CrowdSec and the next run; at the bottom the theme
  is a direct choice (auto, light, dark, OLED) next to the account
- **Phones**: a tab bar at the bottom (overview, ASNs, attackers, runs, more) instead of a menu that scrolled off the
  screen; "More" opens a sheet with the whole navigation, the theme and the account. Dialogs open as bottom sheets.
  The IP check is in the command palette there
- **Overlays**: dialogs, the command palette and notifications are frosted glass over a dimmed, softened page;
  dialogs have a close button, the palette shows an icon per entry
- **Apply bar** as a floating island: the expected change as chips (+/− per action), and while a run is in
  progress one segment per phase that fills up
- **Overview**: the share of blocked IPv4 addresses as a large figure, the key numbers as a measurement strip, the
  map framed with its first and last address; reserved ranges no longer show as dark holes in the dark theme
- Fix: the hits of the ASN search lay underneath the rules table
- README screenshots show the new design and only example data; `npm run screenshots` (in `tests/ui`) recreates them
## 0.7.11 (2026-10-29)
- **Automatic rules from Attackers** (opt-in, under Attackers): networks that qualify for a recommendation become
  rules on their own – always as captcha, or with the recommended action – with a lifetime of 7, 30 or 90 days, and
  are applied right away. Consumer, exempt and protected networks are never added, at most 10 per collection. Each
  batch is logged (user *automatic*) and sends a notification; a removed automatic rule stays removed for its lifetime

## 0.7.10 (2026-10-29)
- **Web UI rebuilt from components**: the single 1,100-line script is now one module per view plus shared parts
  (navigation, apply bar, dialogs, palette), rendered with Preact and htm (16 KB together, vendored), still without
  a build step or CDN and under the same strict Content Security Policy. A view only redraws what changed, so
  live updates no longer rebuild whole tables. Looks and works as before
- Command palette: reopening it always starts with an empty search
## 0.7.9 (2026-10-29)
- **Live updates**: the web UI follows runs, rule changes and loads through a stream from the server (Server-Sent
  Events) instead of asking every two seconds; the bottom bar shows the phase of a run (collecting data, comparing,
  writing to CrowdSec with progress in %, checking). If the stream is interrupted, the UI falls back to polling
- **Runs as jobs**: phase and progress are stored with the run; the log is appended line by line instead of being
  rewritten on every line; a run cut off by a restart says so in its log
- **Fewer requests to CrowdSec**: renewing a decision no longer deletes the old one (it expires on its own) – a
  renewal of all ranges used to cost one delete request per range. Removals of ranges are sent 8 at a time.
  Lifetimes of new decisions are spread over up to 20 % (at least three intervals), so renewals are distributed
  over several runs instead of all ranges at once
- Before a database upgrade, the copy is now named `asn-blocker.db.schema-v<old version>.bak`
- Docker: the container stops within 5 seconds even with open live-update connections

## 0.7.8 (2026-10-29)
- **One rule model**: ASN rules, exemptions, VPN exemptions, self-protection and Spamhaus ASN-DROP are stored as
  *policies* in one table (source × effect × lifetime, optionally locked for self-protection). One evaluator applies
  them with a fixed precedence per address: never blocked › at most captcha › block › captcha. The result of a run
  is unchanged; the UI and API behave as before
- **Check IP → Why**: every rule that covers the address, the one that decides, and whether the current rules differ
  from what is applied
- Existing databases are converted automatically. Before any database upgrade, a copy of the database is kept next
  to it (`asn-blocker.db.before-v4`); to go back to 0.7.7 or older, stop the container, replace the database with
  that copy and start the older image

## 0.7.7 (2026-10-29)
- **Local routing table**: the prefixes of every network come from a copy of the global routing table (bgp.tools,
  ~1.5 million prefixes), loaded once a day into its own file `routes.db` (~75 MB) and swapped in atomically.
  Runs no longer send one request per ASN, every ASN comes from the same snapshot, and IP lookups (Check IP, search
  by IP, Attackers, own network) work without network access. The table checks itself: implausibly small
  downloads, prefixes seen by fewer than five peers, prefixes shorter than /8 (IPv6 /16) and non-public ranges are
  rejected; a failed update keeps the previous table
- Without a current table (first start, or no successful update for three days) RIPEstat is asked as before
- **Settings → Maintenance → Routing table** shows its state and loads it on demand; `check-sources` checks it too
- Compared with RIPEstat the prefixes match closely (e.g. AS24940, AS14061, AS3320: identical address space); the
  first run after the update may differ slightly, within the sanity limits

## 0.7.6 (2026-10-29) – internal restructuring, no visible change
- **Numbered database migrations** (SQLite `user_version`): each schema change runs once, in its own transaction;
  existing databases are recognised and brought up to date without data changes
- **Data layer** (`app/store/`): one module per area (rules, exemptions, VPN, self-protection, watched IPs, runs and
  applied state); every table is read and written by exactly one module, enforced by a test
- **API split into routers** (`app/api/`): session, overview, rules, VPN, exemptions, attackers, settings, runs,
  export/import – the routes and responses are unchanged (checked by the API contract test)

## 0.7.5 (2026-10-29)
- **UI tests in CI**: the web UI is tested in a real browser against an offline demo server with fixed data –
  accessibility (axe, WCAG 2.2 AA) in all themes and views, no horizontal scrolling at 360 px, reduced motion,
  transparency and more contrast, and the main flows (search and add a rule, lifetime, self-protection modes, command
  palette, IP check, apply, a run in progress). A release is only built when they pass.
- **API contract test**: routes and the structure of every read endpoint are compared with a snapshot, so the
  coming internal restructuring cannot change what the UI receives unnoticed
- Fix: after tapping *View* during a run, the link stayed visible on the runs page until the next status update
- Fix: on phones narrower than 360 px the VPN page and the exemptions (watched IPs, the SSH mount hint) were wider
  than the screen; the layout test now also checks 320 px

## 0.7.4 (2026-10-25)
- **Fix:** while a run was in progress, the page jittered every 1–2 seconds (each status update replayed the fade-in
  of the runs view and briefly emptied the run details) and the *View* button in the bottom bar could not be tapped
  (it was re-created under the finger, and on the runs page it pointed to the page already open). Updates now only
  change what actually changed; the button is hidden on the runs page; the log keeps its scroll position.

## 0.7.3 (2026-10-24)
- **Attackers**: networks behind CrowdSec's own detections on this server (7/30/90 days) – attacking IPs, alerts,
  scenarios and last sighting per ASN, with a recommendation (*Block*, or *Captcha* for large clouds and transit
  networks; never for consumer networks) and one-click rules. The IPs of an ASN are listed on click.
- Alerts are read incrementally about every hour (at most 5,000 per read) and summarised per IP and day for 180 days,
  so the history outlasts CrowdSec's own alert retention; community blocklists, manual and own decisions are excluded
- The overview points out networks that keep attacking; a notification is sent when networks newly qualify for a
  recommendation (each at most once in 30 days)
- **Temporary rules**: a rule can expire after 7, 30 or 90 days or 1 year (*Expires* column, and *New rules* in
  Attackers). Expired rules are removed and their ranges released right away; export and import keep the lifetime
- **Self-protection protects single IPs by default.** A protected ASN now has a mode: *at most captcha* (new
  default – never banned, ban rules and bans from other sources inside it become captcha, so SSH stays reachable
  while brute force from that network still meets a captcha) or *never blocked* (the previous behaviour).
  Existing protected ASNs keep *never blocked*; switch them with one click under Exemptions → Self-protection.
  CLI: `protect` (IP only), `protect --asn` (at most captcha), `protect --asn-exempt`. API: `PUT /api/protect/asn/{asn}`

## 0.7.2 (2026-10-24) – new interface
- **New design system**: calm, near-monochrome surfaces with hairlines instead of shadows; colours in OKLCH derived
  from three inputs (neutral base, one accent, contrast), so Light, Dark and OLED stay consistent; Geist Sans/Mono
  (bundled, no external requests) with mono labels; dimmed sidebar, content first; glass only for the control layer
  (top bar, apply bar, dialogs)
- **Map of the IPv4 address space** on the overview: every /16 network as one cell along a Hilbert curve, blocked
  and captcha networks light up; hover shows the network and its share
- **Command palette** (Ctrl/⌘+K): jump to any view, apply, preview, check an IP, search ASNs, change the theme
- Motion with purpose only (short fades, the map's reveal); `prefers-reduced-motion`, `prefers-reduced-transparency`
  and `prefers-contrast: more` are honoured; WCAG 2.2 AA contrast in all themes (axe: 0 violations)
- **Security:** certifi 2026.10.23 – removes emSign root CAs whose intermediate CA keys were compromised
  (GHSA-6q48-6c7w-9gw2, critical)

## 0.7.1 (2026-10-20)
- **Fix (security):** 0.7.0 replaced a trusted proxy IP by whatever container name that IP had *now*. If the proxy
  had been recreated and another container got its old IP (e.g. Watchtower), that container was trusted by name and
  could send any username. A name is now only learned right after a valid sign-in through that IP, i.e. from the
  proxy itself; a stale IP is never converted. **If you ran 0.7.0, check Settings → Access** and remove any
  container that is not your proxy (`python -m app.cli untrust-proxy <name>`).
- New `untrust-proxy` command

## 0.7.0 (2026-10-20)
- **Trusted proxies by container name**: Settings, setup and the new `trust-proxy` command accept Docker container
  names (e.g. `gerbil`) besides IPs and CIDRs. A recreated proxy with a new IP keeps working.
- **Existing installations**: trusted private proxy IPs are replaced by their container name automatically (via
  Docker's DNS, only if the name resolves back to that IP). Superseded in 0.7.1, see there.
- **No access page** shows the source address of the request, its container name, whether the user header arrived
  and the names (never the values) of all received headers, plus the command to trust the proxy
- `python -m app.cli trust-proxy <name|IP|CIDR>` fixes a changed proxy without redoing the setup
- Upgrade note: if the proxy already got a new IP before updating, run `trust-proxy` once (the page shows the command)

## 0.6.4 (2026-10-19)
- **Check IP recognises VPN exits**: if a blocked address has listed VPN servers in the same /24 (IPv6 /64), the
  dialog says it is probably a VPN exit and links to the provider. VPN exits often use a neighbouring IP of the listed
  server (e.g. NordVPN Turkey), which *exact server IPs* does not cover.
- NordVPN: the hint recommends *whole network* and still offers AS207137 for the remaining exits

## 0.6.3 (2026-10-19)
- IPVanish: if configs.ipvanish.com refuses the download (it blocks some data center networks, e.g. GitHub's
  runners), the gluetun project's IPVanish server data is used instead of failing; `check-sources` shows which list
  was used

## 0.6.2 (2026-10-17)
- **Stopped runs are confirmed in one step**: when the sanity check stops a run, a dialog shows every reason with
  *Apply anyway*, *Review changes* and *Not now*; the banner and the apply bar offer *Apply anyway* too, instead of a
  plain *Apply* that stopped again
- *Apply anyway* applies exactly the reviewed result: if the recomputed ranges differ by more than 5 % and still trip a
  check, the run stops again; only the latest stopped run can be confirmed
- All stop reasons are recorded (previously only the first), e.g. IPv6 newly enabled and range count together

## 0.6.1 (2026-10-17)
- README: screenshots of the overview, ASN search, suggestions, VPN exemptions and a run; safeguards updated
- ASN search placeholder uses a neutral example IP

## 0.6.0 (2026-10-17)
- **ASN search by IP**: enter an IP (e.g. from a CrowdSec alert) to see the network announcing it and block it or put
  it behind a captcha; unrouted addresses are explained with their registered holder. The IP check dialog offers the
  same buttons.
- **Suggestions**: curated starting lists (large cloud platforms, VPS/dedicated hosting, ByteDance crawlers) and
  one-click Spamhaus ASN-DROP, each reviewed in the import preview
- **Own network guard**: rules for the network the browser is connected from need an explicit confirmation
- **14 more VPN providers** (20 in total): Proton VPN, Windscribe, IPVanish, PrivadoVPN, OVPN, PureVPN, ExpressVPN,
  CyberGhost, TorGuard, PrivateVPN, VyprVPN, FastestVPN, VPN Unlimited, VPNSecure
- **Notifications**: own form; *Send test* checks the unsaved values and *Save* is only possible after a successful
  test (enforced by the server); a banner explains why saving was refused
- **Second security review**: login attempts are only counted once a password-hash slot is free and IPv6 is
  throttled per /64 and /48; the notification token is bound to scheme, host and port; notification and LAPI targets
  must not be link-local (cloud metadata); imports are validated completely before anything is written; hard caps of
  150,000 ranges and 2^36 IPv6 /48 networks; runs only change decisions whose alert carries asn-blocker's own source;
  downloads have an enforced deadline; dialogs focus *Cancel* so a stray Enter adds nothing; `:latest` and other tags
  are set only after the image scan passed

## 0.5.5 (2026-10-17)
- The web UI's files are served with `Cache-Control: no-cache`, so browsers revalidate them and show a new version
  right after an update instead of an outdated cached interface

## 0.5.4 (2026-10-17)
- Notifications: optional access token, sent as `Authorization: Bearer` (ntfy, webhook) or `X-Gotify-Key` (Gotify);
  write-only and discarded when the URL points to a different server
- Notifications link to the affected run; priorities and tags by severity; clearer messages
- **Test notification** reports the server's answer (e.g. HTTP 401/403) instead of always "sent"

## 0.5.3 (2026-10-17)
- Active SSH sessions are now also detected via systemd-logind (`/run/systemd/sessions`), for distributions that no
  longer have a utmp file (e.g. Ubuntu 26.04). The compose file mounts it by default; utmp remains supported.
- A utmp mount that Docker created as an empty directory (host without utmp) counts as "not mounted" instead of an error.

## 0.5.2 (2026-10-16)
- README rewritten for new users: requirements, installation, access options, usage, safeguards, operations, troubleshooting
- Maintenance: removing decisions of other tools needs an explicit reason (no pre-filled value) and explains that only `cscli` decisions are affected

## 0.5.1 (2026-10-16) – security hardening
Result of a full security review (auth, injection/SSRF, frontend, container and supply chain).
- **Sign-in:** the login throttle counts attempts before the password check (parallel requests could run ~9× the
  allowed guesses and spike memory above 1 GB); at most 2 concurrent password hashes; IPv6 throttled per /64;
  constant-time username check; setup token stored hashed, single use, not throttled per IP (could lock the admin
  out of setup); `reset-auth` prints a fresh token and needs no restart
- **Proxy mode:** a username header sent twice is rejected; standard headers (User-Agent, Host, …) can no longer be
  chosen as identity header; warnings when trusted proxies cover more than one address or when local login runs
  behind an untrusted proxy
- **Data sources:** private/reserved ranges are never blocked and prefixes shorter than /8 (IPv6 /16) are ignored;
  the sanity check also compares blocked IPv4 address space and caps it at 2^29 addresses, even on the first run;
  downloads are size- and time-limited and only follow same-host https redirects
- **Secrets:** the stored LAPI password is only reused for the same URL and machine ID; LAPI errors no longer echo
  response bodies; notification URLs are masked in the UI and audit log and no longer appear in logs; the database's
  WAL/SHM files are no longer world-readable
- **CrowdSec:** cleaning up old decisions only removes `cscli`/`cscli-import` decisions, never CrowdSec's own
  detections or blocklists
- **Frontend:** import dialog counts only arrays (HTML injection via crafted file); security headers on every response
- **Container:** no user site-packages (no code persistence via the data volume), no setuid binaries, compose with
  hardening and resource limits by default, all dependencies pinned with hashes
- **CI:** `:latest` and version tags are published only after Trivy scanned both architectures; pull requests are
  scanned too and build with a read-only token; checkouts without persisted credentials

## 0.5.0 (2026-10-16)
- OLED black theme (pure black for OLED screens) and an explicit theme switch: Auto / Light / Dark / OLED black, remembered per browser
- Improved mobile layout
- Everything in English: UI, API messages, logs, CLI and docs; the language switch was removed
- Watched-IP status value `frei` renamed to `clear`

## 0.4.0
- **Self-protection** against accidental lockout (including over SSH with firewall bouncers):
  - the host's active SSH sessions are detected automatically (`/var/run/utmp` mounted read-only) and cut out of all blocks
  - protected IPs and ASNs: never blocked, not even via Spamhaus or a confirmed plausibility check; rules for protected ASNs are rejected
  - `docker exec -e SSH_CLIENT asn-blocker python -m app.cli protect` protects the IP and ASN of the current SSH connection
  - hard final check before every write: if a protected IP ends up in a block, the run aborts
- Run log groups Spamhaus ASNs into one line; missing ASN names are filled in during the run

## 0.3.0
- UI in German and English (automatic by browser language, switchable)
- ASN table: multi-select with bulk actions (Block, Captcha, Remove)
- Apply bar shows the expected change before applying (+/− ranges per action)
- VPN countries grouped by continent, "all/none" per continent
- Logging via `logging`, optionally as JSON (`LOG_FORMAT=json`)
- Accessibility: axe-core (WCAG 2.1 AA) clean in light and dark mode; adjusted contrast,
  screen reader labels, `aria-current`, live regions

## 0.2.1
- Tested against CrowdSec 1.8.1 and 1.8.2-rc1; new CI job with a real CrowdSec 1.8.1 LAPI
- Python 3.14 (base image pinned by digest), Trivy 0.73.0
- pip removed from the runtime image (outdated packages in `pip/_vendor` triggered Trivy findings)
- Error handling when the LAPI is unreachable (previously HTTP 500 on "Test connection")
- Dependencies updated (fastapi 0.143, starlette 1.8, Actions)

## 0.2.0
- CrowdSec connection via the Local API (Docker socket no longer required), Docker socket as legacy mode
- Diff sync: new ranges first, obsolete ones afterwards, so no gap in protection; renewal before expiry
- SQLite instead of JSON; runs with change list, audit log
- Initial setup with setup token; sign-in via reverse proxy header (SSO) or built-in login
- CSRF protection, strict CSP and security headers, no public API docs
- Plausibility limit, watched IPs, lockout warning, IP checker, notifications (ntfy/Gotify/webhook)
- Local ASN search (bgp.tools), ASN sizes, type warning for eyeball (end-user) networks
- VPN: added IVPN, PIA, AirVPN; exact IPs by default instead of /24
- Optional Spamhaus ASN-DROP
- New UI without a build step; ASN lists can be pasted
- Image: non-root, read-only capable, healthcheck; CI with tests, Trivy, SBOM and provenance

## 0.1.0
- First prototype
