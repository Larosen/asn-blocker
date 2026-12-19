# Operations

## Settings

Under **Settings → Schedule & safety**:

| Setting | Default | |
|---|---|---|
| Update every | 48 h | How often a run starts (6 h to 14 days) |
| Decision lifetime | 168 h (7 days) | At least three times the update interval; an upgrade from 0.x raises a shorter stored value to three times the interval |
| Sanity limit | 30 % | Largest change in ranges or blocked addresses a run may make without confirmation (5 to 100) |
| Also block IPv6 prefixes | off | Changing it makes the next run recompute the ranges |
| Hard limits | 150,000 ranges, 2^29 IPv4 addresses, 2^36 IPv6 /48 networks | A run above a limit stops before it writes anything, even a confirmed one. An upgrade raises a limit to the size of the last applied state plus 10 % where that state was already above it |

The Spamhaus ASN-DROP list is switched on **Networks** (off, Block or Captcha).

Environment variables are listed in the [README](../README.md#environment-variables). The routing table is kept in
`/data/routes.db` (about 75 MB) and refreshed daily. Until it is loaded, or if it could not be refreshed for three
days, asn-blocker asks RIPEstat instead. **Settings → Data** shows its state. AS names are refreshed weekly.

The daily clean-up keeps the newest 20,000 audit rows, 180 days of attacker history and removes expired sessions
and cache entries older than 7 days.

## Data and backup

Everything is in the `/data` volume: one SQLite database with rules, run history, the audit log, the sign-in settings
and the CrowdSec credentials, plus the routing table. The files are listed in the [README](../README.md#data-directory). Back up the volume, or export rules and exemptions under
**Settings → Data**. The same page imports an export and offers the active ranges as plain text.

Before a database upgrade, a copy is kept next to it as `asn-blocker.db.schema-v<old version>.bak`. An upgrade to 1.0
also leaves `asn-blocker.db.schema-v5.bak`, the state 0.7.x can start on again; see "Rolling back" in the
[README](../README.md#rolling-back). Stop the container with `docker stop` (SIGTERM): it finishes the current step
(a database upgrade is never interrupted midway, so a stop during start-up waits for it), writes the database back and
exits, leaving no `-wal` file. Once running, that takes at most 5 seconds.

## Versions

`:latest` is published only after the image passed a vulnerability scan, so updaters like Watchtower can follow it.
Release tags: `:1.0.0` (exact), `:1.0` (patch updates only), `:1`, and `:sha-<commit>` for every build. The image is
built for linux/amd64 and linux/arm64. To keep Watchtower away from a pinned container, add the label
`com.centurylinklabs.watchtower.enable=false`.

The image has a health check (`asn-blocker healthcheck`, which asks `127.0.0.1:8080/healthz`). `docker ps` shows
`healthy` once the server answers.

## Command line

```bash
docker exec asn-blocker asn-blocker reset-auth              # forgot the password: prints a new setup token
docker exec asn-blocker asn-blocker trust-proxy NAME        # trust a proxy by container name, IP or CIDR
docker exec asn-blocker asn-blocker untrust-proxy NAME      # stop trusting it
docker exec asn-blocker asn-blocker protect [IP] [--asn]    # protect an IP, and optionally its ASN
docker exec asn-blocker asn-blocker protect --list          # list the protections
docker exec asn-blocker asn-blocker check-sources           # test all external data sources
docker exec asn-blocker asn-blocker migrate --dry-run       # what an upgrade of the database would do
```

All commands that write are recorded in the audit log under the user `cli`. The full list is in the
[README](../README.md#command-line).

## Decisions of other tools

If you blocked networks with your own script through `cscli` before, **Settings → Data** can remove those decisions
by their reason. Only decisions added through `cscli` are affected. Decisions written by asn-blocker itself are never
touched there.
