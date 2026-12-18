# asn-blocker 1.0.0

1.0.0 is a rewrite in Rust. The image name, the volume, the port, the user (UID 10001) and the data are the same.
Your rules, exemptions, settings, accounts, run history and attacker history are carried over automatically.

## Before you update

Check your Docker setup against this list. Most installations need no change.

### 1. Remove the Docker socket mount

Docker-socket mode for CrowdSec is gone. If your compose file mounts the socket, delete the line. asn-blocker talks
to CrowdSec only through its Local API (LAPI).

Old:

```yaml
    volumes:
      - asn-blocker-data:/data
      - /var/run/docker.sock:/var/run/docker.sock:ro   # CrowdSec through the Docker socket
```

New:

```yaml
    volumes:
      - asn-blocker-data:/data
```

After the update, **Settings → CrowdSec** shows "not connected". Create a machine account and enter the LAPI URL,
machine ID and password:

```bash
docker exec crowdsec cscli machines add asn-blocker --auto -f -
```

The first apply after that deletes the decisions that the old mode had written through `cscli` (the ones with
asn-blocker's own reason), after it has written the full state through the LAPI. The run log and the audit log say how
many were taken over. Both containers must share a Docker network.

### 2. Commands change

The command is now `asn-blocker`, not `python -m app.cli`:

| Old | New |
|---|---|
| `docker exec asn-blocker python -m app.cli reset-auth` | `docker exec asn-blocker asn-blocker reset-auth` |
| `docker exec asn-blocker python -m app.cli trust-proxy NAME` | `docker exec asn-blocker asn-blocker trust-proxy NAME` |
| `docker exec asn-blocker python -m app.cli protect [IP] [--asn]` | `docker exec asn-blocker asn-blocker protect [IP] [--asn]` |
| `docker exec asn-blocker python -m app.cli check-sources` | `docker exec asn-blocker asn-blocker check-sources` |

New commands: `untrust-proxy`, `protect --asn-exempt`, `protect --list`, `healthcheck`, `migrate --dry-run`. Scripts
that call the old commands fail: the image has no Python.

### 3. Remove a custom `command:`, `entrypoint:` or `healthcheck:`

The image now starts `asn-blocker serve` by itself and has its own health check. Settings that were written for the
Python image no longer work and must be removed:

Old (only if you had it):

```yaml
    command: ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--workers", "1"]
    healthcheck:
      test: ["CMD", "python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz')"]
```

New: nothing. The image's own check is `asn-blocker healthcheck` (every 30 s, 5 s timeout, 20 s start period). The
container has no shell, so `docker exec asn-blocker sh` does not work. Use `docker exec asn-blocker asn-blocker ...`.

### 4. Environment variables

| Variable | Change |
|---|---|
| `DATA_DIR`, `LOG_FORMAT`, `LOG_LEVEL`, `HOST_SESSIONS`, `HOST_UTMP` | Unchanged. |
| `TZ` | Sets the time zone of log timestamps, as before. |
| `USER_AGENT` | Not read any more. The user agent is fixed: `asn-blocker (+https://github.com/larosen/asn-blocker)`. |
| `PYTHON*`, `PIP_*`, `HOME` | Meaningless now. Remove them if you set them. |

### 5. Optional: memory limit

The Rust version needs far less memory than the Python one. The template still has `mem_limit: 256m`. Measure with
`docker stats` over a few runs before you lower it.

### 6. Unchanged

Image (`ghcr.io/larosen/asn-blocker`), volume `/data`, port 8080, UID 10001, `read_only: true`, the `/tmp` tmpfs,
`cap_drop: [ALL]`, `no-new-privileges`, the optional mount of `/run/systemd/sessions` (or `/var/run/utmp`), and the
network to CrowdSec. The new [docker-compose.yml](../docker-compose.yml) differs from the old one in comments only.

### 7. OpenID Connect (new, optional)

To use it, register `<public URL>/auth/oidc/callback` as redirect URI at your identity provider. See the
[README](../README.md#openid-connect).

## Updating

```bash
docker compose pull asn-blocker && docker compose up -d asn-blocker
docker logs asn-blocker
```

`docker logs` shows the migration. `docker compose ps` shows `healthy` once the server answers.

## Migration

The database is migrated in place on the first start. Nothing else has to be done.

- Before the first change, the database is copied to `asn-blocker.db.schema-v<N>.bak` in the volume. If the upgrade
  starts below schema 5 (from 0.7.8 or older), the copy `asn-blocker.db.schema-v5.bak` is made too, after the steps
  up to schema 5. After an upgrade from 0.7.9 or newer, `schema-v5.bak` is the copy taken before the first step.
- Two processes never migrate at the same time. A command such as `docker exec ... protect` that starts during the
  migration waits for it.
- A database from a newer release is refused, untouched, with a message that names the backup to restore.
- Step 6, the first of 1.0:
  - CrowdSec Docker mode becomes "not connected" (see above).
  - A random server secret is created (CSRF tokens, OpenID Connect state).
  - A table for the previewed state is added, so **Apply** applies exactly what you previewed.
  - Notification URLs in old audit rows are masked; the audit action `proxy.names_learned` is renamed
    `proxy.name_learned`.
  - The local account's stored secrets are removed when the sign-in mode is not local.
  - A decision lifetime shorter than three times the update interval is raised to that. The migration notes say so;
    change it in Settings → Schedule & safety.
  - A hard limit (ranges, IPv4 addresses, IPv6) that the last applied state already exceeds is raised to that state
    plus 10 %, so the upgrade does not stop your blocking. The limits are now settings.
- Preview the upgrade without changing anything: `docker run --rm -v <your data volume>:/data
  ghcr.io/larosen/asn-blocker:1.0.0 migrate --dry-run` (it works on a copy).
- Old installations that still have a `config.json` from 0.1: valid entries are imported, invalid ones are skipped and
  listed in the migration notes. 0.x imported all or nothing.
- A stored `spamhaus_asndrop` value that is not valid JSON is removed, with a note.

## Rolling back

1. Stop the container: `docker compose stop asn-blocker`.
2. In the data volume, copy `asn-blocker.db.schema-v5.bak` over `asn-blocker.db`.
3. Delete `asn-blocker.db-wal` and `asn-blocker.db-shm`, if they exist.
4. Start 0.7.16 or newer 0.7 (for example `ghcr.io/larosen/asn-blocker:0.7.17`) with the old compose file.

Changes made under 1.0 are lost. Step 3 is not optional: SQLite replays a leftover `-wal` file over the restored copy.
1.0 writes the log back on a clean stop, so after `docker stop` there is none; after a kill there can be one. The
release's CI tests both cases. Release 0.7.15 and older do not check the schema version and must not be started on a
1.0 database.

## What changed

See the [CHANGELOG](../CHANGELOG.md) for the full list. In short:

- One static binary in a distroless image: no Python, no shell, no package manager, no OpenSSL. Images for amd64 and
  arm64.
- OpenID Connect sign-in next to the reverse-proxy and local modes.
- A new web interface: pages for Overview, Networks, Allow & protect, Attackers, Watched IPs, Runs, Log and Settings,
  live updates, themes.
- **Apply** applies the previewed state.
- Preview, explanation and run use one code path for evaluating rules, so they cannot disagree.
- The hard limits are settings.
