# asn-blocker

asn-blocker blocks whole networks in [CrowdSec](https://crowdsec.net) by their AS number. You pick the networks
(for example the hosting providers your scrapers and scanners come from). asn-blocker looks up every IP range they
announce, cuts out what you exempt, and keeps the result in CrowdSec as *ban* or *captcha* decisions. The ranges are
refreshed on a schedule, so new addresses of a network are covered without you doing anything.

It is one static binary in a small container: no Python, no shell, no OpenSSL, no Docker socket.

![Overview: the IPv4 address space as a map of tiles, how much of it is blocked, active ranges and the next run](docs/screenshots/overview-light.png)

## What you need first

asn-blocker does not block anything itself. It writes decisions into CrowdSec, and a bouncer enforces them.

| | What for | Where |
|---|---|---|
| **CrowdSec Security Engine** 1.6 or newer | Stores the decisions. asn-blocker connects to its Local API (LAPI). | [crowdsecurity/crowdsec](https://github.com/crowdsecurity/crowdsec) |
| **At least one bouncer** | Enforces the decisions. Without a bouncer, nothing is blocked. | see below |
| **Docker** with Compose | Runs asn-blocker. | [docs.docker.com](https://docs.docker.com/engine/install/) |
| A way to sign in | A reverse proxy with single sign-on, an OpenID Connect provider, or the built-in local account. | [docs/access.md](docs/access.md) |

| Bouncer | Ban | Captcha |
|---|---|---|
| [Firewall bouncer](https://github.com/crowdsecurity/cs-firewall-bouncer) (nftables/iptables) | all traffic, including SSH | no |
| [Traefik plugin](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin) | web traffic | yes |
| [nginx bouncer](https://github.com/crowdsecurity/cs-nginx-bouncer) or [OpenResty bouncer](https://github.com/crowdsecurity/cs-openresty-bouncer) | web traffic | yes |

Captcha needs a bouncer that can show one, configured with a captcha provider (Turnstile, hCaptcha or reCAPTCHA).
A firewall bouncer ignores captcha decisions.

The container needs outbound HTTPS to bgp.tools (routing table and AS names), stat.ripe.net (fallback and IP
lookups) and, if you use them, the VPN providers' server lists and spamhaus.org. It does not need DNS beyond that,
except to resolve the hostnames in a few VPN lists.

## How it works

```
your rules ─► announced prefixes ─► minus exemptions ─► sanity checks ─► CrowdSec LAPI ─► your bouncers
```

1. Once a day asn-blocker loads a copy of the global routing table from [bgp.tools](https://bgp.tools) and reads
   from it which prefixes each of your networks announces. Until the table is loaded, or when it is more than three
   days old, it asks RIPEstat instead.
2. It removes your exemptions: single IPs and networks, whole ASNs, the servers of VPN providers you allow, and your
   protected addresses.
3. It compares the result with what is active in CrowdSec. New ranges are added first, outdated ones are removed
   afterwards.
4. Every decision has a lifetime (7 days by default) and is renewed by each run. If you stop asn-blocker, its
   decisions expire on their own.

asn-blocker logs in to the LAPI as a *machine*, the same way a CrowdSec agent does. It only touches decisions it
created itself (reason `asn-blocker ban` or `asn-blocker captcha`). Your bouncers, scenarios and blocklists stay as
they are.

## Quick start

**1. Create a machine account in CrowdSec** and note the password it prints:

```bash
docker exec crowdsec cscli machines add asn-blocker --auto -f -
```

**2. Add the container.** This is [`docker-compose.yml`](docker-compose.yml) in this repository. The container has to
share a Docker network with CrowdSec:

```yaml
services:
  asn-blocker:
    image: ghcr.io/larosen/asn-blocker:latest
    container_name: asn-blocker
    restart: unless-stopped
    volumes:
      - asn-blocker-data:/data
      - /run/systemd/sessions:/host/sessions:ro   # optional: never block your active SSH sessions
    networks:
      - crowdsec                                  # the network your CrowdSec container is in
    read_only: true
    tmpfs:
      - /tmp:size=128m,noexec,nosuid,nodev
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    mem_limit: 256m
    pids_limit: 128

volumes:
  asn-blocker-data:

networks:
  crowdsec:
    external: true
```

```bash
docker compose up -d asn-blocker
docker logs asn-blocker 2>&1 | grep "setup token"
```

The web UI listens on port 8080 inside the Docker network. Do not publish it with `ports:`. Reach it through your
reverse proxy (a route to `http://asn-blocker:8080`). For a first test without a proxy, use an SSH tunnel; see
[docs/access.md](docs/access.md).

**3. Set it up in the browser.** Open the UI and enter the setup token from the log. Then:

1. Choose how you sign in (see [Sign-in](#sign-in)).
2. **Settings → CrowdSec**: the LAPI URL (usually `http://crowdsec:8080`), machine ID `asn-blocker` and the password
   from step 1. The connection is tested before it is saved.
3. **Allow & protect**: protect the IP you are connecting from, so you cannot lock yourself out.
4. **Networks**: search for an AS number or name, click **Block** or **Captcha**, then **Preview** in the bar at the
   bottom to see what would change, and **Apply**.

If CrowdSec runs directly on the host, its LAPI must listen on an address the container can reach
(`api.server.listen_uri` in CrowdSec's `config.yaml`).

## First start and the setup token

While no sign-in is configured, asn-blocker logs `Initial setup: setup token = …` at every start, and the UI shows
only the setup page. Without the token nobody can configure it. The token is valid until the setup is saved or
asn-blocker restarts.

To start over (forgotten password, wrong mode, broken identity provider):

```bash
docker exec asn-blocker asn-blocker reset-auth
```

This ends all sessions, forgets the sign-in mode and prints a new setup token. Rules and settings stay.

## Sign-in

There are three modes. Everyone who can sign in has full rights; there are no roles. Switch later under
**Settings → Sign-in & access**. A change that would lock you out is refused.

| Mode | Use it when |
|---|---|
| **Reverse proxy** | A proxy in front (Pangolin, Authentik, Authelia, …) authenticates users and sets a header with the user name. asn-blocker trusts that header only from the proxies you list. |
| **OpenID Connect** | You have an identity provider (Dex, Authentik, Keycloak, …) and want asn-blocker to sign users in itself. |
| **Local account** | One user name and a password (at least 12 characters, stored as a scrypt hash). Put TLS in front of it. Sessions last 12 hours. After 5 failed attempts from one address within 15 minutes, further attempts are refused for the rest of that window. |

Details of the proxy and local modes, an SSH tunnel for a first test and network isolation are in
[docs/access.md](docs/access.md).

### OpenID Connect

Register asn-blocker at your identity provider as a web application with the authorization code flow:

| At the provider | Value |
|---|---|
| Redirect URI | `<public URL>/auth/oidc/callback`, for example `https://asnb.example.org/auth/oidc/callback` |
| Client type | Confidential (with a client secret), or public. asn-blocker uses PKCE (S256) in both cases. |
| Scopes | `openid profile email`, plus whatever releases your groups claim |

In asn-blocker, at setup or under **Settings → Sign-in & access**:

| Field | Meaning |
|---|---|
| Public URL | The address users open, for example `https://asnb.example.org`. The redirect URI is built from it. Required. |
| Issuer URL | The provider's issuer. asn-blocker reads `<issuer>/.well-known/openid-configuration`. The container must be able to reach it. |
| Client ID, Client secret | From the provider. The secret is stored but never shown again; an empty field keeps the stored one. |
| Scopes | Default `openid profile email`. |
| User name claim | Shown in the UI and the log. Default `preferred_username`; if missing, `email`, then `sub`. |
| Groups claim | Default `groups`. A list, or one string separated by commas or spaces. |
| Allowed users | One per line. Matches the user name claim or the e-mail address, ignoring case. |
| Allowed groups | One per line. A user in any of them may sign in. |
| Any account at this provider may sign in | Must be ticked explicitly if both lists are empty. |
| Keep local sign-in as a fallback | Also accept the local account (user name and password above), so a broken provider does not lock you out. Off by default. |

A user may sign in if they are in the allowed users, in an allowed group, or if any account is allowed. Settings are
saved only after the provider's discovery document could be read. Switching an installation that already has a
sign-in mode to OpenID Connect takes effect after you have signed in with the provider once.

Example for Dex (`config.yaml` of Dex, an equivalent client exists in Authentik and Keycloak):

```yaml
staticClients:
  - id: asn-blocker
    name: asn-blocker
    secret: CHANGE-ME          # long random string
    redirectURIs:
      - https://asnb.example.org/auth/oidc/callback
```

Then in asn-blocker: issuer `https://dex.example.org`, client ID `asn-blocker`, the same secret, allowed users or
groups as needed. In Authentik, create an OAuth2/OpenID provider and use
`https://authentik.example.org/application/o/<slug>/` as issuer; in Keycloak use
`https://keycloak.example.org/realms/<realm>`. For group checks, add a groups mapper at the provider so the ID token
or the userinfo response contains the claim.

ID tokens are checked for signature (RS256, RS384, RS512, ES256, ES384 or EdDSA, as the provider advertises), issuer,
audience, expiry (60 s clock tolerance) and nonce. Logout ends the asn-blocker session and, if the provider has an
end-session endpoint, continues there. Failed and denied sign-ins are written to the audit log.

## Using it

The pages, in the order of the navigation:

- **Overview**: a map of the IPv4 address space with one tile per /8 network, the share of it that is blocked, the
  active ranges, last and next run, counts of rules and exemptions, and your watched IPs. Select a tile to open it:
  the map then shows its /16 networks, and the list beside it the blocked ranges, each with **Why?**. Problems are
  listed above the map: no CrowdSec connection, a stopped run, your own IP being affected by a rule, errors of the
  data sources.
- **Networks**: search the AS name list by number or name and click **Block** or **Captcha**. Each rule can be
  permanent or expire after 7, 30, 90 or 365 days, and can carry a note. The Spamhaus ASN-DROP list is switched here
  too (off, Block or Captcha).
- **Allow & protect**: *protected* addresses and networks are never blocked, and block rules for them are refused.
  For a network you can choose "at most captcha" (bans become captchas, so firewall bouncers let SSH through) or
  "never blocked". *Exempt* networks, ASNs and VPN providers are cut out of every blocked range. For a VPN you pick
  the provider and the countries; 20 providers are supported. The page also lists active SSH sessions, which are
  never blocked while they last.
- **Attackers**: the networks behind IPs that your own CrowdSec detected on this server, over 7, 30 or 90 days.
  Hosting networks with 5 or more attacking IPs are recommended, consumer networks never. Recommended networks can
  also be added automatically (at most 10 per batch, for 7, 30 or 90 days).
- **Watched IPs**: addresses that must stay reachable, such as your phone or a monitoring service. They are checked
  after every run and raise a notification if they would be blocked.
- **Runs**: every run with the ranges it added or removed and its log. **Preview** shows what a run would do without
  changing anything. **Apply** applies exactly the previewed state while the configuration is unchanged.
- **Log**: every configuration change, sign-in and command-line action, with filters.
- **Settings**: schedule and safety limits, the CrowdSec connection, sign-in, notifications, and data (export and
  import, applied ranges as text, routing table status, clean-up of decisions from other tools).

**Search or check IP** at the top of the navigation (**Ctrl+K**, **Cmd+K** on macOS) finds pages, actions and networks
by number or name. For an IP address it shows which networks announce it, whether it is blocked, and why: every rule
that covers it, the one that decides, and whether the current rules differ from what is applied.

Changes to rules take effect when you apply them. The bar at the bottom of the page shows whether anything is pending
and offers **Preview** and **Apply**. The UI updates live, also from a second tab.

![Networks: rules with action and expiry, and the bar with Preview and Apply](docs/screenshots/networks-light.png)

![Allow & protect: protected addresses and networks, exemptions and active SSH sessions](docs/screenshots/allow-protect-light.png)

![Attackers: networks with the number of attacking IPs and a recommendation](docs/screenshots/attackers-light.png)

![A run with the ranges it added or removed and its log](docs/screenshots/run-light.png)

![Settings: schedule and safety](docs/screenshots/settings-light.png)

The overview is also available as a dark theme; **Auto**, **Light**, **Dark** and **OLED** are at the foot of the navigation and in the search.

![Overview in the dark theme](docs/screenshots/overview-dark.png)

## Safety

- If a data source fails or returns something implausible, the run stops and CrowdSec stays unchanged.
- If a run would change the number of ranges or the blocked address space by more than 30 % (configurable), it stops
  and asks you first. **Apply anyway** applies exactly the reviewed result.
- Hard limits stop a run before it writes anything, even a confirmed one: 150,000 ranges, 2^29 IPv4 addresses,
  2^36 IPv6 /48 networks (configurable under Settings → Schedule & safety).
- Private and reserved ranges are never blocked. Neither are your protected IPs or your active SSH sessions.
- **Preview** shows exactly what a run would add and remove, without changing anything.

More on lockout protection, VPN exemptions and how rules combine: [docs/rules.md](docs/rules.md).

## Upgrading from 0.7 or older

Pull the new image over the same volume. Rules, exemptions, settings, accounts, run history and attacker history are
carried over; the database is migrated in place. **Read the [release notes](docs/release-notes-0.8.0.md) first**: the
Docker template and the commands change.

- Before the first change, the database is copied to `asn-blocker.db.schema-v<N>.bak` in the `/data` volume. For an
  upgrade from 0.7.x that is `asn-blocker.db.schema-v5.bak`. Older versions also get `schema-v5.bak` after their
  steps up to schema 5.
- A database that was migrated by a newer release than the running one is refused with a message that names the
  backup to restore.
- `docker run --rm -v <your data volume>:/data ghcr.io/larosen/asn-blocker:latest migrate --dry-run` shows what an
  upgrade would do, on a copy. Compose prefixes the volume name with the project name; `docker volume ls` shows it.
- If CrowdSec was connected through the Docker socket (removed in 0.8), the connection shows as "not connected"
  until you enter the LAPI credentials. The first apply afterwards takes over the decisions the old mode had written.

### Rolling back

1. Stop the container.
2. In the data volume, copy `asn-blocker.db.schema-v5.bak` over `asn-blocker.db`.
3. Delete `asn-blocker.db-wal` and `asn-blocker.db-shm` if they exist.
4. Start `ghcr.io/larosen/asn-blocker:0.7.17` (0.7.16 works as well).

Changes made under 0.8 are lost by a rollback. Step 3 matters: SQLite would replay a leftover `-wal` file over the
restored copy. After a clean stop there is none.

## Updating and removing

```bash
docker compose pull asn-blocker && docker compose up -d asn-blocker
```

`:latest` is only published after the image passed a vulnerability scan. To pin a version, use a release tag such as
`:0.8` or `:0.8.1`. All state is in the `/data` volume; back it up, or export the rules under
**Settings → Data**.

To remove asn-blocker, delete the container. Its decisions expire after their lifetime (7 days by default). To remove
them at once, delete all rules and **Apply** first. Then remove the machine in CrowdSec:
`docker exec crowdsec cscli machines delete asn-blocker`.

## Command line

The binary is `asn-blocker`. In the container: `docker exec asn-blocker asn-blocker <command>`.

| Command | What it does |
|---|---|
| `serve` | Runs the web UI and the scheduler. The default when no command is given. |
| `healthcheck` | Exits 0 if the server on this host answers `/healthz`. Used by the image's `HEALTHCHECK`. |
| `migrate --dry-run` | Shows what an upgrade of the database would do, on a copy. `migrate` without `--dry-run` is an error: the server migrates by itself on start. |
| `reset-auth` | Forgets the sign-in mode and the public URL, ends all sessions and prints a new setup token. |
| `trust-proxy <name \| IP \| CIDR>` | Trusts a reverse proxy for proxy sign-in. Audited only when it adds an entry. |
| `untrust-proxy <name \| IP \| CIDR>` | Removes a trusted proxy. |
| `protect [IP] [--asn \| --asn-exempt]` | Protects an address, and with `--asn` also its network at most captcha, with `--asn-exempt` never blocked. Without an IP it uses `SSH_CLIENT` or `SSH_CONNECTION`. |
| `protect --list` | Lists the protections. |
| `check-sources` | Tests every external data source (routing table, RIPEstat, AS names, Spamhaus, 20 VPN providers) and exits 1 if one fails. |

Every command that writes is recorded in the audit log under the user `cli`. From an SSH session:

```bash
docker exec -e SSH_CLIENT asn-blocker asn-blocker protect --asn
```

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `DATA_DIR` | `/data` | Directory with the database and the routing table. |
| `LOG_FORMAT` | text | `json` for structured logs. |
| `LOG_LEVEL` | `info` | `trace`, `debug`, `info`, `warn` (or `warning`), `error` (also `critical`, `fatal`). An invalid value is reported and `info` is used. |
| `TZ` | UTC | Time zone of the log timestamps. IANA names work without tzdata in the container. |
| `HOST_SESSIONS` | `/host/sessions` | Where the host's session directory (`/run/systemd/sessions`) is mounted. |
| `HOST_UTMP` | `/host/utmp` | Where the host's `utmp` file is mounted, on hosts without systemd-logind. |
| `SSH_CLIENT`, `SSH_CONNECTION` | | Read by `protect` when no address is given. |

The server listens on `0.0.0.0:8080`. There is no variable for the port; map it in Docker if you must.

## Data directory

Everything is in the `/data` volume, owned by UID 10001, files with mode 0600:

| File | What it is |
|---|---|
| `asn-blocker.db` | SQLite database (WAL mode): rules, exemptions, settings, sign-in, sessions, run history, audit log, attacker history. The CrowdSec password, the OIDC client secret and the notification URL are stored here. |
| `asn-blocker.db-wal`, `asn-blocker.db-shm` | SQLite's write-ahead log. Removed on a clean stop. |
| `asn-blocker.db.schema-v<N>.bak` | Copies taken before a migration. |
| `asn-blocker.db.migrate-lock` | Lock file for the migration. |
| `routes.db` | The routing table (about 75 MB), rebuilt daily. A cache; it can be deleted. |

## Security notes

- The UI can change what your server blocks. Keep it behind SSO, OpenID Connect or the local login with TLS. Do not
  publish port 8080 directly.
- The container runs as UID 10001 with no capabilities and a read-only root file system. It has no shell and no
  package manager. There is no Docker socket mode.
- A compromised asn-blocker holds the CrowdSec machine credentials and can add or remove decisions. Self-protection
  is enforced by asn-blocker, not by CrowdSec.
- TLS in the binary is rustls with the Mozilla CA roots compiled in. Sources are fetched with size and time limits.
- Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Troubleshooting

| Problem | Fix |
|---|---|
| No setup token in the log | Setup is already done. To start over: `docker exec asn-blocker asn-blocker reset-auth` |
| "No access" behind the proxy | The page shows where the request came from. Trust that proxy: `docker exec asn-blocker asn-blocker trust-proxy <name>`. See [docs/access.md](docs/access.md). |
| OpenID Connect sign-in fails | The error page names the reason (provider unreachable, wrong client secret, user not allowed, expired attempt). Check the issuer URL from inside the container and the redirect URI at the provider. `reset-auth` is the way back in. |
| "LAPI not reachable" | asn-blocker and CrowdSec need a shared Docker network. Use the container name in the URL. |
| "LAPI login failed" | Wrong machine ID or password. Create new credentials with `cscli machines add`. |
| Captcha has no effect | Your bouncer cannot show captchas (firewall bouncers cannot). |
| Locked out via SSH | From the host console: `docker exec asn-blocker asn-blocker protect <your-ip>`, then **Apply**. Or `cscli decisions delete --ip <your-ip>`. |
| The container is unhealthy | `docker logs asn-blocker`. The health check asks `127.0.0.1:8080/healthz` inside the container. |

## Development

Rust 1.97 (pinned in `rust-toolchain.toml`), edition 2024.

```bash
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test -p asn-blocker --locked --features test-support
```

[CONTRIBUTING.md](CONTRIBUTING.md) has the crate layout and the test jobs. CI runs the same checks, `cargo deny`,
an integration test against a real CrowdSec LAPI and one against Dex, the browser tests, and builds the image. The
image job also upgrades a schema-5 database in the container and tests the rollback.

**Demo mode** runs the real server over fixed fake data, without network access and without a scheduler:

```bash
cargo run --features demo -- demo --data /tmp/asnb-demo --port 8090
```

Open `http://127.0.0.1:8090`. The demo is not part of the release image.

## More

- [docs/access.md](docs/access.md): reverse proxy and SSO, built-in login, SSH tunnel, network isolation
- [docs/rules.md](docs/rules.md): lockout protection, VPN sources, Spamhaus ASN-DROP, how rules combine, safeguards
- [docs/notifications.md](docs/notifications.md): ntfy, Gotify, webhooks
- [docs/operations.md](docs/operations.md): settings, backup, versions, command line
- [docs/export-format.md](docs/export-format.md): the export and import file
- [docs/release-notes-0.8.0.md](docs/release-notes-0.8.0.md), [CHANGELOG.md](CHANGELOG.md)
- [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md)

## License

[MIT](LICENSE). Bundled in the web UI: Geist fonts ([OFL](crates/asnb-web/static/fonts/OFL-Geist.txt)), htmx and
idiomorph ([0BSD](crates/asnb-web/static/vendor/LICENSE-htmx.txt)).
