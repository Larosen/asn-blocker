# 0.8.0 review: bug hunt and security review of the Rust rewrite

Three independent reviews covered the whole branch before 0.8.0: web and sign-in, engine/CrowdSec/store, and
sources/network math/container/CI/docs. Each finding below was verified against the code; fixed findings have a
test that fails without the fix.

## Fixed

| Severity | Area | Finding | Fix |
|---|---|---|---|
| High | Sign-in | A `public_url` that differs from the browser's origin (for example `:443`, or the site opened via its LAN address) failed every POST, and `reset-auth` did not help. | Default ports are normalised; saving refuses a value the saving request would not pass; `reset-auth` clears `public_url`. |
| High | Sign-in | The OIDC local fallback did nothing: `/login` refused local sign-in in OIDC mode. | Local sign-in works under OIDC while the fallback is on, with the same throttle. |
| Medium | Attackers | Automatic rules could ban a network whose size was unknown (lookup budget spent or fetch failed). | Unknown size is at most captcha and never an automatic rule. Networks holding an SSH session, a protected IP or an exempt network are never recommended. |
| Medium | Engine | A stored preview was applied without an age limit, and its ranges were not checked against self-protection. | Plans older than one hour are refused; plan ranges go through the same final self-protection check. |
| Medium | Import | Exemption CIDRs of any size were accepted (`0.0.0.0/0` voids all blocking) and could not be removed in the UI. | Import enforces /8 (IPv4) and /16 (IPv6); removing works for any stored size. |
| Medium | Attackers | Adding a rule from the Attackers page skipped the own-network check. | Same confirmation as on Networks. |
| Medium | OIDC | The allow-list matched an unverified e-mail address. | E-mail counts only with `email_verified: true`. |
| Medium | Sessions | Changing the local password or user, or the OIDC issuer, client or allow-list, kept other sessions. | Other sessions end; the saving session is renewed. |
| Medium | Proxy | `0.0.0.0/0` and `::/0` were accepted as trusted proxies. | Prefixes shorter than /8 or /16 are refused, and ignored with a warning if stored. |
| Medium | OIDC | Anonymous requests to `/auth/oidc/*` wrote one audit row each and caused token requests to the provider. | Throttled per address; at most one `login.failed` row per address and window. |
| Medium | OIDC | The pending setup and mode-switch windows accepted any allowed account. | Bound to the browser (setup) or the admin's session (switch) through a nonce in the state cookie. |
| Medium | Settings | A decision lifetime of 2× the interval was accepted, which renews every decision on every run. | At least 3×, as migration step 6 sets. |
| Medium | Binary | `check-sources` and `migrate --dry-run` wrote into `/tmp`, a 16 MB tmpfs in the compose template. | Scratch directories live in the data directory; the container test runs the dry run with a 16 MB `/tmp`. |
| Low | Runs | Run retention could delete the last apply run, after which the scheduler planned nothing. | The newest apply run is always kept. |
| Low | Runs | A blocked scheduled run did not say that protection was about to lapse. | Notification and Overview say when the oldest decision expires before the next run. |
| Low | OIDC | Sign-out under OIDC answered a redirect that `form-action 'self'` blocks. | A same-origin page leaves through a link and meta refresh. |
| Low | Undo | Undo of an add that replaced an entry deleted it; undo of a removal lost the origin. | Undo restores the previous values and origin. |
| Low | Log | URL userinfo in old `crowdsec.put` rows and scheme-less notification URLs were shown. | Masked in the log view and in migration step 6. |
| Low | Binary | SIGTERM was ignored during start-up and migration. | Handlers are installed first; a migration step is finished, then the process stops cleanly. |
| Low | HTTP | 3xx without `Location`, non-redirect 3xx codes, and redirects to another port or with credentials were followed. | Only 301/302/303/307/308 to the same scheme, host and port without userinfo. |
| Low | CLI | `protect` ignored mistyped flags and extra arguments. | Parsed by clap; unknown input is a usage error. |
| Low | Misc | A panicking scheduler tick reset the prune/attackers cadence; a negative `user_version` reached WAL setup; an unknown run kind was silent; an empty `server_secret` would verify forged state cookies. | Fixed. |

Found while finishing the UI and the image: browsers sent `Origin: null` under `Referrer-Policy: no-referrer`
(every POST refused), SSE swaps replaced the DOM instead of morphing, demo VPN addresses in a documentation range
made the first demo run fail, the binary tests never ran in CI, a global `+crt-static` broke the musl image build,
and the command palette could take the focus back from a dialog it had opened.

## Open, accepted for 0.8.0

- The LAPI client trusts only the built-in Mozilla roots; a LAPI behind a private CA is not supported (documented).
- Listing own decisions loads the whole alert list into memory (body capped at 256 MiB).
- The LAPI address check runs at save time; a hostname could later resolve elsewhere.
- Behind an untrusted reverse proxy all clients share one login throttle bucket.
- No cap on the number of open live-update streams per client; they end after one hour.
- The OIDC `id_token_hint` is kept in memory and lost on restart (sign-out then ends only the local session).
- Session sources are read twice per run, with blocking file reads inside async code.
- The attackers counter can reset falsely for up to 60 s when the stored alert id leaves the window.
- VPN lists from ProtonVPN and gluetun are fetched from moving branches of third-party repositories; they can only
  add exemptions, capped at 2^24 addresses.
- One unreadable IPVanish file name falls back to the gluetun list; a list or object in a text cell fails that
  provider closed.
- CI runs the container tests on the amd64 image only.
- `evaluate_with` is one long function; a missing VPN input reuses the `NoPrefixes` error.
