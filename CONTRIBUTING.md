# Development

Rust 1.97, edition 2024 (pinned in `rust-toolchain.toml`; `rustfmt` and `clippy` come with it).

```bash
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test -p asn-blocker --locked --features test-support   # tests of the binary: CLI, server start, shutdown
cargo deny check                                              # licences, advisories, bans (no OpenSSL)
```

`unwrap`, `expect`, `panic!`, `todo!`, `unimplemented!` and `dbg!` are denied by clippy outside tests. Unsafe code is
forbidden.

## Layout

One Cargo workspace, one binary. External effects sit behind traits with deterministic fakes, so the engine, the web
layer and the demo run without network.

- `crates/asnb-net`: IP prefix arithmetic, global-address checks, the IPv4 map (Hilbert curve).
- `crates/asnb-store`: the SQLite database. Opening, migrations, settings and one module per table owner
  (`policies`, `runs`, `audit`, `attackers`, `sessions`, `routes`, …).
- `crates/asnb-sources`: routing table (bgp.tools), RIPEstat, AS names, Spamhaus and the 20 VPN providers; `FakeSources`.
- `crates/asnb-crowdsec`: the LAPI client and an in-memory fake with the same semantics.
- `crates/asnb-engine`: policy evaluation (one code path for runs, preview and explanation), runs, sanity checks,
  scheduler, attackers, self-protection, notifications.
- `crates/asnb-web`: axum server, guard and CSRF, sign-in (proxy, local, OpenID Connect), askama templates, htmx with
  morphing swaps and server-sent events, static files (`static/`, vendored htmx and fonts with their licences).
- `crates/asn-blocker`: the binary: command line, start-up wiring, logging, shutdown; `demo` (feature `demo`).

## Schema changes

Append a step to `STEPS` in `crates/asnb-store/src/migrate.rs` and raise `LATEST`. Steps 1 to 5 are the history of the
Python releases and are frozen; step 6 is the first of the Rust version. Each step runs once, in its own transaction,
after a backup. A step needs a fixture test: `crates/asnb-store/tests/fixtures/<name>/input.sql` and
`expected-v5.json` for the old shapes, `migrate_v6.rs` for step 6. The fixtures were generated from the Python code
of 0.7.x, which is no longer in the repository (see the history before the 1.0 merge); they are committed and not
regenerated.

## Tests

- Unit and integration tests run with `cargo test --workspace`. Property tests (proptest) cover prefix math and the map.
- The engine's golden files (`crates/asnb-engine/tests/golden/`) came from the Python evaluator; the differences that
  are intended are listed in `MANIFEST.md` there.
- Against a real LAPI: set `CROWDSEC_LAPI_URL` (without `/v1`), `CROWDSEC_MACHINE_ID` and `CROWDSEC_PASSWORD`, then
  `cargo test -p asnb-crowdsec --test lapi_live -- --ignored`. CI does this against CrowdSec on every push.
- Against Dex (OpenID Connect): CI starts Dex with `ci/dex/config.yaml` and runs
  `cargo test -p asnb-web --test dex_live -- --ignored`.
- The image: `ci/container-test.sh <image> [old image]` checks the image, upgrades the schema-5 fixture inside the
  container and tests the rollback to 0.7.17, after a clean stop and after a kill that leaves a `-wal` file. It
  needs Docker, `sqlite3` and `sudo`. CI runs it in the `container` job.
- UI tests (Playwright and axe) run against the demo server: `cargo build -p asn-blocker --features demo`, then
  `cd tests/ui-rs && npm ci && npx playwright install chromium && npm test`. `npm run screenshots` renews the
  README screenshots.

## Demo mode

`asn-blocker demo` runs the real server over fixed fake data (no network, no scheduler). It is built only with
`--features demo` and is not in the release image.

```bash
cargo run --features demo -- demo --data /tmp/asnb-demo --port 8090
```

`--auth local` (default) signs in as `admin` / `demo-password-1`; `--auth proxy` and `--auth oidc` use a fake proxy header and a fake provider. The page `/__demo/state` returns counts for
the UI tests.

## Dependencies

Versions are pinned in `Cargo.lock`; builds use `--locked`. TLS is rustls with compiled-in roots; `openssl`,
`openssl-sys` and `native-tls` are banned in `deny.toml`. Renovate opens the update pull requests. The image's base
images and the Trivy image are pinned by digest in `Dockerfile` and the workflows.
