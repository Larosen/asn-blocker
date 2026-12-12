# scripts/rewrite

## make_store_fixtures.py

Builds SQLite databases in every shape ever released (plus the prototype `config.json`), lets the current
Python migrator (`app.db.init()`) bring each to schema 5, and writes, per fixture under the output directory:

- `input.sql`: the input database (`PRAGMA user_version=<n>;` followed by `sqlite3` `iterdump` output);
- `config.json`: the prototype input (only `prototype` and `prototype_tricky`);
- `expected-v5.json`: the canonical dump of the database after the Python migration (format in Task 4 of
  `docs/superpowers/plans/2026-12-12-rust-rewrite-phase1-foundation.md`).

The Rust migrator in `crates/asnb-store` is tested against these files. The outputs are **committed**; they only
change when the script or the Python migrator does.

Re-run (from the repository root, with the app's requirements installed):

    python scripts/rewrite/make_store_fixtures.py crates/asnb-store/tests/fixtures

It uses a temporary `DATA_DIR`, pins the clock (`time.time()` is a fixed value), and uses no randomness, so
re-running gives byte-identical files (`git diff` shows nothing). Nothing under `app/` or `tests/` is touched. The
`test` job in `.github/workflows/ci.yml` re-runs it and fails if the committed files differ.
`v5_over_caps` (150,100 applied ranges, ~10 MB) is deliberately not generated; the Rust test builds it in code.
