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

## make_source_fixtures.py

Runs the current Python source code on hand-written sample inputs and writes, next to each sample, the
`expected.json` it produces. One directory per case under the output directory:

- `table/` (`input.jsonl`): `routing._rows` per input line, `[prefix, asn]` or `null` (counts are not compared: Rust
  counts unique prefixes, D-11.23);
- `names/` (`input.csv`): `sources.refresh_asn_names` with `http_get` patched and the database write captured. The
  function refuses fewer than 10,000 rows, so the test adds filler rows (`asn` 4000000000+i, name `filler-i`) after
  the header; `expected.json` has the sample's rows, the `pad` that makes exactly 10,000, and the error message for one
  row less;
- `spamhaus/`, `spamhaus_empty/` (`input.ndjson`): `sources.spamhaus_asndrop(use_cache=False)`; `pad` is the number
  of filler lines that brings the list to exactly 20,000 entries (one more is the error in `over_error`);
- `ripe_prefixes/`, `ripe_info/`, `ripe_holder/`, `ripe_search/` (`input.json`, a list of named cases with a response
  `body`): `sources.asn_prefixes`, `ip_info`, `ip_holder` and the RIPE half of `search_asn` (routing, cache and
  `db.q`/`q1` patched). A case where Python crashes on a response of the wrong shape is recorded as
  `{"raises": "AttributeError"}`; Rust returns an error or an empty result there.

The inputs are committed too. Rust tests (`crates/asnb-sources/tests/parsers.rs`) compare every parser with these
files.

Re-run (from the repository root, with the app's requirements installed):

    python scripts/rewrite/make_source_fixtures.py crates/asnb-sources/tests/fixtures

The clock is pinned, `DATA_DIR` is a temporary directory, the JSON is written with sorted keys and ASCII only, and
the samples avoid anything whose Python result depends on the Python version, so re-running gives byte-identical files
on any Python 3.13 or later. Nothing under `app/` or `tests/` is touched. The `test` job in
`.github/workflows/ci.yml` re-runs both generators and fails if a committed file differs.
