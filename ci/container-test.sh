#!/usr/bin/env bash
# Tests of the built image, run in CI (the `container` job) and by hand where Docker is available.
#
#   ci/container-test.sh <new image> [old image]
#
# 1. The image runs as UID 10001, has a health check, and starts healthy on a new named volume.
# 2. Upgrade: a Python-era data directory (schema 5, the committed fixture v5_full) is started with the new image.
#    It must come up healthy, have migrated to schema 7 without losing a row, and have written schema-v5.bak.
#    Before that, `migrate --dry-run` runs on it with a 16 MB /tmp.
# 3. Rollback (spec 11.2 and 7.4): restore schema-v5.bak, delete -wal and -shm, start the old release. It must start
#    on schema 5 with the v5 data. Once after a clean stop of the new image, once after it was killed (SIGKILL), when
#    a -wal file is left behind.
#
# Needs: docker, sqlite3 and sudo (the data directory belongs to UID 10001, as in production).
set -euo pipefail

NEW=${1:?usage: container-test.sh <new image> [old image]}
OLD=${2:-asn-blocker:0.7.17}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
FIXTURE=$ROOT/crates/asnb-store/tests/fixtures/v5_full/input.sql
# Rows the server never changes on its own: they must survive the upgrade and the rollback in number. The others
# (runs, attackers, sessions, cache) are pruned by age on the first scheduler tick, and settings gains step 6's keys.
TABLES="policies asn_names watch_ips applied"
KEPT="asn_names watch_ips applied"
# Every table of schema 5: the backup is a copy taken before any step, so all of them must match the original.
ALL_TABLES="$TABLES attack_ips audit_log cache exempt_index run_changes run_log runs sessions settings"

work=$(mktemp -d)
containers=()
cleanup() {
  for c in "${containers[@]:-}"; do [ -n "$c" ] && docker rm -f "$c" >/dev/null 2>&1 || true; done
  docker volume rm -f asnb-ct-volume >/dev/null 2>&1 || true
  sudo rm -rf "$work"
}
trap cleanup EXIT

say() { printf '\n== %s\n' "$*"; }
die() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

# wait_healthy <container> <seconds>
wait_healthy() {
  local c=$1 left=$2 s
  while [ "$left" -gt 0 ]; do
    s=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$c")
    [ "$s" = healthy ] && return 0
    [ "$(docker inspect -f '{{.State.Running}}' "$c")" = true ] || { docker logs "$c" 2>&1 | tail -30; die "$c exited"; }
    sleep 2; left=$((left - 2))
  done
  docker logs "$c" 2>&1 | tail -30
  die "$c did not become healthy"
}

# start <name> <image> <data dir or volume> [docker run options]
start() {
  local name=$1 image=$2 data=$3; shift 3
  docker run -d --name "$name" --health-interval 2s --health-start-period 0s --health-retries 30 \
    -v "$data:/data" "$@" "$image" >/dev/null
  containers+=("$name")
}

# fresh_dir <name>: a data directory with the schema-5 fixture, owned by UID 10001
fresh_dir() {
  local d=$work/$1
  mkdir -p "$d"
  sqlite3 "$d/asn-blocker.db" < "$FIXTURE"
  sudo chown -R 10001:10001 "$d"
  sudo chmod 700 "$d"
  sudo chmod 600 "$d/asn-blocker.db"
  echo "$d"
}

q() { sudo sqlite3 -readonly "$1/asn-blocker.db" "$2"; }
bakq() { sudo sqlite3 -readonly "$1/asn-blocker.db.schema-v5.bak" "$2"; }

counts() { # <query function> [tables] -> "table=n ..."
  local from=$1 t out=""
  for t in ${2:-$TABLES}; do out="$out $t=$($from "SELECT count(*) FROM $t")"; done
  echo "$out"
}

say "1. image properties"
user=$(docker inspect -f '{{.Config.User}}' "$NEW")
[ "$user" = "10001:10001" ] || die "image user is '$user', expected 10001:10001"
docker inspect -f '{{json .Config.Healthcheck.Test}}' "$NEW" | grep -q healthcheck || die "no HEALTHCHECK using 'healthcheck'"
docker inspect -f '{{json .Config.Volumes}}' "$NEW" | grep -q '"/data"' || die "no VOLUME /data"
docker volume create asnb-ct-volume >/dev/null
start ct-fresh "$NEW" asnb-ct-volume
wait_healthy ct-fresh 90
docker exec ct-fresh asn-blocker --version
docker stop -t 10 ct-fresh >/dev/null
[ "$(docker inspect -f '{{.State.ExitCode}}' ct-fresh)" = 0 ] || die "a new volume: the stop was not clean"
echo "ok"

say "2. upgrade from schema 5"
d=$(fresh_dir upgrade)
[ "$(q "$d" 'PRAGMA user_version')" = 5 ] || die "fixture is not at schema 5"
before_all=$(counts "q $d" "$ALL_TABLES")
before_audit=$(q "$d" 'SELECT count(*) FROM audit_log')
# both releases delete expired policies (the fixture has one; 0.7.17 on start, 0.8 on its first tick): count live ones
live() { $1 "SELECT count(*) FROM policies WHERE expires_at IS NULL OR expires_at > unixepoch()"; }
before_live="$(counts "q $d" "$KEPT") live_policies=$(live "q $d")"
[ "$(q "$d" 'SELECT count(*) FROM policies')" -gt 0 ] || die "fixture has no policies"
# the dry run works with a 16 MB /tmp, less than the compose file has (its scratch copy lives in /data), changes nothing
# and leaves nothing behind
dry=$(docker run --rm --tmpfs /tmp:size=16m,noexec -v "$d:/data" "$NEW" migrate --dry-run) || { echo "$dry"; die "migrate --dry-run failed"; }
echo "$dry" | grep -q "Schema 5 -> 7" || { echo "$dry"; die "migrate --dry-run does not report the upgrade"; }
[ "$(q "$d" 'PRAGMA user_version')" = 5 ] || die "migrate --dry-run changed the database"
[ "$(sudo ls -A "$d")" = "asn-blocker.db" ] || die "migrate --dry-run left files in the data directory: $(sudo ls -A "$d")"
start ct-upgrade "$NEW" "$d"
wait_healthy ct-upgrade 90
docker logs ct-upgrade 2>&1 | grep -q "migrated from schema 5 to 7" || { docker logs ct-upgrade; die "no migration line in the log"; }
docker exec ct-upgrade asn-blocker protect --list >/dev/null || die "protect --list failed on the migrated data"
docker stop -t 10 ct-upgrade >/dev/null
[ "$(docker inspect -f '{{.State.ExitCode}}' ct-upgrade)" = 0 ] || die "the stop was not clean"
# before any sqlite3 call: a read-only open of a WAL database as root creates -wal and -shm and leaves them
sudo test ! -e "$d/asn-blocker.db-wal" || die "a -wal file is left after a clean stop"
sudo test ! -e "$d/asn-blocker.db-shm" || die "a -shm file is left after a clean stop"
[ "$(q "$d" 'PRAGMA user_version')" = 7 ] || die "schema is not 7 after the upgrade"
after="$(counts "q $d" "$KEPT") live_policies=$(live "q $d")"
[ "$before_live" = "$after" ] || die "rows changed by the upgrade: before:$before_live after:$after"
[ "$(q "$d" 'SELECT count(*) FROM audit_log')" -ge "$before_audit" ] || die "audit rows were lost"
[ "$(q "$d" "SELECT count(*) FROM sqlite_master WHERE name='plan_snapshot'")" = 1 ] || die "no plan_snapshot table"
sudo test -f "$d/asn-blocker.db.schema-v5.bak" || die "no schema-v5.bak"
[ "$(bakq "$d" 'PRAGMA user_version')" = 5 ] || die "schema-v5.bak is not at schema 5"
[ "$(counts "bakq $d" "$ALL_TABLES")" = "$before_all" ] || die "schema-v5.bak differs from the original data"
echo "ok"

rollback() { # <dir> <label>: restore the backup, delete -wal/-shm, start the old release, check the v5 data
  local d=$1 label=$2 c=ct-rollback-$2
  sudo cp "$d/asn-blocker.db.schema-v5.bak" "$d/asn-blocker.db"
  sudo rm -f "$d/asn-blocker.db-wal" "$d/asn-blocker.db-shm"
  # no network: with the fixture's empty asn_names table the old release would download the ASN list at once
  start "$c" "$OLD" "$d" --network none
  wait_healthy "$c" 120
  docker stop -t 10 "$c" >/dev/null
  [ "$(q "$d" 'PRAGMA user_version')" = 5 ] || die "$label: the old release is not on schema 5"
  local after; after="$(counts "q $d" "$KEPT") live_policies=$(live "q $d")"
  [ "$after" = "$before_live" ] || die "$label: the v5 data differs after the rollback: before:$before_live after:$after"
  echo "ok"
}

say "3a. rollback after a clean stop of the new release"
rollback "$d" clean

say "3b. rollback after the new release was killed (leftover -wal)"
d=$(fresh_dir killed)
start ct-killed "$NEW" "$d"
wait_healthy ct-killed 90
docker kill ct-killed >/dev/null
sudo test -s "$d/asn-blocker.db-wal" || die "the kill left no -wal file: the test does not test what it should"
rollback "$d" killed

say "all container tests passed"
