#!/usr/bin/env bash
# Run the complete Portal suite in a disposable local PostgreSQL cluster.
set -euo pipefail
cd "$(dirname "$0")"
umask 077
bindir=${PGBIN:-$(pg_config --bindir)}
for tool in initdb pg_ctl psql; do test -x "$bindir/$tool" || { echo "Missing $bindir/$tool" >&2; exit 1; }; done
python3 -c 'import psycopg'
runner=()
if (( EUID == 0 )); then
    runner=(runuser -u nobody --)
fi
work=$(mktemp -d /tmp/cube-portal-test.XXXXXXXX)
cleanup() {
    cd /
    if [[ -f "$work/data/postmaster.pid" ]]; then
        "${runner[@]}" "$bindir/pg_ctl" -D "$work/data" -m fast -w stop || return 1
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
if (( EUID == 0 )); then chown nobody "$work"; fi
unset PGHOST PGHOSTADDR PGSERVICE PGOPTIONS PGPORT
(
    cd "$work"
    "${runner[@]}" "$bindir/initdb" -D data -U cube_test --auth-local=trust --auth-host=reject --no-locale -E UTF8 >/dev/null
    "${runner[@]}" "$bindir/pg_ctl" -D data -l "$work/server.log" -o "-k $work -h ''" -w start
)
export CUBE_TEST_PG="host=$work dbname=postgres user=cube_test"
"$bindir/psql" -X -v ON_ERROR_STOP=1 "$CUBE_TEST_PG" -c 'CREATE ROLE "cube-policy" NOLOGIN; CREATE ROLE root NOLOGIN;'
python3 -m unittest discover
