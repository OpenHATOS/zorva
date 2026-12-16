#!/usr/bin/env bash
set -euo pipefail

# Use only a disposable test database. Each test gets a fresh schema so that
# fixtures, triggers, and global administrator state cannot affect later tests.
: "${ZORVA_TEST_DATABASE_URL:?Set ZORVA_TEST_DATABASE_URL to a disposable PostgreSQL database}"
base_url=$ZORVA_TEST_DATABASE_URL
script_root=$(cd "$(dirname "$0")/.." && pwd)
schema=
cleanup() {
    if [[ -n $schema ]]; then
        PGOPTIONS='-c client_min_messages=warning' psql "$base_url" -v ON_ERROR_STOP=1 -q -c "DROP SCHEMA IF EXISTS $schema CASCADE" >/dev/null || true
    fi
}
trap cleanup EXIT

cd "$script_root/server"
test_list=$(cargo test -p zorva-server --lib postgres_ --locked -- --ignored --list)
mapfile -t test_lines <<< "$test_list"
failures=0
count=0
for line in "${test_lines[@]}"; do
    [[ $line == *': test' ]] || continue
    test_name=${line%: test}
    candidate="zorva_test_$(python3 -c 'import uuid; print(uuid.uuid4().hex)')"
    psql "$base_url" -v ON_ERROR_STOP=1 -q -c "CREATE SCHEMA $candidate"
    schema=$candidate
    scoped_url=$(ZORVA_SCHEMA="$schema" python3 -c '
import os
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
url = urlsplit(os.environ["ZORVA_TEST_DATABASE_URL"])
query = parse_qsl(url.query, keep_blank_values=True)
if any(key == "options" for key, _ in query):
    raise SystemExit("The test database URL must not set PostgreSQL options")
query.append(("options", "-csearch_path=" + os.environ["ZORVA_SCHEMA"]))
print(urlunsplit((url.scheme, url.netloc, url.path, urlencode(query), url.fragment)))
')
    printf '\nRunning %s\n' "$test_name"
    if ! ZORVA_TEST_DATABASE_URL="$scoped_url" cargo test -p zorva-server --lib --locked "$test_name" -- --ignored --exact; then
        failures=$((failures + 1))
    fi
    PGOPTIONS='-c client_min_messages=warning' psql "$base_url" -v ON_ERROR_STOP=1 -q -c "DROP SCHEMA $schema CASCADE" >/dev/null
    schema=
    count=$((count + 1))
done
if (( count == 0 || failures != 0 )); then
    printf 'PostgreSQL tests: %s run, %s failed\n' "$count" "$failures" >&2
    exit 1
fi
printf 'PostgreSQL tests: %s passed\n' "$count"
