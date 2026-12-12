#!/usr/bin/env bash
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin"
export TRACE="$work/trace"

cat > "$work/bin/sudo" <<'STUB'
#!/usr/bin/env bash
exec "$@"
STUB
cat > "$work/bin/zorva-cli" <<'STUB'
#!/usr/bin/env bash
if [[ "$1" == sync ]]; then
    if [[ "${FAIL_SYNC:-0}" == 1 ]]; then
        echo sync >> "$TRACE"
        echo 'sync IPC unavailable' >&2
        exit 5
    fi
    echo 'sync complete'
else
    echo status >> "$TRACE"
    if [[ "${FAIL_STATUS:-0}" == 1 ]]; then
        echo 'IPC unavailable' >&2
        exit 4
    fi
    echo '{"protection_status":"protected"}'
fi
STUB
cat > "$work/bin/systemctl" <<'STUB'
#!/usr/bin/env bash
echo service >> "$TRACE"
echo 'ActiveState=failed'
STUB
cat > "$work/bin/stat" <<'STUB'
#!/usr/bin/env bash
echo socket >> "$TRACE"
if [[ "${FAIL_STAT:-0}" == 1 ]]; then
    echo 'socket missing' >&2
    exit 1
fi
echo 'socket stat'
STUB
cat > "$work/bin/ss" <<'STUB'
#!/usr/bin/env bash
echo '/run/zorva/zorva.sock'
STUB
cat > "$work/bin/journalctl" <<'STUB'
#!/usr/bin/env bash
echo journal >> "$TRACE"
echo 'journal evidence'
STUB
chmod +x "$work/bin/"*
export PATH="$work/bin:$PATH"

bash "$here/protection-status.sh" > "$work/out" 2> "$work/err"
grep -Fq '"protection_status":"protected"' "$work/out"
[[ ! -s "$work/err" ]]

: > "$TRACE"
set +e
FAIL_STATUS=1 bash "$here/protection-status.sh" > "$work/out" 2> "$work/err"
status=$?
set -e
[[ "$status" == 4 ]]
[[ "$(cat "$TRACE")" == $'status\nservice\nsocket\njournal' ]]
grep -Fq 'IPC unavailable' "$work/err"
grep -Fq 'ActiveState=failed' "$work/err"
grep -Fq 'socket stat' "$work/err"
grep -Fq '/run/zorva/zorva.sock' "$work/err"
grep -Fq 'journal evidence' "$work/err"

: > "$TRACE"
set +e
FAIL_STATUS=1 FAIL_STAT=1 bash "$here/protection-status.sh" > "$work/out" 2> "$work/err"
status=$?
set -e
[[ "$status" == 4 ]]
grep -Fq 'socket missing' "$work/err"
grep -Fq 'journal evidence' "$work/err"

: > "$TRACE"
set +e
FAIL_SYNC=1 bash "$here/protection-status.sh" > "$work/out" 2> "$work/err"
status=$?
set -e
[[ "$status" == 5 ]]
[[ "$(cat "$TRACE")" == $'sync\nservice\nsocket\njournal' ]]
grep -Fq 'Sync failed (exit 5)' "$work/err"
echo 'Protection status success and first-failure diagnostics passed.'
