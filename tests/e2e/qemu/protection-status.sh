#!/usr/bin/env bash
# Run the post-restore protection check and capture the first IPC failure.
set -euo pipefail

capture_failure() {
    local operation="$1" status="$2"
    {
        echo "==> $operation failed (exit $status)"
        echo "==> Agent service state"
        systemctl show zorvad.service -p ActiveState -p SubState -p Result -p MainPID -p NRestarts
        echo "==> Local IPC socket"
        sudo stat /run/zorva/zorva.sock
        sudo ss -xlpn | grep -F /run/zorva/zorva.sock
        echo "==> Agent journal"
        sudo journalctl -u zorvad.service -b --no-pager -n 160
    } >&2 || true
}

if sudo zorva-cli sync; then
    :
else
    status=$?
    capture_failure "Sync" "$status"
    exit "$status"
fi

if zorva-cli protect status --json; then
    :
else
    status=$?
    capture_failure "Protection status" "$status"
    exit "$status"
fi
