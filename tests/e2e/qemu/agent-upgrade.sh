#!/usr/bin/env bash
# Run inside the disposable server guest after the previous RPM and its drop-ins are installed.
set -eEuo pipefail
trap 'echo "Upgrade assertion failed at line $LINENO: $BASH_COMMAND" >&2
      systemctl show -p Id -p ActiveState -p UnitFileState -p MainPID -p DropInPaths zorvad.service >&2 || true' ERR

sudo MDM_ENROLLMENT_TOKEN="$2" mdm enroll --api-url https://management.zorva.test:8080
sudo mdm sync
original_id="$(mdm status --json | jq -er '.device | select(.enrollment == "enrolled") | .id')"
original_cert="$(sudo jq -er '.serial_hex' /var/lib/mdm-service/client-cert.json)"
original_sequence="$(sudo jq -er '.last_policy_sequence | select(. > 0)' /var/lib/mdm-service/state.json)"

fixture=/var/lib/mdm-service/zorva-upgrade-eicar.com
printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' | sudo tee "$fixture" >/dev/null
quarantine_id="$(sudo mdm protect scan "$fixture" --quarantine --json | jq -er '.quarantined_id')"
sudo test ! -e "$fixture"

sudo dnf5 -y upgrade "/tmp/$1"
[[ "$(rpm -q --qf '%{VERSION}-%{RELEASE}' zorva-agent)" == "$(rpm -qp --qf '%{VERSION}-%{RELEASE}' "/tmp/$1")" ]]

for _ in $(seq 1 30); do
    pid="$(systemctl show --property=MainPID --value zorvad.service)"
    if [[ -S /run/zorva/zorva.sock && "$pid" != 0 && "$(sudo readlink "/proc/$pid/exe" 2>/dev/null || true)" == /usr/bin/zorvad ]]; then
        break
    fi
    sleep 1
done

[[ "$(readlink /var/lib/mdm-service)" == /var/lib/zorva ]]
sudo python3 -c 'import sqlite3; db = sqlite3.connect("file:/var/lib/zorva/protection/eep.db?mode=ro", uri=True); print(db.execute("SELECT snapshot FROM agent_state").fetchone()[0])' |
    jq -e --arg id "$original_id" --argjson sequence "$original_sequence" '
        .device_id == $id and .last_policy_sequence >= $sequence
    ' >/dev/null
sudo zorva-cli protect quarantine restore "$quarantine_id" --json |
    jq -e --arg path "$fixture" '.original_path == $path and (.quarantine_path | startswith("/var/lib/mdm-service/"))' >/dev/null
sudo test -s /var/lib/zorva/zorva-upgrade-eicar.com
sudo rm -- "$fixture"
[[ "$(readlink /run/mdm-serviced/ipc.sock)" == /run/zorva/zorva.sock ]]
[[ "$(curl -fsS --unix-socket /run/mdm-serviced/ipc.sock http://localhost/v1/health)" == ok ]]
systemctl is-active --quiet zorvad.service
systemctl is-enabled --quiet zorvad.service
[[ "$(systemctl show --property=Id --value mdm-serviced.service)" == zorvad.service ]]
[[ "$(sudo readlink "/proc/$pid/exe")" == /usr/bin/zorvad ]]
[[ "$(systemctl show --property=DropInPaths --value zorvad.service)" == *mdm-serviced.service.d/mesh.conf* ]]
[[ "$(zorva-cli cert status --json | jq -er '.serial_hex')" == "$original_cert" ]]
zorva-cli status --json | jq -e --arg id "$original_id" --argjson sequence "$original_sequence" '
    .device | .id == $id and .hostname == "mesh-peer" and .status.applied_policy_sequence >= $sequence
' >/dev/null
sudo zorva-cli sync --json | jq -e '.remote_synced and .enrollment == "enrolled"' >/dev/null
echo "  RPM upgrade kept the device ID, certificate, cached policy, quarantine, and service drop-in."
