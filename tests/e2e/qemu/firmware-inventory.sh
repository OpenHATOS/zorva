#!/usr/bin/env bash
# Exercise firmware inventory IPC with controlled fwupdmgr output in one Fedora guest.
# Build zorvad first, or set ZORVA_AGENT_BINARY. Override FEDORA_BASE_IMAGE if needed.
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)
work=$(mktemp -d /tmp/zorva-fw-vm.XXXXXX)
pid=''
cleanup() {
    result=$?
    if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
    if (( result != 0 )); then tail -30 "$work/console.log" 2>/dev/null || true; fi
    rm -rf "$work"
}
trap cleanup EXIT
base=${FEDORA_BASE_IMAGE:-$root/target/qemu-cache/Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2}
binary=${ZORVA_AGENT_BINARY:-$root/client/target/debug/zorvad}
[[ -f "$base" ]] || { echo "Fedora base image not found: $base" >&2; exit 1; }
[[ -x "$binary" ]] || { echo "Agent binary not found: $binary" >&2; exit 1; }
[[ -r /dev/kvm && -w /dev/kvm ]] || { echo 'KVM access is required for this resource-limited test' >&2; exit 1; }
port=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')
ssh-keygen -t ed25519 -N '' -f "$work/id" -q
mkdir "$work/seed"
printf 'instance-id: zorva-fw-single\nlocal-hostname: zorva-fw-test\n' > "$work/seed/meta-data"
{
    printf '#cloud-config\nusers:\n  - name: fedora\n    sudo: ALL=(ALL) NOPASSWD:ALL\n    groups: wheel\n    shell: /bin/bash\n    ssh_authorized_keys:\n      - '
    cat "$work/id.pub"
    printf 'ssh_pwauth: false\n'
} > "$work/seed/user-data"
genisoimage -output "$work/seed.iso" -volid cidata -joliet -rock "$work/seed" >/dev/null 2>&1
qemu-img create -f qcow2 -b "$base" -F qcow2 "$work/disk.qcow2" 12G >/dev/null
qemu-system-x86_64 -enable-kvm -cpu host -m 1280 -smp 1 -nographic \
    -serial "file:$work/console.log" -monitor none \
    -drive "file=$work/disk.qcow2,if=virtio,format=qcow2" \
    -drive "file=$work/seed.iso,media=cdrom,readonly=on" \
    -netdev "user,id=nat,hostfwd=tcp:127.0.0.1:$port-:22" \
    -device virtio-net-pci,netdev=nat >/dev/null 2>&1 &
pid=$!
opts=(-i "$work/id" -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=2)
ready=0
for _ in $(seq 1 120); do
    if ssh "${opts[@]}" -p "$port" fedora@127.0.0.1 true 2>/dev/null; then ready=1; break; fi
    kill -0 "$pid" 2>/dev/null || { echo 'VM exited before SSH became ready'; exit 1; }
    sleep 1
done
(( ready == 1 )) || { echo 'VM SSH did not become ready'; exit 1; }
echo 'Single Fedora 45 VM ready (1 vCPU, 1280 MiB)'
scp "${opts[@]}" -P "$port" "$binary" fedora@127.0.0.1:/tmp/zorvad
ssh "${opts[@]}" -p "$port" fedora@127.0.0.1 'bash -s' <<'GUEST'
set -euo pipefail
cat /etc/fedora-release
if command -v fwupdmgr >/dev/null; then fwupdmgr --version | head -2 || true; else echo 'fwupdmgr not preinstalled in cloud image'; fi
mkdir -p /tmp/fw-mock
cat > /tmp/fw-mock/fwupdmgr <<'MOCK'
#!/bin/sh
case "$1" in
 get-devices) printf '%s\n' '{"Devices":[{"DeviceId":"vm-fw","Name":"VM Firmware","Version":"1"}]}' ;;
 get-updates)
   case "$*" in *--json*--no-metadata-check*--no-remote-check*) ;; *) exit 9 ;; esac
   if test -e /tmp/fw-fail; then exit 1; fi
   printf '%s\n' '{"Devices":[{"DeviceId":"vm-fw","Version":"1","Releases":[{"Version":"2","Flags":["is-security"]}]}]}' ;;
 security) printf '%s\n' '{"HostSecurityId":"HSI:2"}' ;;
 *) exit 1 ;;
esac
MOCK
cat > /tmp/fw-mock/dnf5 <<'MOCK'
#!/bin/sh
exit 1
MOCK
chmod +x /tmp/fw-mock/fwupdmgr /tmp/fw-mock/dnf5
start_agent() {
 rm -f /tmp/fw-agent.sock
 nohup env PATH="/tmp/fw-mock:$PATH" MDM_SERVICE_SOCKET=/tmp/fw-agent.sock MDM_SYNC_INTERVAL_SECS=3600 MDM_RECONCILE_INTERVAL_SECS=3600 /tmp/zorvad > /tmp/fw-agent.log 2>&1 < /dev/null &
 agent=$!
 for i in $(seq 1 90); do
   if curl -fsS --unix-socket /tmp/fw-agent.sock http://localhost/v1/firmware > /tmp/fw-output.json 2>/dev/null && jq -e '.summary.devices_collected != null' /tmp/fw-output.json >/dev/null; then return; fi
   kill -0 "$agent" 2>/dev/null || { tail -30 /tmp/fw-agent.log; return 1; }
   sleep 1
 done
 tail -30 /tmp/fw-agent.log
 return 1
}
start_agent
jq -e '.summary.devices_collected == true and .summary.updates_collected == true and .summary.hsi_collected == true and .summary.pending_security_updates == 1 and .devices[0].available_version == "2"' /tmp/fw-output.json >/dev/null
printf 'PASS: successful fwupd query reported the device and security update\n'
kill "$agent"; wait "$agent" 2>/dev/null || true
touch /tmp/fw-fail
start_agent
jq -e '.summary.devices_collected == true and .summary.updates_collected == false and .summary.hsi_collected == true and .summary.pending_updates == 0' /tmp/fw-output.json >/dev/null
printf 'PASS: failed fwupd update query reported unavailable rather than a verified empty result\n'
kill "$agent"; wait "$agent" 2>/dev/null || true
GUEST
