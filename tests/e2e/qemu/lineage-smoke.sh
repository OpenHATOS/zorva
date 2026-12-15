#!/usr/bin/env bash
set -euo pipefail
if [[ "${ZORVA_LINEAGE_TIMED:-}" != 1 ]]; then
    export ZORVA_LINEAGE_TIMED=1
    exec timeout --signal=TERM --kill-after=15s 360s "$0" "$@"
fi
# Run one disposable Fedora guest with 1 vCPU and 1.5 GiB of RAM.
# Build debug binaries first, or set ZORVA_LINEAGE_AGENT_RPM to an agent RPM.
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
base="$root/target/qemu-cache/Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2"
run_dir=$(mktemp -d "$root/target/lineage-vm-XXXXXX")
vm_pid=
cleanup() {
    result=$?
    if [[ -n "$vm_pid" ]]; then kill "$vm_pid" 2>/dev/null || true; wait "$vm_pid" 2>/dev/null || true; fi
    rm -f -- "$run_dir/id" "$run_dir/id.pub" "$run_dir/seed/user-data" "$run_dir/seed.iso" "$run_dir/guest.qcow2"
    echo "Artifacts: $run_dir"
    exit "$result"
}
trap cleanup EXIT
test -r /dev/kvm && test -w /dev/kvm
test -f "$base"
printf 'Source: %s\n' "$(git -C "$root" rev-parse HEAD)"
rpm_path="${ZORVA_LINEAGE_AGENT_RPM:-}"
if [[ -n "$rpm_path" ]]; then
    test -f "$rpm_path"
    rpm_path="$(realpath "$rpm_path")"
    sha256sum "$rpm_path"
else
    sha256sum "$root/client/target/debug/zorvad" "$root/client/target/debug/zorva-cli"
fi
mkdir "$run_dir/seed"
ssh-keygen -q -t ed25519 -N '' -f "$run_dir/id"
public_key=$(cat "$run_dir/id.pub")
cat >"$run_dir/seed/meta-data" <<'EOF'
instance-id: zorva-lineage-qualification
local-hostname: zorva-lineage-qualification
EOF
cat >"$run_dir/seed/user-data" <<EOF
#cloud-config
users:
  - name: fedora
    sudo: ALL=(ALL) NOPASSWD:ALL
    groups: wheel
    shell: /bin/bash
    ssh_authorized_keys:
      - $public_key
ssh_pwauth: false
EOF
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
qemu-img create -q -f qcow2 -F qcow2 -b "$base" "$run_dir/guest.qcow2" 12G
xorriso -as mkisofs -output "$run_dir/seed.iso" -volid cidata -joliet -rock "$run_dir/seed" >"$run_dir/iso.log" 2>&1
qemu-system-x86_64 -enable-kvm -cpu host -m 1536 -smp 1 -display none -monitor none \
    -serial "file:$run_dir/console.log" \
    -drive "file=$run_dir/guest.qcow2,if=virtio,format=qcow2" \
    -drive "file=$run_dir/seed.iso,if=virtio,format=raw,readonly=on" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$port-:22" \
    -device virtio-net-pci,netdev=net0 -no-reboot >"$run_dir/qemu.log" 2>&1 &
vm_pid=$!
ssh_opts=(-i "$run_dir/id" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o LogLevel=ERROR -o ConnectTimeout=3)
ready=false
for _ in $(seq 1 60); do
    kill -0 "$vm_pid" 2>/dev/null || { echo 'QEMU exited during boot'; exit 1; }
    if ssh "${ssh_opts[@]}" -p "$port" fedora@127.0.0.1 true 2>/dev/null; then ready=true; break; fi
    sleep 3
done
[[ "$ready" == true ]] || { echo 'Guest SSH did not become ready'; exit 1; }
echo 'Fedora guest ready; copying test inputs.'
mode=debug
if [[ -n "$rpm_path" ]]; then
    mode=rpm
    scp -q "${ssh_opts[@]}" -P "$port" "$rpm_path" fedora@127.0.0.1:/tmp/zorva-lineage.rpm
else
    scp -q "${ssh_opts[@]}" -P "$port" "$root/client/target/debug/zorvad" "$root/client/target/debug/zorva-cli" fedora@127.0.0.1:/tmp/
fi
ssh "${ssh_opts[@]}" -p "$port" fedora@127.0.0.1 "sudo bash -s -- $mode" <<'GUEST'
set -euo pipefail
install -d /run/zorva /var/lib/zorva /tmp/zorva-lineage-watch
if [[ "$1" == rpm ]]; then
  dnf5 -y --setopt=max_parallel_downloads=1 install /tmp/zorva-lineage.rpm
  cli=/usr/bin/zorva-cli
  service=zorvad
  install -d /etc/systemd/system/zorvad.service.d
  cat > /etc/systemd/system/zorvad.service.d/lineage-test.conf <<'UNIT'
[Service]
PrivateTmp=no
Environment=MDM_COLLECT_PACKAGES=0
Environment=MDM_SYNC_INTERVAL_SECS=0
Environment=MDM_RECONCILE_INTERVAL_SECS=0
Environment=ZORVA_PROTECTION_WATCH_DIRS=/tmp/zorva-lineage-watch
Environment=ZORVA_PROTECTION_EXEC_TIMEOUT_MS=5000
Environment=ZORVA_PROTECTION_ALLOWLIST_REQUIRED=true
UNIT
  systemctl daemon-reload
  systemctl start "$service"
else
  install -m 0755 /tmp/zorvad /usr/local/sbin/zorvad
  install -m 0755 /tmp/zorva-cli /usr/local/bin/zorva-cli
  cli=/usr/local/bin/zorva-cli
  service=zorva-lineage-test
  systemd-run --quiet --unit="$service" \
    --setenv=MDM_COLLECT_PACKAGES=0 --setenv=MDM_SYNC_INTERVAL_SECS=0 \
    --setenv=MDM_RECONCILE_INTERVAL_SECS=0 --setenv=MDM_STATE_PATH=/var/lib/zorva/state.json \
    --setenv=ZORVA_PROTECTION_DATA_DIR=/var/lib/zorva/protection \
    --setenv=ZORVA_PROTECTION_WATCH_DIRS=/tmp/zorva-lineage-watch \
    --setenv=ZORVA_PROTECTION_EXEC_TIMEOUT_MS=5000 --setenv=ZORVA_PROTECTION_ALLOWLIST_REQUIRED=true \
    /usr/local/sbin/zorvad
fi
ready=false
for _ in $(seq 1 45); do
    if "$cli" protect status --json 2>/dev/null | python3 -c 'import json,sys; sys.exit(not json.load(sys.stdin)["engine_health"]["fanotify_active"])' 2>/dev/null; then ready=true; break; fi
    sleep 2
done
if [[ "$ready" != true ]]; then journalctl -u "$service" -n 80 --no-pager; exit 1; fi
cp /usr/bin/true /tmp/zorva-lineage-watch/fixture
chmod 0755 /tmp/zorva-lineage-watch/fixture
python3 - <<'PY'
import subprocess
command=['/tmp/zorva-lineage-watch/fixture']
for _ in range(8):
    command=['/bin/sh','-c','"$@"; result=$?; exit "$result"','lineage-wrapper',*command]
result=subprocess.run(command,check=False,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
assert result.returncode != 0, 'untrusted fixture was not blocked'
PY
found=false
for _ in $(seq 1 30); do
    if "$cli" protect events --json | python3 -c '
import json,sys
events=json.load(sys.stdin)
for event in events:
    if event.get("target") != "/tmp/zorva-lineage-watch/fixture" or event.get("kind") != "execution_blocked": continue
    context=event.get("process") or {}
    chain=context.get("ancestors",[])+[context.get("process",{})]
    assert context.get("lineage_complete") is True, context
    assert len(chain) >= 9, len(chain)
    assert all(chain[i]["ppid"] == chain[i-1]["pid"] for i in range(1,len(chain))), chain
    assert all("cmdline" not in node for node in context.get("ancestors",[])), context
    print("Verified blocked execution with",len(chain)-1,"ordered ancestors")
    sys.exit(0)
sys.exit(1)
'; then found=true; break; fi
    sleep 1
done
[[ "$found" == true ]]
digest=$(sha256sum /tmp/zorva-lineage-watch/fixture | cut -d ' ' -f 1)
curl -fsS --unix-socket /run/zorva/zorva.sock -o /dev/null -H 'Content-Type: application/json' \
    --data-binary "{\"kind\":\"sha256\",\"value\":\"$digest\",\"action\":\"allow\"}" http://localhost/v1/protect/rules
/tmp/zorva-lineage-watch/fixture
echo 'PASS: Fedora fanotify blocked, recorded deep lineage, and allowed the hash exception.'
systemctl stop "$service"
GUEST
