#!/usr/bin/env bash
# Exercise per-user Flatpak reporting and privacy in one Fedora guest.
# Build the Fedora agent RPM first, or set ZORVA_AGENT_RPM. Override FEDORA_BASE_IMAGE if needed.
# Set ZORVA_USER_FLATPAK_REAL=1 to install local Flatpak fixtures for both users.
set -euo pipefail
if [[ "${ZORVA_USER_FLATPAK_TIMED:-}" != 1 ]]; then
    export ZORVA_USER_FLATPAK_TIMED=1
    exec timeout --signal=TERM --kill-after=15s 600s "$0" "$@"
fi
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)
work_base=${ZORVA_USER_FLATPAK_WORK_DIR:-$root/target}
[[ -d "$work_base" ]] || { echo 'Guest work directory does not exist' >&2; exit 1; }
work_base=$(realpath "$work_base")
python3 "$root/tests/e2e/qemu/check-host-capacity.py" "$work_base"
work=$(mktemp -d "$work_base/zorva-user-flatpak-vm.XXXXXX")
pid=''
watchdog_pid=''
cleanup() {
    result=$?
    if [[ -n "$watchdog_pid" ]]; then kill "$watchdog_pid" 2>/dev/null || true; wait "$watchdog_pid" 2>/dev/null || true; fi
    if [[ -e "$work/resource-stop" ]]; then result=1; fi
    if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
    if (( result != 0 )); then tail -30 "$work/console.log" 2>/dev/null || true; fi
    rm -rf "$work"
    exit "$result"
}
trap cleanup EXIT
base=${FEDORA_BASE_IMAGE:-$root/target/qemu-cache/Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2}
rpm=${ZORVA_AGENT_RPM:-$root/target/rpm/zorva-agent.rpm}
real=${ZORVA_USER_FLATPAK_REAL:-0}
[[ "$real" == 0 || "$real" == 1 ]] || { echo 'ZORVA_USER_FLATPAK_REAL must be 0 or 1' >&2; exit 1; }
[[ -f "$base" ]] || { echo "Fedora base image not found: $base" >&2; exit 1; }
[[ -f "$rpm" ]] || { echo "Agent RPM not found: $rpm" >&2; exit 1; }
[[ -r /dev/kvm && -w /dev/kvm ]] || { echo 'KVM access is required for this resource-limited test' >&2; exit 1; }
port=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')
ssh-keygen -t ed25519 -N '' -f "$work/id" -q
mkdir "$work/seed"
printf 'instance-id: zorva-user-flatpak-single\nlocal-hostname: zorva-user-flatpak-test\n' > "$work/seed/meta-data"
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
(
    if ! python3 "$root/tests/e2e/qemu/watch-host-capacity.py" "$pid" "$work_base" "$work/resource-stop"; then
        touch "$work/resource-stop" || true
        if [[ "$(ps -o ppid= -p "$pid" | tr -d ' ')" == "$$" ]]; then
            kill "$pid" 2>/dev/null || true
        fi
    fi
) &
watchdog_pid=$!
opts=(-i "$work/id" -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=2)
ready=0
for _ in $(seq 1 120); do
    if ssh "${opts[@]}" -p "$port" fedora@127.0.0.1 true 2>/dev/null; then ready=1; break; fi
    kill -0 "$pid" 2>/dev/null || { echo 'VM exited before SSH became ready'; exit 1; }
    sleep 1
done
(( ready == 1 )) || { echo 'VM SSH did not become ready'; exit 1; }
echo 'Single Fedora 45 VM ready (1 vCPU, 1280 MiB)'
scp "${opts[@]}" -P "$port" "$rpm" fedora@127.0.0.1:/tmp/zorva-agent.rpm
ssh "${opts[@]}" -p "$port" fedora@127.0.0.1 "bash -s -- $real" <<'GUEST'
set -euo pipefail
real=$1
cat /etc/fedora-release
# The locally built test RPM is unsigned and the cloud image lacks GUI dependencies.
sudo rpm -Uvh --nosignature --nodeps /tmp/zorva-agent.rpm
sudo useradd -m zorvatest
if [[ "$real" == 1 ]]; then
    sudo dnf -y --setopt=max_parallel_downloads=1 --setopt=install_weak_deps=False install flatpak
    mkdir -p /tmp/zorva-flatpak-repo-build
    for user in fedora zorvatest; do
        id=$(id -u "$user")
        app="org.example.User$id"
        runtime="org.example.Runtime$id"
        appdir="/tmp/zorva-flatpak-repo-build/$app"
        runtimedir="/tmp/zorva-flatpak-repo-build/$runtime"
        mkdir -p "$appdir/files/bin" "$appdir/files/share/app-info/xmls" "$runtimedir/files" "$runtimedir/usr/bin"
        printf '[Application]\nname=%s\nruntime=%s/x86_64/stable\nsdk=org.example.Sdk/x86_64/stable\ncommand=fixture\n' "$app" "$runtime" > "$appdir/metadata"
        printf '#!/bin/sh\nexit 0\n' > "$appdir/files/bin/fixture"
        chmod +x "$appdir/files/bin/fixture"
        printf '<components version="0.9" origin="zorva-fixture"><component type="desktop-application"><id>%s</id><name>Fixture</name><summary>Local fixture</summary><bundle type="flatpak">app/%s/x86_64/stable</bundle><releases><release version="1.0" date="2026-01-01"/></releases></component></components>\n' "$app" "$app" | gzip -c > "$appdir/files/share/app-info/xmls/$app.xml.gz"
        flatpak build-finish --command=fixture "$appdir" >/dev/null
        flatpak build-export /tmp/zorva-flatpak-repo "$appdir" stable >/dev/null
        printf '[Runtime]\nname=%s\nruntime=%s/x86_64/stable\nsdk=org.example.Sdk/x86_64/stable\n' "$runtime" "$runtime" > "$runtimedir/metadata"
        printf '#!/bin/sh\nexit 0\n' > "$runtimedir/usr/bin/fixture"
        chmod +x "$runtimedir/usr/bin/fixture"
        flatpak build-finish --no-exports "$runtimedir" >/dev/null
        flatpak build-export --runtime /tmp/zorva-flatpak-repo "$runtimedir" stable >/dev/null
    done
    flatpak build-update-repo /tmp/zorva-flatpak-repo >/dev/null
    for user in fedora zorvatest; do
        id=$(id -u "$user")
        (cd /tmp && sudo -u "$user" flatpak --user remote-add --no-gpg-verify fixture file:///tmp/zorva-flatpak-repo)
        (cd /tmp && sudo -u "$user" flatpak --user install --noninteractive --no-deps --no-related fixture "org.example.User$id" stable)
        (cd /tmp && sudo -u "$user" flatpak --user install --runtime --noninteractive --no-deps --no-related fixture "org.example.Runtime$id" stable)
        (cd /tmp && sudo -u "$user" flatpak --user update --appstream fixture)
    done
else
sudo mkdir -p /tmp/zorva-flatpak-mock
sudo tee /tmp/zorva-flatpak-mock/flatpak >/dev/null <<'MOCK'
#!/bin/sh
case "$1:$2:$3" in
 list:--user:--app)
   uid=$(id -u)
   printf 'org.example.User%s\tApp\t1.0\tstable\tremote\tuser\t\n' "$uid" ;;
 list:--user:--runtime)
   test "$4" = --all || exit 8
   uid=$(id -u)
   printf 'org.example.Runtime%s\tRuntime\t1.0\tstable\tremote\tuser\n' "$uid" ;;
 *) exit 0 ;;
esac
MOCK
sudo chmod 755 /tmp/zorva-flatpak-mock/flatpak
fi
sudo mkdir -p /etc/zorva /var/lib/zorva
printf 'MDM_COLLECT_PACKAGES=false\nMDM_RECONCILE_INTERVAL_SECS=0\nMDM_SYNC_INTERVAL_SECS=0\n' | sudo tee /etc/zorva/agent.env >/dev/null
sudo systemctl daemon-reload
if ! sudo systemctl start zorvad.service; then
    sudo journalctl -u zorvad.service -n 40 --no-pager
    exit 1
fi
for _ in $(seq 1 90); do
    if curl -fsS --unix-socket /run/zorva/zorva.sock http://localhost/v1/health >/dev/null 2>&1; then break; fi
    sudo systemctl is-active --quiet zorvad.service || { sudo journalctl -u zorvad.service -n 30 --no-pager; exit 1; }
    sleep 1
done
curl -fsS --unix-socket /run/zorva/zorva.sock http://localhost/v1/health >/dev/null
protect_home=$(systemctl show zorvad.service -p ProtectHome --value)
printf 'Agent ProtectHome setting: %s\n' "$protect_home"
[[ "$protect_home" == yes ]]
# Start the packaged user unit through the actual user manager with a mock Flatpak CLI.
uid=$(id -u fedora)
sudo loginctl enable-linger fedora
for _ in $(seq 1 60); do
    if sudo -u fedora env XDG_RUNTIME_DIR="/run/user/$uid" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" systemctl --user show-environment >/dev/null 2>&1; then break; fi
    sleep 1
done
if [[ "$real" == 0 ]]; then
    mkdir -p "$HOME/.config/systemd/user/zorva-user-flatpak.service.d"
    printf '[Service]\nEnvironment=PATH=/tmp/zorva-flatpak-mock:/usr/bin\n' > "$HOME/.config/systemd/user/zorva-user-flatpak.service.d/test.conf"
fi
export XDG_RUNTIME_DIR="/run/user/$uid" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus"
systemctl --user daemon-reload
# This session began before RPM installation, so start its timer after reload.
systemctl --user start zorva-user-flatpak.timer
printf 'Starting packaged user-session collector\n'
systemctl --user start zorva-user-flatpak.service
# A user manager started after installation must activate the vendor timer itself.
second=$(id -u zorvatest)
sudo loginctl enable-linger zorvatest
for _ in $(seq 1 60); do
    if sudo -u zorvatest env XDG_RUNTIME_DIR="/run/user/$second" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$second/bus" systemctl --user is-active --quiet zorva-user-flatpak.timer 2>/dev/null; then break; fi
    sleep 1
done
sudo -u zorvatest env XDG_RUNTIME_DIR="/run/user/$second" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$second/bus" systemctl --user is-active zorva-user-flatpak.timer
if [[ "$real" == 1 ]]; then
    (cd /tmp && sudo -u zorvatest /usr/bin/zorvad --report-user-flatpaks)
else
    (cd /tmp && sudo -u zorvatest env PATH=/tmp/zorva-flatpak-mock:/usr/bin /usr/bin/zorvad --report-user-flatpaks)
fi
# Each user sees only its own submission; root sees both.
curl -fsS --unix-socket /run/zorva/zorva.sock http://localhost/v1/flatpaks > /tmp/fedora-flatpaks.json
sudo -u zorvatest curl -fsS --unix-socket /run/zorva/zorva.sock http://localhost/v1/flatpaks > /tmp/second-flatpaks.json
sudo curl -fsS --unix-socket /run/zorva/zorva.sock http://localhost/v1/flatpaks > /tmp/root-flatpaks.json
python3 - "$uid" "$second" <<'PY'
import json, sys
first, second = map(int, sys.argv[1:])
a = json.load(open('/tmp/fedora-flatpaks.json'))['user_inventories']
b = json.load(open('/tmp/second-flatpaks.json'))['user_inventories']
c = json.load(open('/tmp/root-flatpaks.json'))['user_inventories']
assert [x['uid'] for x in a] == [first]
assert [x['uid'] for x in b] == [second]
assert sorted(x['uid'] for x in c) == sorted([first, second])
assert a[0]['apps'][0]['app_id'] == f'org.example.User{first}'
assert b[0]['apps'][0]['app_id'] == f'org.example.User{second}'
assert a[0]['apps'][0]['version'] == '1.0'
assert b[0]['apps'][0]['version'] == '1.0'
assert a[0]['runtimes'][0]['runtime_id'] == f'org.example.Runtime{first}'
assert b[0]['runtimes'][0]['runtime_id'] == f'org.example.Runtime{second}'
PY
printf 'PASS: packaged user service reports app and runtime data without exposing another user\n'
# The agent matches only the caller's user inventory against a local OSV cache.
sudo python3 - "$uid" "$second" <<'PY'
import json, sys
ids = sys.argv[1:]
advisories = [{'id': f'CVE-2026-{12340+i}', 'affected': [{'package': {'name': f'org.example.User{uid}', 'ecosystem': 'Flatpak'}, 'versions': ['1.0'], 'ranges': [{'type': 'ECOSYSTEM', 'events': [{'introduced': '0'}, {'fixed': '2.0'}]}]}]} for i, uid in enumerate(ids)]
with open('/var/lib/zorva/osv.json', 'w') as f: json.dump(advisories, f)
PY
curl -fsS --unix-socket /run/zorva/zorva.sock http://localhost/v1/vulnerabilities > /tmp/fedora-vulns.json
sudo -u zorvatest curl -fsS --unix-socket /run/zorva/zorva.sock http://localhost/v1/vulnerabilities > /tmp/second-vulns.json
python3 - "$uid" "$second" <<'PY'
import json, sys
first, second = sys.argv[1:]
a = json.load(open('/tmp/fedora-vulns.json'))
b = json.load(open('/tmp/second-vulns.json'))
assert [x['package'] for x in a['findings']] == [f'org.example.User{first}']
assert [x['package'] for x in b['findings']] == [f'org.example.User{second}']
assert [x['uid'] for x in a['user_flatpak_coverage']] == [int(first)]
assert [x['uid'] for x in b['user_flatpak_coverage']] == [int(second)]
assert f'CVE-2026-12340:org.example.User{first}' in a['unsupported_range_advisories']
assert f'CVE-2026-12341:org.example.User{second}' in b['unsupported_range_advisories']
PY
printf 'PASS: OSV matches remain scoped to the socket user\n'
GUEST
