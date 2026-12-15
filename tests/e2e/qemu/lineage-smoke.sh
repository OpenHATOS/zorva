#!/usr/bin/env bash
set -euo pipefail
if [[ "${ZORVA_LINEAGE_TIMED:-}" != 1 ]]; then
    export ZORVA_LINEAGE_TIMED=1
    exec timeout --signal=TERM --kill-after=15s 360s "$0" "$@"
fi
# Run one disposable Fedora guest with 1 vCPU and 1.5 GiB of RAM.
# Build debug binaries first, or set ZORVA_LINEAGE_AGENT_RPM to an agent RPM.
# Set ZORVA_LINEAGE_SELINUX=1 with an RPM to build and test the current policy.
# Set ZORVA_LINEAGE_DIAGNOSTICS=1 to expose SELinux dontaudit denials in the guest.
# Set ZORVA_LINEAGE_AGENT_OVERRIDE to test a replacement binary in the RPM guest.
# Set ZORVA_LINEAGE_FIM=1 to run the confined FIM check and exit before lineage.
# Set ZORVA_LINEAGE_WORK_DIR to an existing directory for disposable guest files.
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
work_base="${ZORVA_LINEAGE_WORK_DIR:-$root/target}"
[[ -d "$work_base" ]] || { echo 'Guest work directory does not exist' >&2; exit 1; }
work_base="$(realpath "$work_base")"
python3 "$root/tests/e2e/qemu/check-host-capacity.py" "$work_base"
base="$root/target/qemu-cache/Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2"
run_dir=$(mktemp -d "$work_base/lineage-vm-XXXXXX")
vm_pid=
watchdog_pid=
cleanup() {
    result=$?
    if [[ -n "$watchdog_pid" ]]; then kill "$watchdog_pid" 2>/dev/null || true; wait "$watchdog_pid" 2>/dev/null || true; fi
    if [[ -e "$run_dir/resource-stop" ]]; then result=1; fi
    if [[ -n "$vm_pid" ]]; then kill "$vm_pid" 2>/dev/null || true; wait "$vm_pid" 2>/dev/null || true; fi
    rm -f -- "$run_dir/id" "$run_dir/id.pub" "$run_dir/seed/user-data" "$run_dir/seed.iso" "$run_dir/guest.qcow2" "$run_dir/policy-source.tar"
    echo "Artifacts: $run_dir"
    exit "$result"
}
trap cleanup EXIT
test -r /dev/kvm && test -w /dev/kvm
test -f "$base"
printf 'Source: %s\n' "$(git -C "$root" rev-parse HEAD)"
if ! git -C "$root" diff --quiet HEAD -- client; then
    echo 'Warning: client source has uncommitted changes.'
fi
rpm_path="${ZORVA_LINEAGE_AGENT_RPM:-}"
selinux="${ZORVA_LINEAGE_SELINUX:-0}"
diagnostics="${ZORVA_LINEAGE_DIAGNOSTICS:-0}"
override="${ZORVA_LINEAGE_AGENT_OVERRIDE:-}"
fim_check="${ZORVA_LINEAGE_FIM:-0}"
[[ "$fim_check" == 0 || "$fim_check" == 1 ]] || { echo 'ZORVA_LINEAGE_FIM must be 0 or 1' >&2; exit 1; }
[[ "$fim_check" == 0 || "$diagnostics" == 1 ]] || { echo 'FIM check requires diagnostics mode' >&2; exit 1; }
[[ -z "$override" || "$diagnostics" == 1 ]] || { echo "Agent override requires diagnostics mode" >&2; exit 1; }
if [[ -n "$override" ]]; then test -f "$override"; override="$(realpath "$override")"; sha256sum "$override"; fi
[[ "$diagnostics" == 0 || "$diagnostics" == 1 ]] || { echo 'ZORVA_LINEAGE_DIAGNOSTICS must be 0 or 1' >&2; exit 1; }
[[ "$diagnostics" == 0 || "$selinux" == 1 ]] || { echo 'Diagnostics require SELinux mode' >&2; exit 1; }
[[ "$selinux" == 0 || "$selinux" == 1 ]] || { echo 'ZORVA_LINEAGE_SELINUX must be 0 or 1' >&2; exit 1; }
[[ "$selinux" == 0 || -n "$rpm_path" ]] || { echo 'SELinux mode requires an agent RPM' >&2; exit 1; }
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
(
    if ! python3 "$root/tests/e2e/qemu/watch-host-capacity.py" "$vm_pid" "$work_base" "$run_dir/resource-stop"; then
        # A monitor startup failure also stops the guest. The normal stop path
        # uses a pidfd; this fallback applies only while QEMU is our child.
        touch "$run_dir/resource-stop" || true
        if [[ "$(ps -o ppid= -p "$vm_pid" | tr -d ' ')" == "$$" ]]; then
            kill "$vm_pid" 2>/dev/null || true
        fi
    fi
) &
watchdog_pid=$!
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
    if [[ -n "$override" ]]; then
        scp -q "${ssh_opts[@]}" -P "$port" "$override" fedora@127.0.0.1:/tmp/zorvad-override
    fi
    scp -q "${ssh_opts[@]}" -P "$port" "$rpm_path" fedora@127.0.0.1:/tmp/zorva-lineage.rpm
    if [[ "$selinux" == 1 ]]; then
        tar -cf "$run_dir/policy-source.tar" -C "$root/client" deploy/selinux/mdm_serviced.te \
            deploy/selinux/mdm_serviced.fc deploy/selinux/mdm_serviced.if \
            deploy/rpm/zorva-agent-selinux.spec LICENSE-MIT LICENSE-APACHE
        sha256sum "$run_dir/policy-source.tar"
        scp -q "${ssh_opts[@]}" -P "$port" "$run_dir/policy-source.tar" fedora@127.0.0.1:/tmp/policy-source.tar
    fi
else
    scp -q "${ssh_opts[@]}" -P "$port" "$root/client/target/debug/zorvad" "$root/client/target/debug/zorva-cli" fedora@127.0.0.1:/tmp/
fi
ssh "${ssh_opts[@]}" -p "$port" fedora@127.0.0.1 "sudo bash -s -- $mode $selinux $diagnostics $([[ -n "$override" ]] && echo 1 || echo 0) $fim_check" <<'GUEST'
set -euo pipefail
trap 'journalctl -u zorvad -u auditd -n 80 --no-pager || true; if command -v ausearch >/dev/null; then ausearch -m AVC,USER_AVC -ts boot 2>/dev/null | grep -F mdm_serviced_t | tail -50 || true; auditctl -s || true; fi' ERR
install -d /run/zorva /var/lib/zorva /tmp/zorva-lineage-watch
if [[ "$1" == rpm ]]; then
  dnf5 -y --setopt=max_parallel_downloads=1 install /tmp/zorva-lineage.rpm
  if [[ "$2" == 1 ]]; then
    [[ "$(getenforce)" == Enforcing ]]
    dnf5 -y --setopt=max_parallel_downloads=1 install rpm-build make selinux-policy-devel policycoreutils-python-utils audit
    install -d /tmp/policy-source /tmp/policy-rpmbuild
    tar -xf /tmp/policy-source.tar -C /tmp/policy-source
    version=$(rpm -qp --qf '%{VERSION}' /tmp/zorva-lineage.rpm)
    rpmbuild -bb /tmp/policy-source/deploy/rpm/zorva-agent-selinux.spec \
      --define '_topdir /tmp/policy-rpmbuild' --define 'debug_package %{nil}' \
      --define "zorva_version $version" --define 'zorva_workspace /tmp/policy-source'
    mapfile -t policies < <(find /tmp/policy-rpmbuild/RPMS -name 'zorva-agent-selinux-*.rpm' -type f)
    [[ "${#policies[@]}" == 1 ]]
    sha256sum "${policies[0]}"
    dnf5 -y --setopt=max_parallel_downloads=1 install "${policies[0]}"
    systemctl start auditd
    if [[ "$3" == 1 ]]; then
      auditctl -r 200
      semodule -DB
      echo 'Guest SELinux dontaudit rules are disabled for diagnosis.'
    fi
  fi
  if [[ "$4" == 1 ]]; then
    install -m 0755 /tmp/zorvad-override /usr/bin/zorvad
    restorecon /usr/bin/zorvad
    echo 'Testing replacement agent binary in the installed RPM environment.'
    sha256sum /usr/bin/zorvad
  fi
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
  if [[ "$3" == 1 ]]; then
    echo 'Environment=RUST_LOG=info,zorva_protect::scanner::fanotify=debug' >> /etc/systemd/system/zorvad.service.d/lineage-test.conf
  fi
  if [[ "$5" == 1 ]]; then
    cat >> /etc/systemd/system/zorvad.service.d/lineage-test.conf <<'UNIT'
Environment=ZORVA_PROTECTION_FIM_PATHS=/etc/sudoers.d
Environment=ZORVA_PROTECTION_FIM_INTERVAL_SECS=2
UNIT
  fi
  systemctl daemon-reload
  systemctl start "$service"
  if [[ "$2" == 1 ]]; then
    [[ "$(getenforce)" == Enforcing ]]
    domain_ready=false
    for _ in $(seq 1 30); do
      service_pid=$(systemctl show --property=MainPID --value "$service")
      domain=$(tr -d '\000' 2>/dev/null < "/proc/$service_pid/attr/current" || true)
      if [[ "$domain" == *:mdm_serviced_t:* ]]; then domain_ready=true; break; fi
      if ! systemctl is-active --quiet "$service"; then break; fi
      sleep 1
    done
    if [[ "$domain_ready" != true ]]; then
      echo "error: agent did not enter mdm_serviced_t (PID $service_pid, context $domain)" >&2
      systemctl status "$service" --no-pager || true
      exit 1
    fi
    if semanage permissive -l | awk '{print $1}' | grep -qx mdm_serviced_t; then
      echo 'error: agent SELinux domain is permissive' >&2
      exit 1
    fi
    echo 'The packaged agent runs in the enforcing mdm_serviced_t domain.'
  fi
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
if [[ "$5" == 1 ]]; then
  baseline_ready=false
  for _ in $(seq 1 45); do
    if journalctl -u "$service" --no-pager | grep -q 'recorded the file integrity baseline'; then baseline_ready=true; break; fi
    sleep 1
  done
  [[ "$baseline_ready" == true ]] || { echo 'error: FIM baseline was not initialized' >&2; exit 1; }
  fim_fixture=/etc/sudoers.d/zorva-fim-fixture
  printf '# FIM guest fixture\n' > "$fim_fixture"
  for kind in Added Modified; do
    if [[ "$kind" == Modified ]]; then printf '# changed\n' >> "$fim_fixture"; fi
    observed=false
    for _ in $(seq 1 30); do
      if "$cli" protect events --json | python3 -c 'import json,sys; events=json.load(sys.stdin); sys.exit(not any(e.get("kind") == "integrity_changed" and e.get("target") == sys.argv[1] and sys.argv[2] in e.get("summary", "") for e in events))' "$fim_fixture" "$kind"; then observed=true; break; fi
      sleep 1
    done
    [[ "$observed" == true ]] || { echo "error: FIM $kind event not observed" >&2; exit 1; }
  done
  echo 'PASS: enforcing FIM baseline, added event, and modified event.'
  exit 0
fi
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
    result=0
    "$cli" protect events --json | python3 -c '
import json,sys
events=json.load(sys.stdin)
for event in events:
    if event.get("target") != "/tmp/zorva-lineage-watch/fixture" or event.get("kind") != "execution_blocked": continue
    context=event.get("process") or {}
    chain=context.get("ancestors",[])+[context.get("process",{})]
    if context.get("lineage_complete") is not True:
        parent = chain[0].get("ppid")
        print("Incomplete observed chain; oldest parent PID:", parent, file=sys.stderr)
        if isinstance(parent, int) and parent > 0:
            with open("/tmp/lineage-missing-parent", "w", encoding="ascii") as output:
                output.write(str(parent))
        sys.exit(2)
    assert len(chain) >= 9, len(chain)
    assert all(chain[i]["ppid"] == chain[i-1]["pid"] for i in range(1,len(chain))), chain
    assert all("cmdline" not in node for node in context.get("ancestors",[])), context
    print("Verified blocked execution with",len(chain)-1,"ordered ancestors")
    sys.exit(0)
sys.exit(1)
' || result=$?
    if [[ "$result" == 0 ]]; then found=true; break; fi
    if [[ "$result" == 2 ]]; then
      if [[ -f /tmp/lineage-missing-parent ]]; then
        parent=$(cat /tmp/lineage-missing-parent)
        ps -o pid=,ppid=,label=,comm= -p "$parent" || true
        ls -lZd "/proc/$parent" "/proc/$parent/comm" "/proc/$parent/stat" || true
        if [[ "$3" == 1 ]]; then
          echo 'Diagnostic read from the agent mount namespace:'
          nsenter -t "$service_pid" -m -- ls -l "/proc/$parent/comm" "/proc/$parent/stat" || true
          echo 'Agent credentials and process mount:'
          sed -n '/^\(Uid\|Gid\|Groups\|CapInh\|CapPrm\|CapEff\|CapBnd\|CapAmb\|NoNewPrivs\):/p' "/proc/$service_pid/status" || true
          awk '$5 == "/proc" {print}' "/proc/$service_pid/mountinfo" || true
          echo 'Agent thread credentials and SELinux contexts:'
          for task in /proc/"$service_pid"/task/[0-9]*; do
            [[ -d "$task" ]] || continue
            printf 'Thread %s\n' "${task##*/}"
            sed -n '/^\(Uid\|Gid\|CapEff\|NoNewPrivs\):/p' "$task/status" || true
            cat "$task/attr/current" 2>/dev/null || true
            printf '\n'
          done
          echo 'Agent and missing parent user namespaces:'
          readlink "/proc/$service_pid/ns/user" "/proc/$parent/ns/user" || true
          sed -n '/^\(Uid\|Gid\):/p' "/proc/$parent/status" || true
        fi
      fi
      break
    fi
    sleep 1
done
[[ "$found" == true ]]
digest=$(sha256sum /tmp/zorva-lineage-watch/fixture | cut -d ' ' -f 1)
curl -fsS --unix-socket /run/zorva/zorva.sock -o /dev/null -H 'Content-Type: application/json' \
    --data-binary "{\"kind\":\"sha256\",\"value\":\"$digest\",\"action\":\"allow\"}" http://localhost/v1/protect/rules
/tmp/zorva-lineage-watch/fixture
if [[ "$2" == 1 ]]; then
  ausearch -m AVC,USER_AVC -ts boot > /tmp/lineage-avc.log 2>/dev/null || true
  if grep -q ':mdm_serviced_t:' /tmp/lineage-avc.log; then
    cat /tmp/lineage-avc.log >&2
    echo 'error: agent SELinux denials occurred during the test' >&2
    exit 1
  fi
  echo 'No agent SELinux denials were recorded.'
fi
echo 'PASS: Fedora fanotify blocked, recorded deep lineage, and allowed the hash exception.'
systemctl stop "$service"
GUEST
