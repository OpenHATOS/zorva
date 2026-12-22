#!/usr/bin/env bash
# Isolated two-VM QEMU/KVM functional test harness for OpenHATOS MDM (Fedora 45).
#
# Host protection guarantees:
# - Never runs sudo, never installs host packages, never modifies host systemd/network.
# - Uses read-only cached Fedora 45 Cloud Base image + disposable CoW qcow2 overlays.
# - Server VM (PostgreSQL + mdm-api + synthetic DNF repo + Nuxt static UI) and
#   Client VM (Fedora 45 + zorvad + zorva-cli) talk over a private QEMU socket LAN.
set -euo pipefail
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}"
trap 'printf "error: Fedora VM harness failed at line %s (exit %s)\n" "$LINENO" "$?" >&2' ERR

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
CACHE_DIR="${QEMU_CACHE_DIR:-$ROOT_DIR/target/qemu-cache}"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/target}"
mkdir -p "$ROOT_DIR/target"
python3 "$ROOT_DIR/tests/e2e/qemu/check-host-capacity.py" "$ROOT_DIR/target" 8

SERVER_SSH_PORT="${E2E_SERVER_SSH_PORT:-22221}"
CLIENT_SSH_PORT="${E2E_CLIENT_SSH_PORT:-22222}"
SERVER_API_PORT="${E2E_SERVER_API_PORT:-18080}"
SERVER_WEB_PORT="${E2E_SERVER_WEB_PORT:-13000}"
VLAN_PORT="${E2E_VLAN_PORT:-24420}"
ENROLL_TOKEN="e2e-secret-token"
SELINUX_AUDIT="${ZORVA_TEST_SELINUX_AUDIT:-0}"
SELINUX_ENFORCING="${ZORVA_TEST_SELINUX_ENFORCING:-0}"
POLICY_RPM="${ZORVA_TEST_POLICY_RPM:-}"
POLICY_UPGRADE_RPM="${ZORVA_TEST_POLICY_UPGRADE_RPM:-}"
if [[ -n "$POLICY_RPM$POLICY_UPGRADE_RPM" ]]; then
    [[ "$SELINUX_ENFORCING" == 1 && -f "$POLICY_RPM" && -f "$POLICY_UPGRADE_RPM" ]] || {
        echo "error: the packaged policy test needs enforcing mode and both policy RPMs" >&2
        exit 2
    }
fi
if [[ "$SELINUX_ENFORCING" == 1 ]]; then
    SELINUX_AUDIT=1
fi
DIAGNOSTIC_TIMEOUT="${E2E_DIAGNOSTIC_TIMEOUT:-60s}"
VM_MEMORY_MIB="${E2E_VM_MEMORY_MIB:-2048}"
VM_CPUS="${E2E_VM_CPUS:-2}"
if [[ ! "$VM_MEMORY_MIB" =~ ^[0-9]{1,4}$ || ! "$VM_CPUS" =~ ^[0-9]{1,2}$ ]] ||
   (( 10#$VM_MEMORY_MIB < 1024 || 10#$VM_MEMORY_MIB > 4096 || 10#$VM_CPUS < 1 || 10#$VM_CPUS > 4 )); then
    echo "error: E2E_VM_MEMORY_MIB must be 1024–4096 and E2E_VM_CPUS must be 1–4" >&2
    exit 2
fi
VM_MEMORY_MIB=$((10#$VM_MEMORY_MIB))
VM_CPUS=$((10#$VM_CPUS))
RUN_DIR="$(mktemp -d "$ROOT_DIR/target/qemu-e2e-XXXXXX")"

RELEASE_STAGE=""
SERVER_PID=""
CLIENT_PID=""
SERVER_WATCHDOG_PID=""
CLIENT_WATCHDOG_PID=""

cleanup() {
    local result=$?
    set +e
    if [[ -e "$RUN_DIR/resource-stop" ]]; then result=1; fi
    if [[ "$result" != 0 && ! -e "$RUN_DIR/resource-stop" && -n "$CLIENT_PID" && -v SSH_OPTS ]]; then
        timeout --verbose "$DIAGNOSTIC_TIMEOUT" ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 bash -s \
            > "$RUN_DIR/client-failure.log" 2>&1 <<'REMOTE_FAILURE'
echo "==> Agent service state"
systemctl show zorvad.service -p ActiveState -p SubState -p Result -p MainPID -p NRestarts
echo "==> Local IPC socket"
sudo stat /run/zorva/zorva.sock
sudo ss -xlpn | grep -F /run/zorva/zorva.sock
echo "==> Agent journal"
sudo journalctl -u zorvad.service -b --no-pager -n 160
REMOTE_FAILURE
    fi
    if [[ "$result" != 0 && ! -e "$RUN_DIR/resource-stop" && -n "$SERVER_PID" && -v SSH_OPTS ]]; then
        timeout --verbose "$DIAGNOSTIC_TIMEOUT" ssh "${SSH_OPTS[@]}" -p "$SERVER_SSH_PORT" fedora@127.0.0.1 bash -s \
            > "$RUN_DIR/server-failure.log" 2>&1 <<'REMOTE_SERVER_FAILURE'
echo "==> Server service state"
systemctl show mdm-api.service postgresql.service -p Id -p ActiveState -p SubState -p Result -p MainPID -p NRestarts
echo "==> Management listener"
sudo ss -ltnp 'sport = :8080'
echo "==> Server journal"
sudo journalctl -u mdm-api.service -u postgresql.service -b --no-pager -n 160
echo "==> Kernel stalls"
sudo journalctl -k -b --no-pager -n 30 --grep 'watchdog|blocked for|audit_lost|Out of memory'
REMOTE_SERVER_FAILURE
    fi
    if [[ "$SELINUX_AUDIT" == 1 && ! -e "$RUN_DIR/resource-stop" && -n "$CLIENT_PID" ]]; then
        timeout --verbose "$DIAGNOSTIC_TIMEOUT" ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 bash -s \
            > "$RUN_DIR/selinux-avc.log" 2> "$RUN_DIR/selinux-audit-errors.log" <<'REMOTE_AUDIT'
sudo ausearch --input-logs -m AVC,USER_AVC |
    awk 'BEGIN { RS = "----\n" } /:mdm_serviced_t:/ { printf "----\n%s", $0 }'
REMOTE_AUDIT
    fi
    if [[ -n "$CLIENT_WATCHDOG_PID" ]]; then kill "$CLIENT_WATCHDOG_PID" 2>/dev/null || true; fi
    if [[ -n "$SERVER_WATCHDOG_PID" ]]; then kill "$SERVER_WATCHDOG_PID" 2>/dev/null || true; fi
    if [[ -n "$CLIENT_PID" ]]; then kill "$CLIENT_PID" 2>/dev/null || true; fi
    if [[ -n "$SERVER_PID" ]]; then kill "$SERVER_PID" 2>/dev/null || true; fi
    wait "$CLIENT_PID" "$SERVER_PID" 2>/dev/null || true
    wait "$CLIENT_WATCHDOG_PID" "$SERVER_WATCHDOG_PID" 2>/dev/null || true
    if [[ -n "$RELEASE_STAGE" ]]; then rm -rf -- "$RELEASE_STAGE"; fi
    if [[ "${KEEP_E2E_ARTIFACTS:-0}" != "1" ]]; then
        rm -rf "$RUN_DIR"
    else
        echo "Keeping E2E artifacts in $RUN_DIR"
    fi
    trap - EXIT INT TERM
    exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

require_bin() {
    command -v "$1" >/dev/null 2>&1 || { echo "error: required tool '$1' not found" >&2; exit 1; }
}

watch_guest() {
    local pid="$1"
    if ! python3 "$ROOT_DIR/tests/e2e/qemu/watch-host-capacity.py" "$pid" "$ROOT_DIR/target" "$RUN_DIR/resource-stop" "$$"; then
        touch "$RUN_DIR/resource-stop" || true
        # If pidfds are unavailable, only signal a process that is still our child.
        if [[ "$(ps -o ppid= -p "$pid" | tr -d ' ')" == "$$" ]]; then
            kill "$pid" 2>/dev/null || true
        fi
    fi
}

require_bin qemu-system-x86_64
require_bin qemu-img
require_bin ssh
require_bin scp
require_bin ssh-keygen
require_bin curl
require_bin openssl
require_bin jq
if [[ -n "${ZORVA_TESTED_RPM_DIR:-}" &&
      ( -e "$ZORVA_TESTED_RPM_DIR" || -L "$ZORVA_TESTED_RPM_DIR" ) ]]; then
    echo "error: release output already exists: $ZORVA_TESTED_RPM_DIR" >&2
    exit 1
fi

RELEASE_SOURCE=""
read_release_source() {
    local status
    if ! status="$(git -C "$ROOT_DIR" status --porcelain --untracked-files=normal -- \
        client server scripts tests justfile rust-toolchain.toml)"; then
        echo "error: could not verify the release build and test inputs" >&2
        return 1
    fi
    if [[ -n "$status" ]]; then
        echo "error: commit changes to release build and test inputs before exporting RPMs" >&2
        return 1
    fi
    git -C "$ROOT_DIR" rev-parse --verify HEAD
}
if [[ -n "${ZORVA_TESTED_RPM_DIR:-}" ]]; then
    if [[ "${ZORVA_TEST_RELAY:-0}" != 1 || "${SKIP_CARGO_BUILD:-0}" == 1 ||
          -n "${ZORVA_TEST_RPM_DIR:-}${ZORVA_CONSOLE_BUILD_DIR:-}$POLICY_RPM" ||
          ( "$SELINUX_AUDIT" == 1 && "$SELINUX_ENFORCING" != 1 ) ]]; then
        echo "error: release export requires a source build and the relay test outside permissive audit mode" >&2
        exit 1
    fi
    RELEASE_SOURCE="$(read_release_source)"
fi

if command -v xorriso >/dev/null 2>&1; then
    ISO_TOOL="xorriso"
elif command -v genisoimage >/dev/null 2>&1; then
    ISO_TOOL="genisoimage"
else
    echo "error: need xorriso or genisoimage to build cloud-init seed ISOs" >&2
    exit 1
fi

make_seed_iso() {
    local src_dir="$1"
    local out_iso="$2"
    if [[ "$ISO_TOOL" == "xorriso" ]]; then
        xorriso -as mkisofs -output "$out_iso" -volid cidata -joliet -rock "$src_dir" >/dev/null 2>&1
    else
        genisoimage -output "$out_iso" -volid cidata -joliet -rock "$src_dir" >/dev/null 2>&1
    fi
}

resolve_fedora45_image() {
    if [[ -n "${FEDORA_BASE_IMAGE:-}" ]]; then
        [[ -f "$FEDORA_BASE_IMAGE" ]] || { echo "error: FEDORA_BASE_IMAGE not found: $FEDORA_BASE_IMAGE" >&2; exit 1; }
        echo "$FEDORA_BASE_IMAGE"
        return
    fi

    mkdir -p "$CACHE_DIR"
    local existing
    existing="$(find "$CACHE_DIR" -maxdepth 1 -name 'Fedora-Cloud-Base-Generic-45*.x86_64.qcow2' | head -n 1 || true)"
    if [[ -n "$existing" ]]; then
        echo "$existing"
        return
    fi

    local base_url="${FEDORA_45_CLOUD_BASE_URL:-https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/x86_64/images/}"
    echo "Discovering Fedora 45 Cloud Base image at $base_url ..." >&2
    local filename
    filename="$(curl -fsSL "$base_url" | grep -oE 'Fedora-Cloud-Base-Generic-45-[0-9.]+\.x86_64\.qcow2' | head -n 1 || true)"

    if [[ -z "$filename" ]]; then
        # Fallback to development/rawhide or Fedora 45 test compose if not yet in releases/45
        base_url="https://dl.fedoraproject.org/pub/fedora/linux/development/45/Cloud/x86_64/images/"
        echo "Falling back to $base_url ..." >&2
        filename="$(curl -fsSL "$base_url" | grep -oE 'Fedora-Cloud-Base-Generic-45-[0-9.]+\.x86_64\.qcow2' | head -n 1 || true)"
    fi

    if [[ -z "$filename" ]]; then
        echo "error: could not locate Fedora 45 Cloud Base qcow2 image. Set FEDORA_BASE_IMAGE=/path/to/image.qcow2." >&2
        exit 1
    fi

    local target="$CACHE_DIR/$filename"
    echo "Downloading $filename to $target ..." >&2
    curl -fL --progress-bar "${base_url}${filename}" -o "${target}.part"
    mv "${target}.part" "$target"
    echo "$target"
}

rpm_dir="$RUN_DIR/rpm"
if [[ -n "${ZORVA_TEST_RPM_DIR:-}" ]]; then
    echo "==> [1/6] Using existing Fedora RPMs from $ZORVA_TEST_RPM_DIR"
    rpm_dir="$(cd -- "$ZORVA_TEST_RPM_DIR" && pwd)"
else
    require_bin rpmbuild
    if [[ "${SKIP_CARGO_BUILD:-0}" != "1" ]]; then
        echo "==> [1/6] Building Zorva server, relay, agent, CLI and desktop app"
        cargo build --release --locked --target-dir "$TARGET_DIR" \
            --manifest-path "$ROOT_DIR/server/Cargo.toml" -p zorva-server -p zorva-relay
        cargo build --release --locked --target-dir "$TARGET_DIR" \
            --manifest-path "$ROOT_DIR/client/Cargo.toml" -p zorva-agent -p zorva-cli -p zorva
    else
        echo "==> [1/6] Using prebuilt Zorva release binaries"
    fi

    echo "  Packaging the Fedora agent and server RPMs"
    for package in agent server; do
        bash "$ROOT_DIR/scripts/package-fedora-rpm.sh" "$package" "$TARGET_DIR/release" "$RUN_DIR/rpm"
    done
    if [[ -n "$RELEASE_SOURCE" && "$SELINUX_ENFORCING" == 1 ]]; then
        bash "$ROOT_DIR/scripts/package-fedora-rpm.sh" agent-selinux "$TARGET_DIR/release" "$rpm_dir"
        mapfile -d '' -t BUILT_POLICIES < <(find "$rpm_dir" -name 'zorva-agent-selinux-*.rpm' -type f -print0)
        [[ "${#BUILT_POLICIES[@]}" == 1 ]]
        POLICY_RPM="${BUILT_POLICIES[0]}"
    fi
fi
mapfile -d '' -t AGENT_RPMS < <(find "$rpm_dir" -name 'zorva-agent-*.rpm' ! -name 'zorva-agent-selinux-*' -type f -print0)
mapfile -d '' -t SERVER_RPMS < <(find "$rpm_dir" -name 'zorva-server-*.rpm' -type f -print0)
if [[ "${#AGENT_RPMS[@]}" != 1 || "${#SERVER_RPMS[@]}" != 1 ]]; then
    echo "error: expected exactly one Zorva agent RPM and one Zorva server RPM" >&2
    exit 1
fi

AGENT_RPM="${AGENT_RPMS[0]}"
SERVER_RPM="${SERVER_RPMS[0]}"
if [[ -n "${ZORVA_TEST_RPM_DIR:-}" ]]; then
    # Snapshot the inputs before provisioning so testing and export use the same files.
    mkdir "$RUN_DIR/rpm"
    cp -- "$AGENT_RPM" "$SERVER_RPM" "$RUN_DIR/rpm/"
    AGENT_RPM="$RUN_DIR/rpm/${AGENT_RPM##*/}"
    SERVER_RPM="$RUN_DIR/rpm/${SERVER_RPM##*/}"
fi

BASE_IMG="$(resolve_fedora45_image)"
echo "==> [2/6] Preparing ephemeral CoW overlays and cloud-init ISOs from $BASE_IMG"

ssh-keygen -t ed25519 -N "" -f "$RUN_DIR/id_ed25519" -q
PUB_KEY="$(cat "$RUN_DIR/id_ed25519.pub")"

qemu-img create -f qcow2 -b "$BASE_IMG" -F qcow2 "$RUN_DIR/server.qcow2" 12G >/dev/null
qemu-img create -f qcow2 -b "$BASE_IMG" -F qcow2 "$RUN_DIR/client.qcow2" 12G >/dev/null

# Server VM cloud-init
mkdir -p "$RUN_DIR/server-seed"
cat > "$RUN_DIR/server-seed/meta-data" <<'EOF'
instance-id: mdm-server-vm
local-hostname: mdm-server-vm
EOF
cat > "$RUN_DIR/server-seed/user-data" <<EOF
#cloud-config
users:
  - name: fedora
    sudo: ALL=(ALL) NOPASSWD:ALL
    groups: wheel
    shell: /bin/bash
    ssh_authorized_keys:
      - ${PUB_KEY}
ssh_pwauth: false
EOF
cat > "$RUN_DIR/server-seed/network-config" <<'EOF'
version: 2
ethernets:
  nat0:
    match:
      macaddress: "52:54:00:42:00:01"
    dhcp4: true
  lan0:
    match:
      macaddress: "52:54:00:42:00:10"
    addresses:
      - 10.42.0.10/24
      - 10.42.0.11/24
EOF
make_seed_iso "$RUN_DIR/server-seed" "$RUN_DIR/server-seed.iso"

# Client VM cloud-init
mkdir -p "$RUN_DIR/client-seed"
cat > "$RUN_DIR/client-seed/meta-data" <<'EOF'
instance-id: fedora45-client-vm
local-hostname: fedora45-client-vm
EOF
cat > "$RUN_DIR/client-seed/user-data" <<EOF
#cloud-config
users:
  - name: fedora
    sudo: ALL=(ALL) NOPASSWD:ALL
    groups: wheel
    shell: /bin/bash
    ssh_authorized_keys:
      - ${PUB_KEY}
ssh_pwauth: false
EOF
cat > "$RUN_DIR/client-seed/network-config" <<'EOF'
version: 2
ethernets:
  nat0:
    match:
      macaddress: "52:54:00:42:00:02"
    dhcp4: true
  lan0:
    match:
      macaddress: "52:54:00:42:00:20"
    addresses:
      - 10.42.0.20/24
EOF
make_seed_iso "$RUN_DIR/client-seed" "$RUN_DIR/client-seed.iso"

KVM_FLAGS=()
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    KVM_FLAGS=(-enable-kvm -cpu host)
else
    KVM_FLAGS=(-cpu max)
fi

echo "==> [3/6] Booting two VMs (${VM_MEMORY_MIB} MiB and ${VM_CPUS} vCPU each)"
python3 "$ROOT_DIR/tests/e2e/qemu/check-host-capacity.py" "$ROOT_DIR/target" 8
qemu-system-x86_64 \
    "${KVM_FLAGS[@]}" \
    -m "$VM_MEMORY_MIB" -smp "$VM_CPUS" \
    -nographic -serial "file:$RUN_DIR/server-console.log" -monitor none \
    -drive "file=$RUN_DIR/server.qcow2,if=virtio,format=qcow2" \
    -drive "file=$RUN_DIR/server-seed.iso,media=cdrom,readonly=on" \
    -netdev "user,id=nat0,hostfwd=tcp:127.0.0.1:${SERVER_SSH_PORT}-:22,hostfwd=tcp:127.0.0.1:${SERVER_API_PORT}-:8080,hostfwd=tcp:127.0.0.1:${SERVER_WEB_PORT}-:3000" \
    -device "virtio-net-pci,netdev=nat0,mac=52:54:00:42:00:01" \
    -netdev "socket,id=lan0,listen=127.0.0.1:${VLAN_PORT}" \
    -device "virtio-net-pci,netdev=lan0,mac=52:54:00:42:00:10" &
SERVER_PID=$!
watch_guest "$SERVER_PID" &
SERVER_WATCHDOG_PID=$!

sleep 2

qemu-system-x86_64 \
    "${KVM_FLAGS[@]}" \
    -m "$VM_MEMORY_MIB" -smp "$VM_CPUS" \
    -nographic -serial "file:$RUN_DIR/client-console.log" -monitor none \
    -qmp "unix:$RUN_DIR/client-qmp,server,nowait" \
    -device "qemu-xhci,id=xhci" \
    -drive "file=$RUN_DIR/client.qcow2,if=virtio,format=qcow2" \
    -drive "file=$RUN_DIR/client-seed.iso,media=cdrom,readonly=on" \
    -netdev "user,id=nat0,hostfwd=tcp:127.0.0.1:${CLIENT_SSH_PORT}-:22" \
    -device "virtio-net-pci,netdev=nat0,mac=52:54:00:42:00:02" \
    -netdev "socket,id=lan0,connect=127.0.0.1:${VLAN_PORT}" \
    -device "virtio-net-pci,netdev=lan0,mac=52:54:00:42:00:20" &
CLIENT_PID=$!
watch_guest "$CLIENT_PID" &
CLIENT_WATCHDOG_PID=$!

SSH_OPTS=(
    -i "$RUN_DIR/id_ed25519" -o BatchMode=yes -o IdentitiesOnly=yes
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR
    -o ControlMaster=auto -o "ControlPath=$RUN_DIR/ssh-%p" -o ControlPersist=60
)

wait_for_ssh() {
    local name="$1"
    local port="$2"
    echo "Waiting for SSH on $name (127.0.0.1:$port)..."
    for _ in $(seq 1 "${E2E_SSH_ATTEMPTS:-90}"); do
        if ssh "${SSH_OPTS[@]}" -p "$port" fedora@127.0.0.1 "true" 2>/dev/null; then
            echo "  $name SSH is ready."
            return 0
        fi
        sleep 2
    done
    echo "error: timed out waiting for SSH on $name" >&2
    return 1
}

wait_for_ssh "mdm-server-vm" "$SERVER_SSH_PORT"
wait_for_ssh "fedora45-client-vm" "$CLIENT_SSH_PORT"

# The HTTPS trust root and the device-issuing CA are different credentials.
# All keys are unique to the disposable test.
(
    umask 077
    openssl req -x509 -newkey rsa:2048 -noenc -days 2 -subj /CN=Zorva-VM-Root \
        -addext 'basicConstraints=critical,CA:TRUE' \
        -addext 'keyUsage=critical,keyCertSign,cRLSign' \
        -keyout "$RUN_DIR/https-ca.key" -out "$RUN_DIR/https-ca.pem"
    openssl req -new -newkey rsa:2048 -noenc -subj /CN=Zorva-VM-Server \
        -keyout "$RUN_DIR/https-server.key" -out "$RUN_DIR/https-server.csr"
    cat > "$RUN_DIR/https-server.extensions" <<'TLS_EXTENSIONS'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1,IP:10.42.0.10,DNS:management.zorva.test
TLS_EXTENSIONS
    openssl x509 -req -days 2 -in "$RUN_DIR/https-server.csr" \
        -CA "$RUN_DIR/https-ca.pem" -CAkey "$RUN_DIR/https-ca.key" \
        -CAcreateserial -extfile "$RUN_DIR/https-server.extensions" \
        -out "$RUN_DIR/https-server.pem"
    printf 'MDM_CA_KEY=%s\n' "$(openssl rand -base64 32)" > "$RUN_DIR/device-ca.env"
)

API_URL="https://127.0.0.1:${SERVER_API_PORT}"
api_curl() {
    curl --cacert "$RUN_DIR/https-ca.pem" "$@"
}

echo "==> [4/6] Provisioning Server VM (PostgreSQL + mdm-api + synthetic security repo)"
scp "${SSH_OPTS[@]}" -p -P "$SERVER_SSH_PORT" \
    "$SERVER_RPM" \
    "$RUN_DIR/https-server.pem" "$RUN_DIR/https-server.key" "$RUN_DIR/device-ca.env" \
    "$ROOT_DIR/tests/e2e/qemu/build-test-repo.sh" \
    "$ROOT_DIR/tests/e2e/qemu/fake-o2.py" \
    fedora@127.0.0.1:/tmp/

ssh "${SSH_OPTS[@]}" -p "$SERVER_SSH_PORT" fedora@127.0.0.1 bash -s "$ENROLL_TOKEN" "${SERVER_RPM##*/}" <<'REMOTE_SERVER'
set -euo pipefail
ENROLL_TOKEN="$1"

sudo dnf5 --setopt=max_parallel_downloads=1 install -y "/tmp/$2" postgresql-server rpm-build createrepo_c python3 dnsmasq
rpm -q zorva-server
sudo install -m 0600 /tmp/https-server.pem /etc/zorva/tls-cert.pem
sudo install -m 0600 /tmp/https-server.key /etc/zorva/tls-key.pem
sudo install -m 0600 /tmp/device-ca.env /etc/zorva/server.env
rm /tmp/https-server.key /tmp/device-ca.env
sudo install -m 0755 /tmp/build-test-repo.sh /usr/local/bin/build-test-repo.sh
sudo install -m 0755 /tmp/fake-o2.py /usr/local/bin/zorva-e2e-fake-o2.py

sudo tee /etc/systemd/system/zorva-e2e-o2.service >/dev/null <<'UNIT'
[Unit]
Description=Minimal OpenObserve fixture for the telemetry VM scenario
After=network.target

[Service]
ExecStart=/usr/bin/python3 /usr/local/bin/zorva-e2e-fake-o2.py --port 15080
Restart=on-failure

[Install]
WantedBy=multi-user.target
UNIT

sudo postgresql-setup --initdb
sudo sed -i 's/ident$/scram-sha-256/g; s/peer$/trust/g' /var/lib/pgsql/data/pg_hba.conf
sudo systemctl enable --now postgresql

sudo -u postgres psql -c "CREATE USER mdm WITH PASSWORD 'mdm-e2e-pass';"
sudo -u postgres psql -c "CREATE DATABASE mdm OWNER mdm;"

sudo /usr/local/bin/build-test-repo.sh /srv/hatos-test-repo

sudo tee /etc/systemd/system/hatos-test-repo.service >/dev/null <<'UNIT'
[Unit]
Description=Synthetic DNF Test Repo HTTP Server
After=network-online.target

[Service]
ExecStart=/usr/bin/python3 -m http.server 80 --bind 0.0.0.0 --directory /srv/hatos-test-repo
Restart=on-failure

[Install]
WantedBy=multi-user.target
UNIT

sudo tee -a /etc/zorva/server.env >/dev/null <<EOF
MDM_API_BIND=0.0.0.0:8080
DATABASE_URL=postgres://mdm:mdm-e2e-pass@127.0.0.1:5432/mdm
MDM_ENROLLMENT_TOKEN=${ENROLL_TOKEN}
MDM_CORS_ORIGINS=http://127.0.0.1:13000,http://localhost:3000
RUST_LOG=info
MDM_POLICY_SIGNING_KEY=e2e-policy:$(openssl rand -base64 32)
MDM_ESCROW_MASTER_KEY=$(openssl rand -hex 32)
ZORVA_O2_URL=http://127.0.0.1:15080
ZORVA_O2_USER=zorva-server@example.com
ZORVA_O2_PASSWORD=e2e-o2-pass
EOF

sudo systemctl daemon-reload
test -x /usr/bin/zorva-server
test -x /usr/bin/zorva-relay
[[ "$(readlink /usr/bin/mdm-api)" == zorva-server ]]
[[ "$(readlink /usr/bin/mdm-relay)" == zorva-relay ]]
sudo systemctl enable --now zorva-e2e-o2 hatos-test-repo mdm-api
for _ in $(seq 1 30); do
    if curl -fsS http://127.0.0.1:15080/healthz >/dev/null 2>&1; then break; fi
    sleep 0.2
done
curl -fsS http://127.0.0.1:15080/healthz >/dev/null
sudo systemd-run --unit=zorva-bypass-fixture-dns /usr/sbin/dnsmasq \
    --keep-in-foreground --bind-interfaces --no-resolv --listen-address=10.42.0.10 \
    --address=/bypass-fixture.zorva.test/192.0.2.53
REMOTE_SERVER

# Verify server health and PostgreSQL readiness via forwarded port
for _ in $(seq 1 "${E2E_API_READY_ATTEMPTS:-30}"); do
    if [[ "$(api_curl -fsS "$API_URL/readyz" 2>/dev/null || true)" == "ready" ]]; then
        break
    fi
    sleep 1
done
[[ "$(api_curl -fsS "$API_URL/readyz")" == "ready" ]]

console_html="$(api_curl -fsS "$API_URL/")"
grep -F '<title>Zorva</title>' <<<"$console_html" >/dev/null
console_asset="$(sed -nE 's/.*src="(\/_nuxt\/[^"]+\.js)".*/\1/p' <<<"$console_html" | head -1)"
[[ -n "$console_asset" ]]
api_curl -fsS -D "$RUN_DIR/console-headers" "$API_URL$console_asset" -o /dev/null
grep -Ei '^content-type: (text|application)/javascript' "$RUN_DIR/console-headers" >/dev/null
api_curl -fsS "$API_URL/login" | grep -F '<title>Zorva</title>' >/dev/null
[[ "$(api_curl -s -o /dev/null -w '%{http_code}' "$API_URL/api/v1/no-such-route")" == 401 ]]
echo "  Administrator console and JavaScript served over HTTPS by the packaged API."

TRUSTED_POLICY_KEYS="$(api_curl -fsS "$API_URL/api/v1/policy-keys" | jq -r '[.keys[] | "\(.key_id):\(.public_key_b64)"] | join(",")')"
[[ -n "$TRUSTED_POLICY_KEYS" ]]

echo "==> [5/6] Provisioning Fedora 45 Client VM (zorvad + zorva-cli + vulnerable test pkg)"
scp "${SSH_OPTS[@]}" -P "$CLIENT_SSH_PORT" \
    "$AGENT_RPM" \
    "$RUN_DIR/https-ca.pem" \
    fedora@127.0.0.1:/tmp/

if [[ -n "$POLICY_RPM" ]]; then
    scp "${SSH_OPTS[@]}" -P "$CLIENT_SSH_PORT" "$POLICY_RPM" fedora@127.0.0.1:/tmp/zorva-policy-install.rpm
    if [[ -n "$POLICY_UPGRADE_RPM" ]]; then
        scp "${SSH_OPTS[@]}" -P "$CLIENT_SSH_PORT" "$POLICY_UPGRADE_RPM" fedora@127.0.0.1:/tmp/zorva-policy-upgrade.rpm
    fi
elif [[ "$SELINUX_AUDIT" == 1 ]]; then
    scp "${SSH_OPTS[@]}" -P "$CLIENT_SSH_PORT" \
        "$ROOT_DIR"/client/deploy/selinux/mdm_serviced.{te,fc,if} fedora@127.0.0.1:/tmp/
fi

desktop_views=0
if [[ "${ZORVA_TEST_DESKTOP_VIEWS:-0}" == 1 ]]; then
    desktop_views=1
fi
ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 bash -s \
    "$TRUSTED_POLICY_KEYS" "${AGENT_RPM##*/}" "$SELINUX_AUDIT" \
    "${E2E_CLIENT_READY_ATTEMPTS:-60}" "$SELINUX_ENFORCING" "$desktop_views" <<'REMOTE_CLIENT'
set -euo pipefail
TRUSTED_POLICY_KEYS="$1"
desktop_test_packages=()
if [[ "$6" == 1 ]]; then
    desktop_test_packages=(ImageMagick tesseract tesseract-langpack-eng)
fi
sudo dnf5 --setopt=max_parallel_downloads=1 -y install "/tmp/$2" nftables dnsmasq bind-utils wireguard-tools btrfs-progs firewalld \
    desktop-file-utils xorg-x11-server-Xvfb xdotool glib2 dbus-daemon dejavu-sans-fonts "${desktop_test_packages[@]}"
rpm -q zorva-agent
if [[ "$3" == 1 ]]; then
    [[ "$(getenforce)" == Enforcing ]]
    sudo dnf5 --setopt=max_parallel_downloads=1 -y install policycoreutils-python-utils audit
    sudo systemctl start auditd
    if [[ -f /tmp/zorva-policy-install.rpm ]]; then
        sudo dnf5 --setopt=max_parallel_downloads=1 -y install /tmp/zorva-policy-install.rpm
        sudo semodule --list-modules=full | awk '$2 == "mdm_serviced" && $1 == 200 { found=1 } END { exit !found }'
    else
        sudo dnf5 --setopt=max_parallel_downloads=1 -y install make selinux-policy-devel
        make -C /tmp -f /usr/share/selinux/devel/Makefile mdm_serviced.pp
        sudo semodule -i /tmp/mdm_serviced.pp
        if [[ "$5" != 1 ]]; then
            sudo semanage permissive -a mdm_serviced_t
        fi
        sudo restorecon -v /usr/bin/zorvad /usr/bin/btrfs /usr/bin/pkcheck /usr/bin/wg /usr/bin/firewall-cmd /usr/bin/ausearch
    fi
    [[ "$(stat -c %C /usr/bin/btrfs)" == *:mdm_serviced_btrfs_exec_t:* ]]
    [[ "$(stat -c %C /usr/bin/pkcheck)" == *:mdm_serviced_pkcheck_exec_t:* ]]
    [[ "$(stat -c %C /usr/bin/wg)" == *:mdm_serviced_wg_exec_t:* ]]
    [[ "$(stat -c %C /usr/bin/firewall-cmd)" == *:mdm_serviced_firewall_cmd_exec_t:* ]]
fi
desktop-file-validate /usr/share/applications/org.openhatos.zorva.desktop
for action in enroll sync unenroll checks.read checks.run checks.confirm protection.read; do
    pkaction | grep -Fx "org.openhatos.zorva.$action" >/dev/null
done
if pkaction | grep '^org\.openhatos\.mdm\.' >/dev/null; then
    echo "error: the new RPM installed obsolete MDM Polkit actions" >&2
    exit 1
fi
sudo install -m 0644 /tmp/https-ca.pem /etc/mdm-e2e-ca.pem
sudo install -d /var/lib/zorva/rollback-vm
sudo truncate -s 512M /var/lib/zorva/rollback-vm.img
sudo mkfs.btrfs -q /var/lib/zorva/rollback-vm.img
sudo mount -o loop /var/lib/zorva/rollback-vm.img /var/lib/zorva/rollback-vm
sudo btrfs subvolume create /var/lib/zorva/rollback-vm/documents
if ! mountpoint -q /sys/kernel/tracing; then
    sudo mount -t tracefs tracefs /sys/kernel/tracing
fi
sudo mkdir -p /etc/systemd/system/zorvad.service.d
sudo tee /etc/zorva/agent-policy.json >/dev/null <<'POLICY'
{"checks": [{"check_id": "updates.reboot_pending", "mode": "report"}], "protection": {"dns_bypass":true}}
POLICY
if [[ "$3" == 1 ]]; then
    policy="$(sudo jq '.checks += [{"check_id": "selinux.recent_denials", "mode": "report",
                          "params": {"max_denials": 0}}]' /etc/zorva/agent-policy.json)"
    printf '%s\n' "$policy" | sudo tee /etc/zorva/agent-policy.json >/dev/null
fi
openssl genpkey -algorithm ED25519 -out "$HOME/vm-feed.key"
FEED_PUBLIC_KEY="$(openssl pkey -in "$HOME/vm-feed.key" -pubout -outform DER |
    tail -c 32 | od -An -v -tx1 | tr -d '[:space:]')"
sudo tee /etc/systemd/system/zorvad.service.d/policy-keys.conf >/dev/null <<EOF
[Service]
PrivateTmp=no
Environment=MDM_POLICY_TRUSTED_KEYS=${TRUSTED_POLICY_KEYS}
Environment=ZORVA_TLS_CA_PATH=/etc/mdm-e2e-ca.pem
Environment=ZORVA_MESH_ENDPOINT=10.42.0.20:51820
Environment=ZORVA_SYNC_PROTECTION_EVENTS=true
Environment=ZORVA_PROTECTION_FEED_PUBLIC_KEY=${FEED_PUBLIC_KEY}
Environment=ZORVA_PROTECTION_IP_FILTER=true
Environment=ZORVA_PROTECTION_CANARY_DIRS=/var/lib/zorva/canaries
Environment=ZORVA_PROTECTION_DNS_UPSTREAM=127.0.0.1:53
Environment=ZORVA_PROTECTION_MANAGE_RESOLVED=true
Environment=ZORVA_PROTECTION_WATCH_DIRS=/var/lib/zorva/downloads:/tmp
Environment=ZORVA_PROTECTION_EXEC_TIMEOUT_MS=2000
Environment=ZORVA_PROTECTION_PERSISTENCE_INTERVAL_SECS=2
Environment=ZORVA_PROTECTION_FIM_PATHS=/etc/sudoers.d
Environment=ZORVA_PROTECTION_FIM_INTERVAL_SECS=2
Environment=ZORVA_PROTECTION_USB_MODE=allowlist
Environment=ZORVA_PROTECTION_USB_ALLOWLIST=0000:0000
Environment=ZORVA_PROTECTION_USB_INTERVAL_SECS=3600
Environment=ZORVA_PROTECTION_SNAPSHOT_SOURCE=/var/lib/zorva/rollback-vm/documents
Environment=ZORVA_PROTECTION_SNAPSHOT_DIRECTORY=/var/lib/zorva/rollback-vm/snapshots
Environment=ZORVA_PROTECTION_PROCESS_MONITOR=true
ReadWritePaths=/sys/kernel/tracing
EOF

# Isolate DNF repos to the deterministic synthetic repo hosted on Server VM
sudo dnf5 config-manager setopt '*.enabled=0' 2>/dev/null || true
sudo mkdir -p /etc/yum.repos.d.disabled /etc/dnf/repos.d.disabled
sudo mv /etc/yum.repos.d/*.repo /etc/yum.repos.d.disabled/ 2>/dev/null || true
sudo mv /etc/dnf/repos.d/*.repo /etc/dnf/repos.d.disabled/ 2>/dev/null || true
sudo tee /etc/yum.repos.d/hatos-test.repo >/dev/null <<'REPO'
[hatos-test]
name=OpenHATOS E2E Synthetic Repo
baseurl=http://10.42.0.10:80/
enabled=1
gpgcheck=0
pkg_gpgcheck=0
repo_gpgcheck=0
REPO

sudo rpm -ivh --nosignature http://10.42.0.10:80/hatos-test-pkg-1.0.0-1.fc45.noarch.rpm
sudo dnf5 makecache --refresh

sudo systemctl daemon-reload
sudo install -d /var/lib/zorva/downloads /var/lib/zorva/canaries
sudo systemd-run --unit=zorva-test-dns -- /usr/sbin/dnsmasq --keep-in-foreground \
    --conf-file=/dev/null --no-resolv --no-hosts --bind-interfaces \
    --listen-address=127.0.0.1 --address=/zorva.test/192.0.2.44 --address=/management.zorva.test/10.42.0.10
sudo install -d /etc/systemd/resolved.conf.d
printf '[Resolve]\nCache=yes\n' | sudo tee /etc/systemd/resolved.conf.d/40-vm-unrelated.conf >/dev/null
sudo nft add table inet vm_unrelated
if [[ "$3" == 1 ]]; then
    sudo restorecon -R /var/lib/zorva /etc/zorva
fi
sudo systemctl enable --now zorvad
if [[ "$3" == 1 ]]; then
    pid="$(systemctl show --property=MainPID --value zorvad.service)"
    if ! sudo grep -q ':mdm_serviced_t:' "/proc/$pid/attr/current"; then
        sudo journalctl -u zorvad -n 30 --no-pager
        echo "error: zorvad did not enter the SELinux audit domain" >&2
        exit 1
    fi
    echo "  zorvad entered mdm_serviced_t while the guest remained enforcing."
    if [[ "$5" == 1 ]]; then
        [[ "$(getenforce)" == Enforcing ]]
        permissive_domains="$(sudo semanage permissive -l)"
        if grep -Eq '^[[:space:]]*mdm_serviced_t[[:space:]]*$' <<<"$permissive_domains"; then
            echo "error: zorvad is in a permissive SELinux domain" >&2
            exit 1
        fi
        echo "  The agent SELinux domain is enforcing."
    fi
fi
[[ "$(readlink /usr/bin/mdm-serviced)" == zorvad ]]
[[ "$(systemctl show --property=Id --value mdm-serviced.service)" == zorvad.service ]]
ready=false
for _ in $(seq 1 "$4"); do
    if [[ "$(curl -fsS --max-time 3 --unix-socket /run/zorva/zorva.sock http://localhost/v1/health 2>/dev/null || true)" == "ok" ]]; then
        ready=true
        break
    fi
    sleep 1
done
if [[ "$ready" != true ]]; then
    echo "error: zorvad did not respond on the local IPC socket after $4 attempts" >&2
    systemctl show zorvad -p ActiveState -p SubState -p Result -p NRestarts >&2
    sudo journalctl -u zorvad --no-pager -n 40
    exit 1
fi

# The packaged advisory timer is opt-in. A private, cached OSV export must be
# usable by both the CLI and the unprivileged desktop through the local agent.
[[ "$(systemctl is-enabled zorva-advisory-refresh.timer || true)" == disabled ]]
sudo install -d -m 0755 /var/lib/zorva
sudo tee /var/lib/zorva/osv.json >/dev/null <<'OSV_FIXTURE'
{"id":"CVE-2026-99999","affected":[{"package":{"name":"hatos-test-pkg","ecosystem":"Fedora"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.0.1-1.fc45"}]}]}]}
OSV_FIXTURE
sudo chmod 0600 /var/lib/zorva/osv.json
vulnerability_ready=false
for _ in $(seq 1 "$4"); do
    if curl -fsS --max-time 3 --unix-socket /run/zorva/zorva.sock \
        http://localhost/v1/vulnerabilities > /tmp/vulnerabilities.json 2>/dev/null && \
        jq -e '.findings[] | select(.package == "hatos-test-pkg" and .advisory.cves == ["CVE-2026-99999"])' \
            /tmp/vulnerabilities.json >/dev/null; then
        vulnerability_ready=true
        break
    fi
    sleep 1
done
if [[ "$vulnerability_ready" != true ]]; then
    echo "error: the local vulnerability report did not include the installed test package" >&2
    exit 1
fi
sudo zorva-cli --json inventory vulns --osv /var/lib/zorva/osv.json |
    jq -e '.[] | select(.package == "hatos-test-pkg")' >/dev/null
echo "  Packaged agent and CLI matched an installed package against the private offline OSV cache."
if [[ -f /tmp/zorva-policy-upgrade.rpm ]]; then
    old_pid="$(systemctl show --property=MainPID --value zorvad)"
    sudo dnf5 --setopt=max_parallel_downloads=1 -y upgrade /tmp/zorva-policy-upgrade.rpm
    [[ "$(rpm -q zorva-agent-selinux)" == "$(rpm -qp /tmp/zorva-policy-upgrade.rpm)" ]]
    pid="$(systemctl show --property=MainPID --value zorvad)"
    [[ "$pid" != "$old_pid" && "$pid" != 0 ]]
    sudo grep -q ':mdm_serviced_t:' "/proc/$pid/attr/current"
    curl -fsS --retry 20 --retry-all-errors --retry-delay 1 --max-time 3 \
        --unix-socket /run/zorva/zorva.sock http://localhost/v1/health | grep -Fx ok
    echo "  The policy RPM upgraded and restarted the agent in the enforcing domain."
fi
if [[ "$3" == 1 ]]; then
    sudo zorva-cli checks run --json |
        jq -e '.results | any(.check_id == "selinux.recent_denials" and .status == "fail"
              and .mode == "report" and (.summary | test("^[1-9][0-9]* SELinux denial events"))
              and .details == null)' >/dev/null
    echo "  The local posture check reported recent SELinux denials."
fi
REMOTE_CLIENT

echo "  Checking local protection before enrolment on the shared socket..."
ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 bash -s <<'REMOTE_PROTECTION'
set -eEuo pipefail
trap 'echo "Standalone protection assertion failed at line $LINENO: $BASH_COMMAND" >&2' ERR
[[ "$(readlink /usr/bin/mdm)" == zorva-cli ]]
zorva-cli status --json | jq -e '
    .device.enrollment == "standalone" and .protection.protection_status == "protected"' >/dev/null
zorva-cli inventory packages --security-only --json > /tmp/zorva-inventory.json
mdm packages --security-only --json > /tmp/zorva-legacy-inventory.json
jq -s -e 'map(del(.collected_at)) | .[0] == .[1]' /tmp/zorva-inventory.json /tmp/zorva-legacy-inventory.json >/dev/null
rm /tmp/zorva-inventory.json /tmp/zorva-legacy-inventory.json
LOCAL_ID="$(zorva-cli status --json | jq -er '.device |
    select(.enrollment == "standalone" and .spec.checks[0].check_id == "updates.reboot_pending") | .id')"
zorva-cli cert status --json | jq -e '. == null' >/dev/null
zorva-cli protect status --json | jq -e --arg id "$LOCAL_ID" \
    '.endpoint_id == $id and .api_url == null and .feed_stats.blocked_hashes > 0' >/dev/null
zorva-cli protect status --json | jq -e '.engine_health.nftables_active' >/dev/null
zorva-cli protect status --json | jq -e '.engine_health.dns_bypass_protection_active' >/dev/null
baseline_domains="$(zorva-cli protect status --json | jq -er '.feed_stats.blocked_fqdns')"
feed_dir="$(mktemp -d)"
trap 'rm -rf "$feed_dir"' EXIT
jq -nc --arg date "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    '{version:1,published_at:$date,source:"vm-test",blocked_ips:[],blocked_fqdns:["signed-feed.zorva.test"],blocked_urls:[],blocked_hashes:[]}' >"$feed_dir/payload.json"
openssl pkeyutl -sign -rawin -inkey "$HOME/vm-feed.key" -in "$feed_dir/payload.json" -out "$feed_dir/signature"
rm "$HOME/vm-feed.key"
signature="$(od -An -v -tx1 "$feed_dir/signature" | tr -d '[:space:]')"
jq -n --rawfile payload "$feed_dir/payload.json" --arg signature "$signature" \
    '{payload:$payload, signature:$signature}' >"$feed_dir/bundle.json"
jq '.payload += " "' "$feed_dir/bundle.json" >"$feed_dir/tampered.json"
if sudo zorva-cli protect feeds apply "$feed_dir/tampered.json"; then
    echo "error: CLI accepted the tampered feed" >&2
    exit 1
fi
if zorva-cli protect feeds apply "$feed_dir/bundle.json"; then
    echo "error: unprivileged user applied a signed feed" >&2
    exit 1
fi
sudo zorva-cli protect feeds apply "$feed_dir/bundle.json" --json |
    jq -e --argjson expected "$((baseline_domains + 1))" '.blocked_fqdns == $expected' >/dev/null
sudo zorva-cli protect feeds update --json |
    jq -e --argjson expected "$((baseline_domains + 1))" '.blocked_fqdns == $expected' >/dev/null
[[ "$(zorva-cli protect status --json | jq -er '.feed_stats.blocked_fqdns')" == "$((baseline_domains + 1))" ]]
if sudo zorva-cli protect dns-bypass disable; then
    echo "error: CLI overrode standalone DNS bypass policy" >&2
    exit 1
fi
sudo jq 'del(.protection)' /etc/zorva/agent-policy.json |
    sudo tee /etc/zorva/test-override.json >/dev/null
printf 'ZORVA_LOCAL_POLICY_PATH=/etc/zorva/test-override.json\n' |
    sudo tee /etc/zorva/agent.env >/dev/null
sudo systemctl restart zorvad
for attempt in $(seq 1 30); do
    if zorva-cli protect status --json 2>/dev/null |
        jq -e '.engine_health.nftables_active and (.engine_health.dns_bypass_protection_active | not)' >/dev/null; then
        break
    fi
    sleep 1
done
zorva-cli protect status --json |
    jq -e '.engine_health.nftables_active and (.engine_health.dns_bypass_protection_active | not)' >/dev/null
[[ "$(zorva-cli protect status --json | jq -er '.feed_stats.blocked_fqdns')" == "$((baseline_domains + 1))" ]]
echo "  The standalone agent rejected a tampered feed and restored a verified feed after restart."
echo "  The packaged agent applied its default standalone policy and honored the configured override."

SOCKET=/run/zorva/zorva.sock
PROTECTION_DATA=/var/lib/zorva/protection
[[ "$(sudo stat -c '%a %U:%G' "$PROTECTION_DATA")" == '700 root:root' ]]
if ls "$PROTECTION_DATA" >/dev/null 2>&1; then
    echo "error: unprivileged user could list the protection data directory" >&2
    exit 1
fi
for endpoint in rules feeds/update; do
    status="$(curl -sS --unix-socket "$SOCKET" -o /dev/null -w '%{http_code}' \
        -X POST -H 'Content-Type: application/json' --data-binary \
        '{"kind":"fqdn","value":"unauthorized.zorva.test","action":"block"}' \
        "http://localhost/v1/protect/$endpoint")"
    if [[ "$status" != 403 ]]; then
        echo "error: unprivileged protection $endpoint returned HTTP $status, expected 403" >&2
        exit 1
    fi
done
echo "  Standalone protection data and policy mutations are restricted to root."
RECOVERY_FILE=/var/lib/zorva/rollback-vm/documents/recovery.txt
zorva-cli protect status --json | jq -e '.engine_health.btrfs_rollback_available' >/dev/null
printf 'Original document\n' | sudo tee "$RECOVERY_FILE" >/dev/null
SNAPSHOT_ID="$(sudo zorva-cli protect rollback create --reason 'Fedora VM release check' --json | jq -er '.id')"
if zorva-cli protect rollback list --json >/dev/null 2>&1; then
    echo "error: unprivileged user could list rollback snapshots" >&2
    exit 1
fi
sudo zorva-cli protect rollback list --json |
    jq -e --arg id "$SNAPSHOT_ID" 'any(.[]; .id == $id)' >/dev/null
printf 'Modified document\n' | sudo tee "$RECOVERY_FILE" >/dev/null
if zorva-cli protect rollback restore "$SNAPSHOT_ID" "$RECOVERY_FILE" >/dev/null 2>&1; then
    echo "error: unprivileged user could restore a file from a snapshot" >&2
    exit 1
fi
[[ "$(sudo cat "$RECOVERY_FILE")" == "Modified document" ]]
sudo zorva-cli protect rollback restore "$SNAPSHOT_ID" "$RECOVERY_FILE" --json |
    jq -e --arg id "$SNAPSHOT_ID" --arg path "$RECOVERY_FILE" \
        '.snapshot_id == $id and .restored_path == $path and .bytes_restored > 0' >/dev/null
[[ "$(sudo cat "$RECOVERY_FILE")" == "Original document" ]]
echo "  The packaged standalone CLI created, listed, and restored from a Btrfs snapshot."

if ! zorva-cli protect status --json | jq -e '.engine_health.process_monitor_active' >/dev/null; then
    sudo journalctl -u zorvad --no-pager -n 30
    exit 1
fi
PROC_FIXTURE="$(mktemp /dev/shm/zproc.XXXXXX)"
if zorva-cli protect events --json >/dev/null 2>&1; then
    echo "error: unprivileged user could read local protection events" >&2
    exit 1
fi
cp /usr/bin/sleep "$PROC_FIXTURE"
chmod u+x "$PROC_FIXTURE"
"$PROC_FIXTURE" 1
unlink "$PROC_FIXTURE"
for _ in $(seq 1 15); do
    if sudo zorva-cli protect events --limit 50 --json |
        jq -e --arg file "${PROC_FIXTURE##*/}" 'any(.[];
            .kind == "suspicious_process_chain" and .rule_name == "dev_shm_execution"
            and ((.process.lineage // "") | contains($file)))' >/dev/null; then
        break
    fi
    sleep 1
done
if ! sudo zorva-cli protect events --limit 50 --json |
    jq -e --arg file "${PROC_FIXTURE##*/}" 'any(.[];
        .kind == "suspicious_process_chain" and .rule_name == "dev_shm_execution"
        and ((.process.lineage // "") | contains($file)))' >/dev/null; then
    sudo zorva-cli protect events --limit 20 --json |
        jq -c 'map({kind, rule_name, target, fixture_lineage: .process.lineage})'
    sudo journalctl -u zorvad --no-pager -n 20
    exit 1
fi
sudo zorva-cli protect processes --limit 10 --json |
    jq -e 'length > 0 and length <= 10 and all(.[]; .pid > 0 and (.comm | length > 0))' >/dev/null
if zorva-cli protect processes --json; then
    echo "An unprivileged user could list protected process records." >&2
    exit 1
fi
echo "  The packaged standalone agent recorded kernel process execution and lineage."
sudo zorva-cli protect events --limit 1 --json | jq -e 'length == 1' >/dev/null
sudo nft list table inet zorva >/dev/null
TEST_REPO=http://10.42.0.11:80/repodata/repomd.xml
curl -fsS --connect-timeout 3 "$TEST_REPO" -o /dev/null
if zorva-cli protect rules block ip 10.42.0.11; then
    echo "error: an unprivileged CLI request added a protection rule" >&2
    exit 1
fi
RULE_ID="$(sudo zorva-cli protect rules block ip 10.42.0.11 --reason 'VM fixture' --json |
    jq -er 'select(.kind == "ip" and .action == "block" and .reason == "VM fixture") | .id')"
sudo zorva-cli protect rules list --json | jq -e --arg id "$RULE_ID" 'any(.[]; .id == $id)' >/dev/null
if curl -fsS --connect-timeout 3 "$TEST_REPO" -o /dev/null; then
    echo "error: unified firewall allowed a blocked address" >&2
    exit 1
fi
sudo nft list table inet zorva | grep -F '10.42.0.11' >/dev/null
sudo zorva-cli protect rules remove "$RULE_ID" --json | jq -e '.removed' >/dev/null
sudo zorva-cli protect rules list --json | jq -e --arg id "$RULE_ID" 'all(.[]; .id != $id)' >/dev/null
curl -fsS --connect-timeout 3 "$TEST_REPO" -o /dev/null
echo "  Unified firewall blocked and restored a fixture connection while standalone."
if ! zorva-cli protect status --json | jq -e '.engine_health.dns_filter_active' >/dev/null; then
    sudo journalctl -u zorvad --no-pager -n 20
    exit 1
fi
BYPASS_URL=http://localhost/v1/protect/network/dns-bypass
[[ "$(dig +short +tries=1 +time=3 @10.42.0.10 bypass-fixture.zorva.test)" == "192.0.2.53" ]]
BYPASS_FORBIDDEN="$(curl -sS --unix-socket "$SOCKET" -o /dev/null -w '%{http_code}' \
    -H 'Content-Type: application/json' --data '{"enabled":true}' "$BYPASS_URL")"
[[ "$BYPASS_FORBIDDEN" == 403 ]]
if zorva-cli protect dns-bypass enable; then
    echo "error: an unprivileged CLI request changed DNS bypass protection" >&2
    exit 1
fi
sudo zorva-cli protect dns-bypass enable --json | jq -e '.engine_health.dns_bypass_protection_active' >/dev/null
sudo nft list set inet zorva blocked_doh_ipv4 | grep -F '1.1.1.1' >/dev/null
sudo nft list chain inet zorva output | grep -F 'ip daddr @blocked_doh_ipv4 tcp dport 443' >/dev/null
sudo nft list chain inet zorva output | grep -F 'tcp dport { 53, 853 }' >/dev/null
if dig +short +tries=1 +time=3 @10.42.0.10 bypass-fixture.zorva.test | grep -Fx '192.0.2.53'; then
    echo "error: direct DNS bypass remained reachable" >&2
    exit 1
fi
[[ "$(dig +short +tries=1 +time=3 @127.0.0.55 allowed.zorva.test)" == "192.0.2.44" ]]
sudo zorva-cli protect dns-bypass disable --json | jq -e '.engine_health.dns_bypass_protection_active == false' >/dev/null
[[ "$(dig +short +tries=1 +time=3 @10.42.0.10 bypass-fixture.zorva.test)" == "192.0.2.53" ]]
echo "  The unified DNS filter remained reachable while the firewall rejected direct DNS."
upstream_answer="$(dig +short +tries=1 +time=3 @127.0.0.1 blocked.zorva.test)"
allowed_answer="$(dig +short +tries=1 +time=3 @127.0.0.55 allowed.zorva.test)"
if [[ "$upstream_answer" != "192.0.2.44" || "$allowed_answer" != "192.0.2.44" ]]; then
    printf 'Unexpected DNS answers from upstream [%s] or filter [%s]\n' "$upstream_answer" "$allowed_answer"
    sudo journalctl -u zorva-test-dns --no-pager -n 20
    exit 1
fi
sudo curl -fsS --unix-socket /run/zorva/zorva.sock -o /dev/null \
    -H 'Content-Type: application/json' --data-binary \
    '{"kind":"fqdn","value":"blocked.zorva.test","action":"block"}' http://localhost/v1/protect/rules
dig +tries=1 +time=3 @127.0.0.55 blocked.zorva.test | grep -F 'status: NXDOMAIN' >/dev/null
echo "  Local DNS filter forwarded an allowed query and blocked a configured name while standalone."
if ! sudo test -f /run/systemd/resolved.conf.d/80-zorva.conf ||
    ! resolvectl dns | grep -F 'Global: 127.0.0.55' >/dev/null; then
    sudo journalctl -u zorvad -u systemd-resolved --no-pager -n 30
    exit 1
fi
[[ "$(dig +short +tries=1 +time=3 @127.0.0.53 system.zorva.test)" == "192.0.2.44" ]]
dig +tries=1 +time=3 @127.0.0.53 blocked.zorva.test | grep -F 'status: NXDOMAIN' >/dev/null
echo "  System DNS answered and blocked fixture queries through the unified filter."
[[ "$(dig +short +tries=1 +time=3 @127.0.0.53 url-rule.zorva.test)" == "192.0.2.44" ]]
URL_RULE="$(sudo zorva-cli protect rules block url http://url-rule.zorva.test/download --json | jq -er '.id')"
sudo resolvectl flush-caches
dig +tries=1 +time=3 @127.0.0.53 url-rule.zorva.test | grep -F 'status: NXDOMAIN' >/dev/null
ALLOW_RULE="$(sudo zorva-cli protect rules allow fqdn url-rule.zorva.test --json | jq -er 'select(.action == "allow") | .id')"
sudo resolvectl flush-caches
[[ "$(dig +short +tries=1 +time=3 @127.0.0.53 url-rule.zorva.test)" == "192.0.2.44" ]]
sudo zorva-cli protect rules remove "$ALLOW_RULE" >/dev/null
sudo resolvectl flush-caches
dig +tries=1 +time=3 @127.0.0.53 url-rule.zorva.test | grep -F 'status: NXDOMAIN' >/dev/null
sudo zorva-cli protect rules remove "$URL_RULE" >/dev/null
sudo resolvectl flush-caches
[[ "$(dig +short +tries=1 +time=3 @127.0.0.53 url-rule.zorva.test)" == "192.0.2.44" ]]
echo "  The packaged CLI applied and removed DNS block and allow rules while standalone."

if zorva-cli protect scan /etc/os-release >/dev/null 2>&1; then
    echo "error: protection scan accepted an unprivileged Unix peer" >&2
    exit 1
fi
sudo zorva-cli protect scan /etc/os-release --json | jq -e '.verdict == "clean"' >/dev/null
# Queue a watcher event while standalone using a harmless hash-rule fixture.
WATCH_DIR=/var/lib/zorva/downloads
FIXTURE="$WATCH_DIR/protection-event-fixture.txt"
for _ in $(seq 1 20); do
    if sudo journalctl -u zorvad --no-pager -n 30 |
        grep -F 'watching directory for downloaded files' >/dev/null; then
        break
    fi
    sleep 1
done
zorva-cli protect status --json | jq -e '.engine_health.watched_dirs == []' >/dev/null
sudo zorva-cli protect status --json | jq -e --arg dir "$WATCH_DIR" \
    '.engine_health.download_watcher_active and (.engine_health.watched_dirs | index($dir) != null)' >/dev/null
DIGEST="$(printf '%s\n' 'Zorva QA protection event fixture' | sha256sum | cut -d ' ' -f 1)"
jq -n --arg digest "$DIGEST" '{kind:"sha256", value:$digest, action:"block"}' |
    sudo curl -fsS --unix-socket /run/zorva/zorva.sock -o /dev/null \
        -H 'Content-Type: application/json' --data-binary @- http://localhost/v1/protect/rules
printf '%s\n' 'Zorva QA protection event fixture' | sudo tee "$FIXTURE.part" >/dev/null
sudo mv "$FIXTURE.part" "$FIXTURE"
for _ in $(seq 1 20); do
    [[ -e "$FIXTURE" ]] || break
    sleep 1
done
[[ ! -e "$FIXTURE" ]]
if zorva-cli protect quarantine list >/dev/null 2>&1; then
    echo "error: quarantine list accepted an unprivileged Unix peer" >&2
    exit 1
fi
QUARANTINE_ID="$(sudo zorva-cli protect quarantine list --json |
    jq -er --arg path "$FIXTURE" '.[] | select(.original_path == $path) | .id')"
sudo zorva-cli protect quarantine restore "$QUARANTINE_ID" --allowlist-hash --json |
    jq -e --arg id "$QUARANTINE_ID" '.id == $id' >/dev/null
[[ "$(sudo cat "$FIXTURE")" == "Zorva QA protection event fixture" ]]
sudo zorva-cli protect quarantine list --json |
    jq -e --arg id "$QUARANTINE_ID" 'all(.[]; .id != $id)' >/dev/null
echo "  The packaged standalone CLI listed and restored a quarantined file."
zorva-cli protect status --json | jq -e '
    .engine_health.fanotify_active and .engine_health.persistence_auditor_active' >/dev/null
if ! sudo /usr/bin/true; then
    echo "error: execution guard interfered with a command outside its watch tree" >&2
    exit 1
fi

# The download watcher is nonrecursive. Exercise the execution guard separately.
sudo mkdir -p "$WATCH_DIR/exec-test"
EXEC_FIXTURE="$WATCH_DIR/exec-test/exec-fixture.sh"
printf '#!/bin/sh\nexit 0\n' | sudo tee "$EXEC_FIXTURE" >/dev/null
sudo chmod 0755 "$EXEC_FIXTURE"
sudo "$EXEC_FIXTURE"
DIGEST="$(sha256sum "$EXEC_FIXTURE" | cut -d ' ' -f 1)"
jq -n --arg digest "$DIGEST" '{kind:"sha256", value:$digest, action:"block"}' |
    sudo curl -fsS --unix-socket /run/zorva/zorva.sock -o /dev/null \
        -H 'Content-Type: application/json' --data-binary @- http://localhost/v1/protect/rules
if sudo "$EXEC_FIXTURE"; then
    echo "error: execution guard allowed the blocked fixture" >&2
    exit 1
fi
sudo zorva-cli protect events --json | jq -e --arg file "$EXEC_FIXTURE" '
    any(.[]; .kind == "execution_blocked" and .target == $file)' >/dev/null
sudo zorva-cli protect events --json | jq -e --arg file "$EXEC_FIXTURE" '
    any(.[]; .kind == "execution_blocked" and .target == $file and
        .process != null and (.process.lineage | length > 0))' >/dev/null
# File integrity monitoring of a critical system path.
FIM_FIXTURE=/etc/sudoers.d/zorva-fim-fixture
printf '# zorva fim fixture\n' | sudo tee "$FIM_FIXTURE" >/dev/null
sudo chmod 0440 "$FIM_FIXTURE"
fim_found=false
for _ in $(seq 1 20); do
    if sudo zorva-cli protect events --json | jq -e --arg file "$FIM_FIXTURE" '
        any(.[]; .kind == "integrity_changed" and .target == $file and
            (.summary | contains("Added")))' >/dev/null; then
        fim_found=true
        break
    fi
    sleep 1
done
[[ "$fim_found" == true ]]
printf '# changed\n' | sudo tee -a "$FIM_FIXTURE" >/dev/null
fim_modified=false
for _ in $(seq 1 20); do
    if sudo zorva-cli protect events --json | jq -e --arg file "$FIM_FIXTURE" '
        any(.[]; .kind == "integrity_changed" and .target == $file and
            (.summary | contains("Modified")))' >/dev/null; then
        fim_modified=true
        break
    fi
    sleep 1
done
[[ "$fim_modified" == true ]]
echo "  File integrity monitoring reported the added and modified sudoers file."


echo "  Execution guard blocked the fixture while standalone."

# Positive-security mode: deny a clean fixture until its digest is allowlisted.
ALLOW_FIXTURE="$WATCH_DIR/exec-test/allow-fixture.sh"
printf '#!/bin/sh\necho allowlist-fixture\nexit 0\n' | sudo tee "$ALLOW_FIXTURE" >/dev/null
sudo chmod 0755 "$ALLOW_FIXTURE"
sudo tee -a /etc/systemd/system/zorvad.service.d/policy-keys.conf >/dev/null <<'EOF'
Environment=ZORVA_PROTECTION_ALLOWLIST_REQUIRED=true
EOF
sudo systemctl daemon-reload
sudo systemctl restart zorvad
for _ in $(seq 1 30); do
    if sudo zorva-cli protect status --json 2>/dev/null |
        jq -e '.engine_health.fanotify_active' >/dev/null; then
        break
    fi
    sleep 1
done
sudo zorva-cli protect status --json | jq -e '.engine_health.fanotify_active' >/dev/null
if sudo "$ALLOW_FIXTURE"; then
    echo "error: allowlist mode allowed a clean fixture without a rule" >&2
    exit 1
fi
sudo zorva-cli protect events --json | jq -e --arg file "$ALLOW_FIXTURE" '
    any(.[]; .kind == "execution_blocked" and .target == $file and
        .rule_name == "Fanotify.Allowlist")' >/dev/null
ALLOW_DIGEST="$(sha256sum "$ALLOW_FIXTURE" | cut -d ' ' -f 1)"
jq -n --arg digest "$ALLOW_DIGEST" '{kind:"sha256", value:$digest, action:"allow"}' |
    sudo curl -fsS --unix-socket /run/zorva/zorva.sock -o /dev/null \
        -H 'Content-Type: application/json' --data-binary @- http://localhost/v1/protect/rules
sudo "$ALLOW_FIXTURE"
echo "  Allowlist mode blocked the clean fixture and allowed it after an allow rule."

# A compiled binary instead of a script: the caller executable is the target.
BIN_FIXTURE="$WATCH_DIR/exec-test/bin-fixture"
sudo cp /usr/bin/true "$BIN_FIXTURE"
sudo chmod 0755 "$BIN_FIXTURE"
if sudo "$BIN_FIXTURE"; then
    echo "error: allowlist mode allowed a clean binary without a rule" >&2
    exit 1
fi
BIN_DIGEST="$(sha256sum "$BIN_FIXTURE" | cut -d ' ' -f 1)"
BIN_EVENTS="$(sudo zorva-cli protect events --json)"
if ! jq -e --arg file "$BIN_FIXTURE" '
    def ordered_chain:
        ([.process.ancestors[], .process.process]) as $chain |
        ($chain | length) >= 2 and
        all(range(1; ($chain | length));
            . as $i | $chain[$i].ppid == $chain[$i - 1].pid);
    any(.[]; .kind == "execution_blocked" and .target == $file and
        .process != null and
        .process.process.exe == "/usr/bin/sudo" and
        .process.process.sha256 == null and
        ordered_chain and
        (.process.ancestors[0].comm as $root |
            .process.lineage | startswith($root)))' <<<"$BIN_EVENTS" >/dev/null; then
    jq -c --arg file "$BIN_FIXTURE" '
        .[] | select(.target == $file) |
        {target, process: (if .process == null then null else {
            exe: .process.process.exe,
            sha256: .process.process.sha256,
            comm: .process.process.comm,
            ppid: .process.process.ppid,
            chain: ([.process.ancestors[], .process.process] | map({comm, pid, ppid}))
        } end)}' <<<"$BIN_EVENTS" >&2
    echo "error: the blocked binary event has the wrong executable, digest or ancestor order" >&2
    exit 1
fi
echo "  The blocked binary carried the pre-exec caller and a root-first lineage."

# The packaged unit sets PrivateTmp=yes; the drop-in above exposes the system /tmp.
TMP_FIXTURE=/tmp/zorva-tmp-fixture
sudo cp /usr/bin/true "$TMP_FIXTURE"
sudo chmod 0755 "$TMP_FIXTURE"
if sudo "$TMP_FIXTURE"; then
    echo "error: allowlist mode allowed a clean /tmp fixture without a rule" >&2
    exit 1
fi
sudo zorva-cli protect events --json | jq -e --arg file "$TMP_FIXTURE" '
    any(.[]; .kind == "execution_blocked" and .target == $file and
        .rule_name == "Fanotify.Allowlist")' >/dev/null
TMP_DIGEST="$(sha256sum "$TMP_FIXTURE" | cut -d ' ' -f 1)"
jq -n --arg digest "$TMP_DIGEST" '{kind:"sha256", value:$digest, action:"allow"}' |
    sudo curl -fsS --unix-socket /run/zorva/zorva.sock -o /dev/null \
        -H 'Content-Type: application/json' --data-binary @- http://localhost/v1/protect/rules
sudo "$TMP_FIXTURE"
echo "  Allowlist mode blocked a clean /tmp fixture and allowed it after an allow rule."

# Audit mode records a blocked verdict but lets the execution proceed.
sudo tee -a /etc/systemd/system/zorvad.service.d/policy-keys.conf >/dev/null <<'EOF'
Environment=ZORVA_PROTECTION_AUDIT_ONLY=true
EOF
sudo systemctl daemon-reload
sudo systemctl restart zorvad
for _ in $(seq 1 30); do
    if sudo zorva-cli protect status --json 2>/dev/null |
        jq -e '.engine_health.fanotify_active' >/dev/null; then
        break
    fi
    sleep 1
done
sudo zorva-cli protect status --json | jq -e '.engine_health.fanotify_active' >/dev/null
sudo "$EXEC_FIXTURE"
sudo zorva-cli protect events --json | jq -e --arg file "$EXEC_FIXTURE" '
    any(.[]; .kind == "execution_blocked" and .target == $file and
        (.summary | contains("audit")))' >/dev/null
echo "  Audit mode recorded the blocked verdict and allowed the execution."

for _ in $(seq 1 20); do
    if sudo zorva-cli protect persistence --json | jq -e 'length > 0' >/dev/null; then
        break
    fi
    sleep 1
done
sudo zorva-cli protect persistence --json | jq -e 'length > 0' >/dev/null
sudo mkdir -p /etc/xdg/autostart
printf '[Desktop Entry]\nType=Application\nHidden=true\nExec=/usr/bin/true zorva-audit-fixture\n' |
    sudo tee /etc/xdg/autostart/zorva-audit-fixture.desktop >/dev/null
found_audit=false
for _ in $(seq 1 20); do
    if sudo zorva-cli protect events --json | jq -e 'any(.[]; .kind == "persistence_changed" and
        .target == "/etc/xdg/autostart/zorva-audit-fixture.desktop" and
        (.summary | contains("Exec=/usr/bin/true zorva-audit-fixture")))' >/dev/null; then
        found_audit=true
        break
    fi
    sleep 1
done
[[ "$found_audit" == true ]]
sudo zorva-cli protect persistence --json | jq -e 'any(.[]; .vector == "user_autostart" and
    .path == "/etc/xdg/autostart/zorva-audit-fixture.desktop")' >/dev/null
if zorva-cli protect persistence --json; then
    echo "error: unprivileged user read the startup configuration baseline" >&2
    exit 1
fi
echo "  Startup configuration audit recorded the local change and exposed it to the root CLI."

REMOTE_PROTECTION

# Hotplug a QEMU USB keyboard and expect an allowlist decision. The long
# fallback interval makes this exercise the hotplug notification path.
python3 - "$RUN_DIR/client-qmp" <<'PY'
import json
import socket
import sys
import time

path = sys.argv[1]
for _ in range(100):
    try:
        sock = socket.socket(socket.AF_UNIX)
        sock.connect(path)
        break
    except OSError:
        time.sleep(0.1)
else:
    raise SystemExit("qmp connect failed")
stream = sock.makefile("rwb")

def send(obj):
    stream.write((json.dumps(obj) + "\n").encode())
    stream.flush()
    while True:
        message = json.loads(stream.readline())
        if "return" in message or "error" in message:
            return message

send({"execute": "qmp_capabilities"})
reply = send({"execute": "device_add", "arguments": {
    "driver": "usb-kbd",
    "id": "zorva-usb-fixture",
    "bus": "xhci.0",
}})
if "error" in reply:
    raise SystemExit(reply["error"].get("desc", "device_add failed"))
PY
ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 bash -s <<'REMOTE_USB_ASSERT'
set -euo pipefail
usb_found=false
for _ in $(seq 1 30); do
    if sudo zorva-cli protect events --json | jq -e '
        any(.[]; .kind == "usb_device_attached" and
            (.target | test("^0627:")) and
            (.summary | contains("decision block")))' >/dev/null; then
        usb_found=true
        break
    fi
    sleep 1
done
if [[ "$usb_found" != true ]]; then
    sudo zorva-cli protect events --json | jq -c '.[] | select(.kind == "usb_device_attached")' >&2 || true
    sudo journalctl -u zorvad --no-pager -n 50 | grep -i -E 'usb|protect' >&2 || true
    echo "error: no USB hotplug event was recorded" >&2
    exit 1
fi
echo "  USB hotplug was detected and reported as a block decision (not enforced)."
REMOTE_USB_ASSERT

echo "  Opening the installed Zorva desktop app as the device user..."
if ! ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 \
    "ZORVA_TEST_DESKTOP_VIEWS=$desktop_views bash -s" \
    < "$ROOT_DIR/tests/e2e/qemu/desktop-smoke.sh"; then
    scp "${SSH_OPTS[@]}" -P "$CLIENT_SSH_PORT" \
        fedora@127.0.0.1:/tmp/zorva-desktop-failure.png "$RUN_DIR/" || true
    exit 1
fi

echo "==> [6/6] Running end-to-end assertions (Enroll -> Detect Security Patch -> Remediate -> Re-Sync)"
ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 \
    "sudo MDM_ENROLLMENT_TOKEN=${ENROLL_TOKEN} /usr/bin/zorva-cli enroll --api-url https://management.zorva.test:8080 && sudo /usr/bin/zorva-cli sync"
ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 \
    'zorva-cli status --json' | jq -e '.device | .enrollment == "enrolled" and
        all(.spec.checks[]; .check_id != "updates.reboot_pending")' >/dev/null

ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 bash -s <<'REMOTE_ISOLATION'
set -euo pipefail
SOCKET=/run/zorva/zorva.sock
if denied="$(zorva-cli protect isolate --json 2>&1)"; then
    echo "error: unprivileged user could isolate the host" >&2
    exit 1
fi
[[ "$denied" == *'HTTP 403'* ]]
# The live SSH session resumes after local release. Always try to release on failure.
trap 'sudo zorva-cli unisolate >/dev/null' EXIT
sudo zorva-cli isolate --json | jq -e '.protection_status == "isolated"' >/dev/null
if curl -fsS --connect-timeout 3 http://10.42.0.11:80/repodata/repomd.xml -o /dev/null; then
    echo "error: isolated host reached a non-management endpoint" >&2
    exit 1
fi
if curl -fsS --connect-timeout 3 http://10.42.0.10:80/repodata/repomd.xml -o /dev/null; then
    echo "error: isolated host reached a different port on the management server" >&2
    exit 1
fi
DNS_RULE="$(sudo curl -fsS --unix-socket "$SOCKET" -H 'Content-Type: application/json' \
    --data-binary '{"kind":"fqdn","value":"management.zorva.test","action":"block"}' \
    http://localhost/v1/protect/rules | jq -er '.id')"
sudo resolvectl flush-caches
dig +tries=1 +time=3 @127.0.0.53 management.zorva.test | grep -F 'status: NXDOMAIN' >/dev/null
sudo zorva-cli protect isolate --json | jq -e '.protection_status == "isolated"' >/dev/null
if sudo zorva-cli enroll --api-url https://10.42.0.11:8080; then
    echo "error: management endpoint changed during isolation" >&2
    exit 1
fi
sudo zorva-cli sync | grep -F 'Synced: true (Enrolled)'
sudo zorva-cli unisolate --json | jq -e '.protection_status == "protected"' >/dev/null
echo "  Host isolation kept authenticated hostname-based sync available without DNS."
sudo python3 -c 'import sqlite3; db = sqlite3.connect("file:/var/lib/zorva/protection/eep.db?mode=ro", uri=True); print(db.execute("SELECT snapshot FROM agent_state").fetchone()[0])' |
    jq -e '.last_management_peer == "10.42.0.10:8080"' >/dev/null
sudo systemctl restart zorvad
for _ in $(seq 1 30); do
    if zorva-cli protect status --json | jq -e '.engine_health.ransomware_guard_active' >/dev/null; then
        break
    fi
    sleep 1
done
sudo resolvectl flush-caches
dig +tries=1 +time=3 @127.0.0.53 management.zorva.test | grep -F 'status: NXDOMAIN' >/dev/null
zorva-cli protect status --json | jq -e '.engine_health.ransomware_guard_active' >/dev/null
shopt -s nullglob
CANARIES=(/var/lib/zorva/canaries/.eep-canary-*)
[[ "${#CANARIES[@]}" -gt 0 ]]
# Touch only the disposable QA decoy, with no simulated malware.
sudo mv -- "${CANARIES[0]}" "${CANARIES[0]}.moved"
for _ in $(seq 1 20); do
    if zorva-cli protect status --json | jq -e '.protection_status == "isolated"' >/dev/null; then
        break
    fi
    sleep 1
done
zorva-cli protect status --json | jq -e '.protection_status == "isolated"' >/dev/null
if curl -fsS --connect-timeout 3 http://10.42.0.11:80/repodata/repomd.xml -o /dev/null; then
    echo "error: automatic isolation did not block the fixture endpoint" >&2
    exit 1
fi
sudo zorva-cli sync | grep -F 'Synced: true (Enrolled)'
sudo zorva-cli protect unisolate --json | jq -e '.protection_status == "protected"' >/dev/null
sudo curl -fsS --unix-socket "$SOCKET" -X DELETE "http://localhost/v1/protect/rules/$DNS_RULE" >/dev/null
sudo resolvectl flush-caches
trap - EXIT
curl -fsS --connect-timeout 3 http://10.42.0.11:80/repodata/repomd.xml -o /dev/null
echo "  The guard isolated the host and synced using its saved management address after restart."
REMOTE_ISOLATION

# Authenticate against the real owner bootstrap endpoint in the disposable VM.
BOOTSTRAP_TOKEN="$(ssh "${SSH_OPTS[@]}" -p "$SERVER_SSH_PORT" fedora@127.0.0.1 \
    'sudo journalctl -u mdm-api --no-pager -o cat' |
    sed -nE 's/.*setup\?token=([a-zA-Z0-9_-]+).*/\1/p' | tail -n 1)"
[[ -n "$BOOTSTRAP_TOKEN" ]]
ADMIN_PUBLIC_KEY="$(cut -d ' ' -f 2 "$RUN_DIR/id_ed25519.pub" |
    base64 --decode | tail -c 32 | base64 --wrap=0)"
jq -n --arg token "$BOOTSTRAP_TOKEN" --arg key "$ADMIN_PUBLIC_KEY" '{
    token: $token,
    email: "vm-admin@example.test",
    display_name: "VM Test Administrator",
    credential_id: "vm-admin",
    public_key_b64: $key
}' | api_curl -fsS -o "$RUN_DIR/bootstrap.json" --dump-header "$RUN_DIR/bootstrap.headers" \
    -H 'Content-Type: application/json' --data-binary @- "$API_URL/api/v1/auth/bootstrap"
sed -nE 's/^[Ss]et-[Cc]ookie: (mdm_session=[^;]+).*/Cookie: \1/p' \
    "$RUN_DIR/bootstrap.headers" > "$RUN_DIR/admin.header"
[[ -s "$RUN_DIR/admin.header" ]]
unset BOOTSTRAP_TOKEN

admin_get() {
    api_curl -fsS -H "@$RUN_DIR/admin.header" "$API_URL$1"
}

MESH_ADDRESS="$(admin_get '/api/v1/mesh/nodes' | jq -er '.[0].ipv4_cgnat')"
ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 bash -s "$MESH_ADDRESS" <<'REMOTE_MESH'
set -euo pipefail
MESH_STATUS="$(zorva-cli net status --json)"
zorva-cli cert status --json | jq -e '.within_validity_period and (.serial_hex | length > 0)' >/dev/null
if ! jq -e --arg address "$1" '.compliant and .ipv4_cgnat == $address' <<<"$MESH_STATUS" >/dev/null; then
    echo "$MESH_STATUS" >&2
    exit 1
fi
ip -j -4 address show dev wg-mdm0 |
    jq -e --arg address "$1" 'any(.[].addr_info[]; .local == $address)' >/dev/null
[[ "$(sudo wg show wg-mdm0 listen-port)" == "51820" ]]
[[ "$(sudo stat -c '%a' /var/lib/zorva/state.mesh.key)" == "600" ]]
echo "  The packaged agent registered and applied its signed mesh map over authenticated sync."
REMOTE_MESH

# Assign just the report-only update check for this isolated fixture.
DEVICE_ID="$(admin_get '/api/v1/devices' | jq -er '.devices[0].id')"
CSRF_TOKEN="$(jq -er '.csrf_token' "$RUN_DIR/bootstrap.json")"
jq -n '{checks: [{
    check_id: "updates.security_pending",
    mode: "report",
    params: {max_age_days: 0}
}]}' | api_curl -fsS -o /dev/null -X PUT -H "@$RUN_DIR/admin.header" \
    -H "X-CSRF-Token: $CSRF_TOKEN" -H 'Content-Type: application/json' \
    --data-binary @- "$API_URL/api/v1/devices/$DEVICE_ID/spec"

# The first sync fetches and evaluates signed policy. The next sends its results.
ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 \
    'sudo zorva-cli sync && sudo zorva-cli sync'

DEVICES_JSON="$(admin_get "/api/v1/devices?needs_security_patches=true")"
DEVICE_ID="$(echo "$DEVICES_JSON" | jq -r '.devices[0].id')"
SEC_COUNT="$(echo "$DEVICES_JSON" | jq -r '.devices[0].status.package_summary.security_updates_count')"
HIGHEST_SEV="$(echo "$DEVICES_JSON" | jq -r '.devices[0].status.package_summary.highest_severity')"
COMPLIANT="$(echo "$DEVICES_JSON" | jq -r '.devices[0].status.compliant')"

echo "  Enrolled device: $DEVICE_ID (security_updates=$SEC_COUNT, severity=$HIGHEST_SEV, compliant=$COMPLIANT)"
if [[ "$SEC_COUNT" != "1" ]]; then
    echo "--- Diagnostics: GET /api/v1/devices ---"
    admin_get "/api/v1/devices" | jq .
    echo "--- Diagnostics: client dnf5 advisory info --security --available --json ---"
    ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 \
        "sudo dnf5 advisory info --security --available --json || true"
    echo "--- Diagnostics: client zorvad logs ---"
    ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 \
        "sudo journalctl -u zorvad --no-pager -n 30 || true"
    exit 1
fi
[[ -n "$DEVICE_ID" && "$DEVICE_ID" != "null" ]]
[[ "$SEC_COUNT" == "1" ]]
[[ "$HIGHEST_SEV" == "important" ]]
[[ "$COMPLIANT" == "false" ]]

ADV_JSON="$(admin_get "/api/v1/devices/${DEVICE_ID}/packages?security_only=true")"
ADV_ID="$(echo "$ADV_JSON" | jq -r '.security_advisories[0].id')"
ADV_CVE="$(echo "$ADV_JSON" | jq -r '.security_advisories[0].cves[0]')"
echo "  Detected advisory: $ADV_ID ($ADV_CVE)"
[[ "$ADV_ID" == "FEDORA-TEST-2026-0001" ]]
[[ "$ADV_CVE" == "CVE-2026-00001" ]]

echo "  Applying security patch inside Client VM and re-syncing..."
ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 \
    "sudo dnf5 upgrade -y --nogpgcheck hatos-test-pkg && sudo zorva-cli sync && sudo zorva-cli sync"

AFTER_JSON="$(admin_get "/api/v1/devices/${DEVICE_ID}")"
AFTER_SEC="$(echo "$AFTER_JSON" | jq -r '.status.package_summary.security_updates_count')"
AFTER_COMPLIANT="$(echo "$AFTER_JSON" | jq -r '.status.compliant')"
echo "  Post-patch state: security_updates=$AFTER_SEC, compliant=$AFTER_COMPLIANT"
[[ "$AFTER_SEC" == "0" ]]
[[ "$AFTER_COMPLIANT" == "true" ]]

api_curl -fsS "$API_URL/devices/$DEVICE_ID" | grep -F '<title>Zorva</title>' >/dev/null

admin_get "/api/v1/devices/$DEVICE_ID/protection/events" |
    jq -e '[.[] | select(.kind == "file_quarantined" and
        .target == "/var/lib/zorva/downloads/protection-event-fixture.txt" and .process == null)] |
        length == 1' >/dev/null
admin_get "/api/v1/devices/$DEVICE_ID/protection/events" |
    jq -e 'any(.[]; .kind == "execution_blocked" and
        .target == "/var/lib/zorva/downloads/exec-test/exec-fixture.sh") and
        any(.[]; .kind == "persistence_changed" and
        .target == "/etc/xdg/autostart/zorva-audit-fixture.desktop" and
        .summary == "Linux startup or scheduled configuration changed")' >/dev/null
admin_get "/api/v1/devices/$DEVICE_ID/protection/events" |
    jq -e 'any(.[]; .kind == "network_fqdn_blocked" and .target == "blocked.zorva.test")' >/dev/null
admin_get "/api/v1/devices/$DEVICE_ID/protection/events" |
    jq -e 'any(.[]; .kind == "ransomware_canary_tripped" and
        (.target | startswith("/var/lib/zorva/canaries/.eep-canary-")))' >/dev/null
admin_get "/api/v1/devices/$DEVICE_ID/protection/events" |
    jq -e 'any(.[]; .kind == "suspicious_process_chain" and .rule_name == "dev_shm_execution"
        and .process == null and .summary == "Suspicious process execution detected"
        and (.target | contains("zproc.")))' >/dev/null
echo "  Queued protection event delivered once over authenticated sync."

admin_get "/api/v1/devices/$DEVICE_ID" |
    jq -e '.status.protection_summary == {signed_feed_version:1, quarantined_count:0}' >/dev/null
REPORT_QUARANTINE_ID="$(ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 bash -s <<'REMOTE_QUARANTINE_REPORT'
set -euo pipefail
fixture=/var/lib/zorva/report-quarantine-eicar.com
printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' | sudo tee "$fixture" >/dev/null
id="$(sudo zorva-cli protect scan "$fixture" --quarantine --json | jq -er '.quarantined_id')"
sudo zorva-cli sync >/dev/null
printf '%s\n' "$id"
REMOTE_QUARANTINE_REPORT
)"
admin_get "/api/v1/devices/$DEVICE_ID" |
    jq -e '.status.protection_summary == {signed_feed_version:1, quarantined_count:1}' >/dev/null
ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 bash -s "$REPORT_QUARANTINE_ID" <<'REMOTE_QUARANTINE_RESTORE'
set -euo pipefail
sudo zorva-cli protect quarantine restore "$1" >/dev/null
sudo rm -- /var/lib/zorva/report-quarantine-eicar.com
sudo zorva-cli sync >/dev/null
REMOTE_QUARANTINE_RESTORE
admin_get "/api/v1/devices/$DEVICE_ID" |
    jq -e '.status.protection_summary == {signed_feed_version:1, quarantined_count:0}' >/dev/null
echo "  Authenticated sync reported the signed feed version and updated the quarantine count after restore."

ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 bash -s <<'REMOTE_TRIAGE'
set -euo pipefail
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
sudo zorva-cli triage --output "$work/triage.tar.gz" >/dev/null
if sudo zorva-cli triage --output "$work/triage.tar.gz" >/dev/null 2>&1; then
    echo "error: triage overwrote an existing archive" >&2
    exit 1
fi
[[ "$(stat -c %a "$work/triage.tar.gz")" == 600 ]]
[[ "$(stat -c %U "$work/triage.tar.gz")" == root ]]
sudo tar -xzf "$work/triage.tar.gz" -C "$work"
cd "$work"
sudo sha256sum -c SHA256SUMS >/dev/null
for artifact in processes.jsonl network-sockets.txt kernel-modules.txt persistence.json \
    nftables.txt protection-events.json quarantine.json agent-journal.txt collection-errors.txt; do
    sudo test -f "$artifact"
done
sudo python3 -c 'import json; assert isinstance(json.load(open("protection-events.json")), list)'
REMOTE_TRIAGE
echo "  The packaged CLI wrote a private, checksum-verified triage archive inside the guest."


COMMANDS_PATH="/api/v1/devices/$DEVICE_ID/commands"
queue_isolation_command() {
    jq -n --arg kind "$1" '{kind: $kind}' |
        api_curl -fsS -H "@$RUN_DIR/admin.header" -H "X-CSRF-Token: $CSRF_TOKEN" \
            -H 'Content-Type: application/json' --data-binary @- "$API_URL$COMMANDS_PATH" |
        jq -er '.payload.command_id'
}
wait_for_command() {
    local lifecycle
    for _ in $(seq 1 45); do
        lifecycle="$(admin_get "$COMMANDS_PATH" |
            jq -r --arg id "$1" '.[] | select(.payload.command_id == $id) | .lifecycle')"
        case "$lifecycle" in
            succeeded) return 0 ;;
            failed|expired) break ;;
        esac
        sleep 1
    done
    echo "Command $1 did not succeed (lifecycle: $lifecycle)" >&2
    return 1
}

# Run the assertions in the guest while the host's SSH traffic is blocked.
ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 'sudo bash -s' <<'REMOTE_COMMAND_SETUP'
set -euo pipefail
cat >/run/zorva-remote-command-test.sh <<'REMOTE_COMMAND_TEST'
set -euo pipefail
trap 'curl -fsS --unix-socket /run/zorva/zorva.sock -H "Content-Type: application/json" --data-binary "{\"isolated\":false}" http://localhost/v1/protect/isolation >/dev/null' EXIT

wait_for_status() {
    for _ in $(seq 1 45); do
        curl -fsS --unix-socket /run/zorva/zorva.sock -X POST http://localhost/v1/sync |
            jq -e '.remote_synced' >/dev/null
        if curl -fsS --unix-socket /run/zorva/zorva.sock http://localhost/v1/protect/status |
            jq -e --arg status "$1" '.protection_status == $status' >/dev/null; then
            curl -fsS --unix-socket /run/zorva/zorva.sock -X POST http://localhost/v1/sync |
                jq -e '.remote_synced' >/dev/null
            return 0
        fi
        sleep 1
    done
    return 1
}

fixture=http://10.42.0.11:80/repodata/repomd.xml
wait_for_status isolated
if curl -fsS --max-time 3 "$fixture" -o /dev/null; then
    echo "Remote isolation did not block the fixture endpoint" >&2
    exit 1
fi
wait_for_status protected
curl -fsS --max-time 3 "$fixture" -o /dev/null
touch /run/zorva-remote-command-test.passed
trap - EXIT
REMOTE_COMMAND_TEST
systemd-run --unit=zorva-remote-command-test /bin/bash /run/zorva-remote-command-test.sh
REMOTE_COMMAND_SETUP

ISOLATE_ID="$(queue_isolation_command isolate_host)"
ANONYMOUS_RESULT="$(api_curl -sS -o /dev/null -w '%{http_code}' \
    -H 'Content-Type: application/json' --data-binary '{"lifecycle":"succeeded"}' \
    "$API_URL$COMMANDS_PATH/$ISOLATE_ID/result")"
[[ "$ANONYMOUS_RESULT" == "401" ]]
wait_for_command "$ISOLATE_ID"
for _ in $(seq 1 20); do
    if admin_get "/api/v1/devices/$DEVICE_ID" |
        jq -e '.status.protection_state == "isolated"' >/dev/null; then break; fi
    sleep 1
done
admin_get "/api/v1/devices/$DEVICE_ID" | jq -e '.status.protection_state == "isolated"' >/dev/null
wait_for_command "$(queue_isolation_command release_isolation)"
ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 \
    'for _ in $(seq 1 10); do test ! -f /run/zorva-remote-command-test.passed || exit 0; sleep 1; done
     sudo journalctl -u zorva-remote-command-test --no-pager; exit 1'
admin_get "/api/v1/devices/$DEVICE_ID" | jq -e '.status.protection_state == "protected"' >/dev/null
echo "  Signed administrator commands isolated and released the client over authenticated sync."

# The server guest also runs an enrolled agent to serve the private HTTP fixture.
PEER_INITIAL_RPM="${ZORVA_TEST_PREVIOUS_AGENT_RPM:-$AGENT_RPM}"
PEER_UNIT=zorvad
if [[ -n "${ZORVA_TEST_PREVIOUS_AGENT_RPM:-}" ]]; then
    PEER_UNIT=mdm-serviced
fi
scp "${SSH_OPTS[@]}" -P "$SERVER_SSH_PORT" "$PEER_INITIAL_RPM" "$RUN_DIR/https-ca.pem" fedora@127.0.0.1:/tmp/
ssh "${SSH_OPTS[@]}" -p "$SERVER_SSH_PORT" fedora@127.0.0.1 bash -s \
    "${PEER_INITIAL_RPM##*/}" "$PEER_UNIT" "$TRUSTED_POLICY_KEYS" \
    "${E2E_PEER_READY_ATTEMPTS:-60}" <<'REMOTE_MESH_PEER'
set -euo pipefail
sudo dnf5 --setopt=max_parallel_downloads=1 -y install "/tmp/$1" wireguard-tools nftables \
    xorg-x11-server-Xvfb xdotool xclip glib2 dejavu-sans-fonts
sudo install -m 0644 /tmp/https-ca.pem /etc/mdm-e2e-ca.pem
echo '10.42.0.10 management.zorva.test' | sudo tee -a /etc/hosts >/dev/null
peer_drop_in="/etc/systemd/system/$2.service.d"
sudo mkdir -p "$peer_drop_in"
sudo tee "$peer_drop_in/mesh.conf" >/dev/null <<EOF
[Service]
Environment=MDM_HOSTNAME=mesh-peer
Environment=ZORVA_TLS_CA_PATH=/etc/mdm-e2e-ca.pem
Environment=ZORVA_MESH_ENDPOINT=10.42.0.10:51820
Environment=MDM_COLLECT_PACKAGES=false
EOF
sudo systemctl daemon-reload
if [[ "$2" == mdm-serviced ]]; then
    printf '[Service]\nEnvironment=MDM_POLICY_TRUSTED_KEYS=%s\n' "$3" |
        sudo tee "$peer_drop_in/policy-keys.conf" >/dev/null
fi
sudo systemctl enable --now "$2"
peer_socket=/run/zorva/zorva.sock
if [[ "$2" == mdm-serviced ]]; then peer_socket=/run/mdm-serviced/ipc.sock; fi
for _ in $(seq 1 "$4"); do
    if [[ -S "$peer_socket" ]] && systemctl is-active --quiet "$2"; then exit 0; fi
    sleep 1
done
echo "error: mesh peer $2 did not open $peer_socket" >&2
systemctl show "$2" -p ActiveState -p SubState -p Result -p NRestarts >&2
sudo journalctl -u "$2" -b --no-pager -n 60 >&2
exit 1
REMOTE_MESH_PEER

if [[ -n "${ZORVA_TEST_PREVIOUS_AGENT_RPM:-}" ]]; then
    scp "${SSH_OPTS[@]}" -P "$SERVER_SSH_PORT" "$AGENT_RPM" fedora@127.0.0.1:/tmp/
    ssh "${SSH_OPTS[@]}" -p "$SERVER_SSH_PORT" fedora@127.0.0.1 bash -s -- \
        "${AGENT_RPM##*/}" "$ENROLL_TOKEN" < "$ROOT_DIR/tests/e2e/qemu/agent-upgrade.sh"
else
# The peer trusts the policy keys from the code, without a local signing-key drop-in.
create_peer_code() {
    api_curl -fsS -H "@$RUN_DIR/admin.header" -H "X-CSRF-Token: $CSRF_TOKEN" \
        -H 'Content-Type: application/json' \
        --data '{"max_uses":1,"api_url":"https://management.zorva.test:8080","default_pack_id":"essentials"}' \
        "$API_URL/api/v1/enrollment-codes"
}
create_peer_code > "$RUN_DIR/peer-enrollment.json"
jq -er '.compact_code' "$RUN_DIR/peer-enrollment.json" > "$RUN_DIR/peer-enrollment.code"
python3 - "$RUN_DIR/peer-enrollment.code" > "$RUN_DIR/peer-enrollment-bad.code" <<'PYTHON'
import base64
import json
import pathlib
import sys

encoded = pathlib.Path(sys.argv[1]).read_text().strip().split(":", 1)[1]
bundle = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
bundle["ca_fingerprint_sha256"] = "00" * 32
print("mdm-enroll:" + base64.urlsafe_b64encode(json.dumps(bundle).encode()).decode().rstrip("="))
PYTHON
if ssh "${SSH_OPTS[@]}" -p "$SERVER_SSH_PORT" fedora@127.0.0.1 'sudo zorva-cli enroll -' \
    < "$RUN_DIR/peer-enrollment-bad.code" > "$RUN_DIR/peer-enrollment-bad.log" 2>&1; then
    echo "error: packaged agent accepted the wrong enrollment CA fingerprint" >&2
    exit 1
fi
grep -F 'CA fingerprint does not match' "$RUN_DIR/peer-enrollment-bad.log" >/dev/null
chmod 600 "$RUN_DIR/peer-enrollment.code"
scp "${SSH_OPTS[@]}" -p -P "$SERVER_SSH_PORT" "$RUN_DIR/peer-enrollment.code" \
    fedora@127.0.0.1:peer-enrollment.code
ssh "${SSH_OPTS[@]}" -p "$SERVER_SSH_PORT" fedora@127.0.0.1 bash -s -- peer-enrollment.code \
    < "$ROOT_DIR/tests/e2e/qemu/desktop-smoke.sh"
fi
ssh "${SSH_OPTS[@]}" -p "$SERVER_SSH_PORT" fedora@127.0.0.1 'sudo systemctl restart zorvad &&
     for attempt in $(seq 1 20); do
         if zorva-cli status --json >/dev/null 2>&1; then exec sudo zorva-cli sync --json; fi
         sleep 1
     done
     exit 1' |
    jq -e '.remote_synced' >/dev/null
if [[ -z "${ZORVA_TEST_PREVIOUS_AGENT_RPM:-}" ]]; then
    code_id="$(jq -er '.code_id' "$RUN_DIR/peer-enrollment.json")"
    admin_get /api/v1/enrollment-codes |
        jq -e --arg id "$code_id" 'any(.[]; .code_id == $id and .used_count == 1 and .compact_code == null)' >/dev/null
    echo "  The packaged mesh peer rejected a mismatched CA and enrolled with a single-use code."
fi

NODES="$(admin_get '/api/v1/mesh/nodes')"
MESH_TARGET="$(jq -er '.[] | select(.magic_dns_label == "mesh-peer").device_id' <<<"$NODES")"
MESH_TARGET_ADDR="$(jq -er '.[] | select(.magic_dns_label == "mesh-peer").ipv4_cgnat' <<<"$NODES")"
mesh_admin() {
    local route="$1"
    shift
    api_curl -fsS -o /dev/null -H "@$RUN_DIR/admin.header" -H "X-CSRF-Token: $CSRF_TOKEN" \
        -H 'Content-Type: application/json' "$@" "$API_URL/api/v1/mesh/$route"
}
jq -n --arg target "$MESH_TARGET" '{resource_id:"vm-http",name:"Private fixture",kind:"node",target:$target}' |
    mesh_admin resources --data-binary @-
jq -n '{grant_id:"vm-http",name:"Private web service",destination_resources:["vm-http"],
    ports:["tcp:80","tcp:8443"],posture:{require_checks:["updates.security_pending"]}}' |
    mesh_admin grants --data-binary @-
sync_mesh_peers() {
    ssh "${SSH_OPTS[@]}" -p "$SERVER_SSH_PORT" fedora@127.0.0.1 'sudo zorva-cli sync'
    ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 'sudo zorva-cli sync'
}
sync_mesh_peers
ssh "${SSH_OPTS[@]}" -p "$SERVER_SSH_PORT" fedora@127.0.0.1 sudo bash -s \
    "$MESH_TARGET_ADDR" <<'REMOTE_MESH_TLS'
set -euo pipefail
umask 077
TLS_DIR="$(mktemp -d /run/zorva-mesh-tls.XXXXXX)"
openssl genpkey -algorithm ED25519 -out "$TLS_DIR/key.pem"
# The Ed25519 SPKI contains a fixed prefix followed by the 32-byte public key.
KEY_B64="$(openssl pkey -in "$TLS_DIR/key.pem" -pubout -outform DER | tail -c 32 | base64 -w0)"
if denied="$(runuser -u fedora -- zorva-cli cert issue mesh-peer.mesh.internal \
    --public-key-b64 "$KEY_B64" --ttl-hours 1 --json 2>&1)"; then
    echo "error: an unprivileged user could issue a mesh certificate" >&2
    exit 1
fi
[[ "$denied" == *'HTTP 403'* ]]
zorva-cli cert issue mesh-peer.mesh.internal --public-key-b64 "$KEY_B64" --ttl-hours 1 --json \
    >"$TLS_DIR/certificate.json"
jq -er '.cert_pem' "$TLS_DIR/certificate.json" >"$TLS_DIR/cert.pem"
jq -er '.ca_pem' "$TLS_DIR/certificate.json" >/run/zorva-mesh-ca.pem
openssl verify -CAfile /run/zorva-mesh-ca.pem -purpose sslserver \
    -verify_hostname mesh-peer.mesh.internal "$TLS_DIR/cert.pem"
systemd-run --unit=zorva-test-mesh-tls --property=WorkingDirectory=/srv/hatos-test-repo \
    /usr/bin/openssl s_server -quiet -WWW -accept "$1:8443" \
        -cert "$TLS_DIR/cert.pem" -key "$TLS_DIR/key.pem"
REMOTE_MESH_TLS
ssh "${SSH_OPTS[@]}" -p "$SERVER_SSH_PORT" fedora@127.0.0.1 'sudo cat /run/zorva-mesh-ca.pem' >"$RUN_DIR/mesh-ca.pem"
scp "${SSH_OPTS[@]}" -P "$CLIENT_SSH_PORT" "$RUN_DIR/mesh-ca.pem" fedora@127.0.0.1:/tmp/e2e-mesh-ca.pem
ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 bash -s "$MESH_TARGET_ADDR" <<'REMOTE_MESH_TRAFFIC'
set -euo pipefail
ip route get "$1" | grep -F 'dev wg-mdm0'
sudo nft list chain inet zorva output_wg >/dev/null
if sudo nft list table inet mdm_mesh >/dev/null 2>&1; then
    echo "error: mesh still uses its legacy firewall table" >&2
    exit 1
fi
SOCKET=/run/zorva/zorva.sock
RULES_URL=http://localhost/v1/protect/rules
RULE_ID="$(sudo curl -fsS --unix-socket "$SOCKET" -H 'Content-Type: application/json' \
    --data '{"kind":"ip","value":"192.0.2.42","action":"block"}' "$RULES_URL" | jq -er '.id')"
sudo nft list chain inet zorva output_wg >/dev/null
sudo zorva-cli sync >/dev/null
sudo nft list set inet zorva blocked_ipv4 | grep -F '192.0.2.42' >/dev/null
sudo curl -fsS --unix-socket "$SOCKET" -X DELETE "$RULES_URL/$RULE_ID" >/dev/null
echo "  Protection and mesh updates preserved each other's firewall rules."
[[ "$(dig +short +tries=1 +time=3 @127.0.0.53 mesh-peer.mesh.internal A)" == "$1" ]]
curl -fsS --retry 3 --retry-all-errors --max-time 4 http://mesh-peer.mesh.internal:80/repodata/repomd.xml -o /dev/null
curl -fsS --cacert /tmp/e2e-mesh-ca.pem --retry 3 --retry-all-errors --max-time 4 \
    https://mesh-peer.mesh.internal:8443/repodata/repomd.xml -o /dev/null
if curl -fsS --cacert /tmp/e2e-mesh-ca.pem --resolve "wrong.mesh.internal:8443:$1" \
    --max-time 4 https://wrong.mesh.internal:8443/repodata/repomd.xml -o /dev/null; then
    echo "Private TLS unexpectedly accepted a name absent from the certificate" >&2
    exit 1
else
    [[ "$?" == "60" ]]
fi
if curl -ksS --max-time 2 "https://$1:8080/healthz" -o /dev/null; then
    echo "The private web grant allowed traffic to an additional port" >&2
    exit 1
fi
REMOTE_MESH_TRAFFIC
if [[ "${ZORVA_TEST_RELAY:-0}" == 1 ]]; then
    scp "${SSH_OPTS[@]}" -P "$SERVER_SSH_PORT" \
        "$ROOT_DIR/tests/e2e/qemu/relay-tls-proxy.py" fedora@127.0.0.1:/tmp/
    ssh "${SSH_OPTS[@]}" -p "$SERVER_SSH_PORT" fedora@127.0.0.1 sudo bash -s <<'REMOTE_RELAY'
set -euo pipefail
umask 077
if systemctl is-active --quiet mdm-relay; then
    echo "error: the relay started without an administrator configuration" >&2
    exit 1
fi
printf 'ZORVA_RELAY_TICKET_KEY=%s\n' "$(openssl rand -base64 32)" >/etc/zorva/relay.env
cat /etc/zorva/relay.env >>/etc/zorva/server.env
systemctl restart mdm-api
systemctl enable --now mdm-relay
systemd-run --unit=zorva-test-relay-tls /usr/bin/python3 /tmp/relay-tls-proxy.py
curl -fsS --retry 20 --retry-all-errors --retry-delay 1 --max-time 2 \
    --cacert /etc/mdm-e2e-ca.pem --resolve management.zorva.test:443:10.42.0.10 \
    https://management.zorva.test/healthz >/dev/null
REMOTE_RELAY
    for port in "$SERVER_SSH_PORT" "$CLIENT_SSH_PORT"; do
        ssh "${SSH_OPTS[@]}" -p "$port" fedora@127.0.0.1 sudo bash -s <<'REMOTE_RELAY_AGENT'
set -euo pipefail
mkdir -p /etc/systemd/system/zorvad.service.d
cat >/etc/systemd/system/zorvad.service.d/relay.conf <<'RELAY_CONFIG'
[Service]
Environment=ZORVA_MESH_RELAY_URL=https://management.zorva.test
RELAY_CONFIG
nft add table inet zorva_test_no_direct
nft 'add chain inet zorva_test_no_direct output { type filter hook output priority -10; policy accept; }'
nft add rule inet zorva_test_no_direct output ip daddr 10.42.0.0/24 udp dport 51820 drop
systemctl daemon-reload
systemctl restart zorvad
for _ in $(seq 1 20); do
    if [[ -S /run/zorva/zorva.sock ]]; then break; fi
    sleep 1
done
REMOTE_RELAY_AGENT
    done
    sync_mesh_peers
    ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 bash -s <<'REMOTE_RELAY_TRAFFIC'
set -euo pipefail
sudo wg show wg-mdm0 endpoints | grep -E '127\.0\.0\.1:[0-9]+'
curl -fsS --cacert /tmp/e2e-mesh-ca.pem --retry 3 --retry-all-errors --max-time 8 \
    https://mesh-peer.mesh.internal:8443/repodata/repomd.xml -o /dev/null
REMOTE_RELAY_TRAFFIC
    echo "  Verified private HTTPS through the authenticated relay with direct WireGuard UDP blocked."
fi
# The next sync reports the mesh configuration applied during the previous sync.
ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 'sudo zorva-cli sync'
admin_get "/api/v1/devices/$DEVICE_ID" |
    jq -e '.status.mesh_state == "configured" and .status.protection_state == "protected"' >/dev/null
mesh_admin grants/vm-http -X DELETE
sync_mesh_peers
ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 bash -s "$MESH_TARGET_ADDR" <<'REMOTE_MESH_REVOKED'
set -euo pipefail
[[ -z "$(sudo wg show wg-mdm0 peers)" ]]
dig +tries=1 +time=3 @127.0.0.53 mesh-peer.mesh.internal A |
    grep -F 'status: NXDOMAIN'
if curl -fsS --max-time 2 "http://$1:80/repodata/repomd.xml" -o /dev/null; then
    echo "The revoked grant still allowed HTTP traffic" >&2
    exit 1
fi
REMOTE_MESH_REVOKED
ssh "${SSH_OPTS[@]}" -p "$SERVER_SSH_PORT" fedora@127.0.0.1 \
    'test -z "$(sudo wg show wg-mdm0 peers)" && sudo systemctl stop zorva-test-mesh-tls zorvad'
echo "  Two enrolled peers passed private HTTP and verified HTTPS through MagicDNS and removed access and the DNS name after grant revocation."

# Exercise the built-in baselines after the mesh and remediation scenarios.
ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 \
    'if systemctl is-active --quiet firewalld; then sudo systemctl stop firewalld; fi'
for pack in essentials recommended strict; do
    if ! assignment="$(jq -n --arg pack "$pack" '{pack_id:$pack}' |
        api_curl --fail-with-body -sS -H "@$RUN_DIR/admin.header" -H "X-CSRF-Token: $CSRF_TOKEN" \
        \
    -X PUT -H 'Content-Type: application/json' \
            --data-binary @- "$API_URL/api/v1/devices/$DEVICE_ID/assignment")"; then
        printf 'Could not assign %s: %s\n' "$pack" "$assignment" >&2
        exit 1
    fi
    expected="$(jq -Ser --arg pack "$pack" 'select(.pack_id == $pack) | .resolved_checks |
        select(length > 0 and all(.[]; .auto_confirm == false and .confirmed == false)) |
        sort_by(.check_id)' <<<"$assignment")"
    if ! ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 'sudo zorva-cli sync'; then
        ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 \
            'sudo journalctl -u zorvad --no-pager -n 25'
        exit 1
    fi
    actual="$(ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 'zorva-cli status --json' |
        jq -Ser '.device.spec.checks | sort_by(.check_id)')"
    [[ "$actual" == "$expected" ]]
    ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 'sudo zorva-cli checks run --json' |
        jq -e 'any(.results[]; .check_id == "firewall.enabled" and .status == "fail" and
            (.enforcement.previewed.changes | length > 0))' >/dev/null
    ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 \
        '! systemctl is-active --quiet firewalld'
    echo "  $pack pack arrived over signed sync and previewed firewall enforcement."
done
invalid_status="$(api_curl -sS -o "$RUN_DIR/invalid-pack-assignment.json" -w '%{http_code}' \
    -H "@$RUN_DIR/admin.header" -H "X-CSRF-Token: $CSRF_TOKEN" -X PUT -H 'Content-Type: application/json' \
    --data '{"pack_id":"strict","overrides":[{"check_id":"firewall.enabled","params":{"invalid_test_parameter":true}}]}' \
    "$API_URL/api/v1/devices/$DEVICE_ID/assignment")"
[[ "$invalid_status" == 422 ]]
jq -e '.detail | contains("invalid_test_parameter")' "$RUN_DIR/invalid-pack-assignment.json" >/dev/null
confirm_firewall_enforcement() {
    api_curl -fsS -H "@$RUN_DIR/admin.header" -H "X-CSRF-Token: $CSRF_TOKEN" \
        -H 'Content-Type: application/json' --data '{}' \
        "$API_URL/api/v1/devices/$DEVICE_ID/checks/firewall.enabled/confirm-enforcement" |
        jq -e '.check_id == "firewall.enabled" and .confirmed' >/dev/null
}

# Force remediation to fail on a real systemd unit, then clear the fault.
ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 \
    'sudo systemctl mask --runtime firewalld'
confirm_firewall_enforcement
ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 'sudo zorva-cli sync && zorva-cli status --json' |
    sed -n '/^{/,$p' | jq -e '.device.spec.checks | any(.check_id == "firewall.enabled" and .confirmed)' >/dev/null
echo "  Firewall enforcement confirmation arrived over signed sync."

ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 bash -s <<'REMOTE_BREAKER'
set -euo pipefail
for attempt in 1 2 3; do
    result="$(sudo zorva-cli checks run --json)"
done
jq -e 'any(.results[]; .check_id == "firewall.enabled" and .enforcement == "suspended")' <<<"$result"
sudo systemctl unmask --runtime firewalld
sudo zorva-cli checks run --json |
    jq -e 'any(.results[]; .check_id == "firewall.enabled" and .enforcement == "suspended")'
! systemctl is-active --quiet firewalld
REMOTE_BREAKER

api_curl -fsS -H "@$RUN_DIR/admin.header" -H "X-CSRF-Token: $CSRF_TOKEN" \
    -X PUT -H 'Content-Type: application/json' --data '{"pack_id":"essentials"}' \
    "$API_URL/api/v1/devices/$DEVICE_ID/assignment" >/dev/null
ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 \
    'sudo zorva-cli sync >&2 && sudo zorva-cli checks run --json' |
    jq -e 'any(.results[]; .check_id == "firewall.enabled" and .enforcement.previewed)' >/dev/null
confirm_firewall_enforcement
ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 bash -s <<'REMOTE_FIREWALL_CONFIRMED'
set -euo pipefail
sudo zorva-cli sync
if ! systemctl is-active --quiet firewalld; then
    sudo zorva-cli checks list --json |
        jq '.results[] | select(.check_id == "firewall.enabled")' >&2
    sudo systemctl status --no-pager firewalld >&2 || true
    exit 1
fi
sudo systemctl stop firewalld
REMOTE_FIREWALL_CONFIRMED
echo "  Firewall enforcement stayed suspended until a new pack was previewed and confirmed."

api_curl -fsS -H "@$RUN_DIR/admin.header" "$API_URL/api/v1/fleet/compliance" |
    jq -e '.total_devices >= 2 and
        ((.counts_by_state | values | add) == .total_devices) and
        (.fleet_score >= 0 and .fleet_score <= 100)' >/dev/null
echo "  The PostgreSQL fleet compliance report included the enrolled devices."

api_curl -fsS -H "@$RUN_DIR/admin.header" "$API_URL/api/v1/reports/compliance?format=csv" \
    -o "$RUN_DIR/fleet-compliance.csv"
grep -F "$DEVICE_ID,fedora45-client-vm,essentials," "$RUN_DIR/fleet-compliance.csv" >/dev/null
api_curl -fsS -H "@$RUN_DIR/admin.header" "$API_URL/api/v1/reports/compliance?format=pdf" \
    -o "$RUN_DIR/fleet-compliance.pdf"
grep -aF '%PDF-1.4' "$RUN_DIR/fleet-compliance.pdf" >/dev/null
grep -aF 'fedora45-client-vm | pack=essentials' "$RUN_DIR/fleet-compliance.pdf" >/dev/null
echo "  The packaged server exported the enrolled client and its assigned pack in CSV and PDF."

create_pack_body='{"id":"vm-custom","name":"VM Custom","description":"VM fixture","version":"1.0.0","copy_from":"essentials"}'
api_curl -fsS -H "@$RUN_DIR/admin.header" -H "X-CSRF-Token: $CSRF_TOKEN" \
    -H 'Content-Type: application/json' --data "$create_pack_body" "$API_URL/api/v1/packs" |
    jq -e '.id == "vm-custom" and (.builtin | not) and (.entries | length > 1)' >/dev/null
update_pack_body='{"name":"VM Custom","description":"VM fixture","version":"1.1.0","entries":[{"check_id":"firewall.enabled","mode":"report"}]}'
invalid_pack_body="$(jq -c '.entries[0].params = {invalid_test_parameter: true}' <<<"$update_pack_body")"
invalid_pack_status="$(api_curl -sS -o "$RUN_DIR/invalid-custom-pack.json" -w '%{http_code}' \
    -H "@$RUN_DIR/admin.header" -H "X-CSRF-Token: $CSRF_TOKEN" -X PUT \
    -H 'Content-Type: application/json' --data "$invalid_pack_body" "$API_URL/api/v1/packs/vm-custom")"
[[ "$invalid_pack_status" == 422 ]]
jq -e '.detail | contains("invalid_test_parameter")' "$RUN_DIR/invalid-custom-pack.json" >/dev/null
api_curl -fsS -H "@$RUN_DIR/admin.header" -H "X-CSRF-Token: $CSRF_TOKEN" -X PUT \
    -H 'Content-Type: application/json' --data "$update_pack_body" "$API_URL/api/v1/packs/vm-custom" |
    jq -e '.version == "1.1.0" and (.entries | length == 1)' >/dev/null
api_curl -fsS -H "@$RUN_DIR/admin.header" -H "X-CSRF-Token: $CSRF_TOKEN" -X PUT \
    -H 'Content-Type: application/json' --data '{"pack_id":"vm-custom"}' \
    "$API_URL/api/v1/devices/$DEVICE_ID/assignment" |
    jq -e '.pack_version == "1.1.0"' >/dev/null
ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 'sudo zorva-cli sync >&2 && zorva-cli status --json' |
    jq -e '.device.spec.checks | length == 1 and .[0].check_id == "firewall.enabled" and .[0].mode == "report"' >/dev/null
echo "  A custom pack was copied, validated, updated, and delivered over signed sync."

rollout_post() {
    api_curl -fsS -H "@$RUN_DIR/admin.header" -H "X-CSRF-Token: $CSRF_TOKEN" \
        -H 'Content-Type: application/json' -X POST "$@"
}
rollout_group="$(jq -n --arg device "$DEVICE_ID" '{name:"VM rollout group",spec:{},device_ids:[$device]}' |
    rollout_post --data-binary @- "$API_URL/api/v1/groups" | jq -er '.group_id')"
create_rollout_fixture() {
    jq -n --arg group "$rollout_group" --argjson threshold "$1" \
        '{name:"VM rollout fixture",group_id:$group,failure_threshold_percent:$threshold}' |
        rollout_post --data-binary @- "$API_URL/api/v1/rollouts" | jq -er '.rollout_id'
}
pilot_rollout="$(create_rollout_fixture 100)"
rollout_post "$API_URL/api/v1/rollouts/$pilot_rollout/advance" > "$RUN_DIR/rollout-pilot.json"
jq -e '.stage == "pilot" and .evaluated_count == 1' "$RUN_DIR/rollout-pilot.json" >/dev/null

# Inject one deterministic error into the actual PostgreSQL-backed test fleet.
ssh "${SSH_OPTS[@]}" -p "$SERVER_SSH_PORT" fedora@127.0.0.1 \
    sudo -u postgres psql -d mdm -q -v ON_ERROR_STOP=1 -v "device_id=$DEVICE_ID" <<'ROLLOUT_RESULT'
INSERT INTO check_results
    (device_id, check_id, status, mode, enforcement_json, summary, evaluated_at, duration_ms)
VALUES (:'device_id', 'fixture.rollout_error', 'error', 'report', '"not_attempted"', 'VM fixture', now(), 0);
ROLLOUT_RESULT
halted_rollout="$(create_rollout_fixture 10)"
rollout_post "$API_URL/api/v1/rollouts/$halted_rollout/advance" > "$RUN_DIR/rollout-halted.json"
jq -e '.stage == "halted" and .evaluated_count == 1 and .failed_count == 1' "$RUN_DIR/rollout-halted.json" >/dev/null
admin_get /api/v1/rollouts |
    jq -e --arg id "$halted_rollout" 'any(.[]; .rollout_id == $id and .stage == "halted" and .failed_count == 1)' >/dev/null
admin_get /api/v1/audit |
    jq -e --arg id "$halted_rollout" 'any(.[]; .category == "rollout" and (.summary | contains($id) and contains("Halted")))' >/dev/null
echo "  PostgreSQL rollout health promoted a ring to pilot and recorded an audited halt after a fixture error."

ssh "${SSH_OPTS[@]}" -p "$SERVER_SSH_PORT" fedora@127.0.0.1 sudo bash -s <<'REMOTE_BACKUP'
set -euo pipefail
work="$(mktemp -d)"
trap 'rm -f "$work/zorva.enc" "$work/keys.json"; rmdir "$work"' EXIT
set -a
source /etc/zorva/server.env
set +a
if env -u MDM_ESCROW_MASTER_KEY zorva-server backup --output "$work/zorva.enc"; then
    echo "error: server backup accepted a missing encryption key" >&2
    exit 1
fi
zorva-server backup --output "$work/zorva.enc"
[[ "$(stat -c %a "$work/zorva.enc")" == 600 ]]
zorva-server restore --input "$work/zorva.enc" --keys-output "$work/keys.json"
[[ "$(stat -c %a "$work/keys.json")" == 600 ]]
jq -e '.MDM_CA_KEY == env.MDM_CA_KEY and .MDM_POLICY_SIGNING_KEY == env.MDM_POLICY_SIGNING_KEY' \
    "$work/keys.json" >/dev/null
sudo -u postgres createdb zorva_restore
restore_url="${DATABASE_URL%/*}/zorva_restore"
if zorva-server restore --input "$work/zorva.enc" --database-url "$restore_url"; then
    echo "error: restore reported success despite PostgreSQL permission errors" >&2
    exit 1
fi
sudo -u postgres psql -d zorva_restore -Atc "SELECT to_regclass('public.devices') IS NULL" | grep -qx t
sudo -u postgres psql -c 'ALTER DATABASE zorva_restore OWNER TO mdm'
zorva-server restore --input "$work/zorva.enc" --database-url "$restore_url"
sudo -u postgres psql -d zorva_restore -Atc \
    "SELECT EXISTS (SELECT FROM device_assignments WHERE pack_id = 'vm-custom') AND EXISTS (SELECT FROM protection_events)" |
    grep -qx t
REMOTE_BACKUP
echo "  The packaged server recovered its keys, device assignment, and protection events from an encrypted backup."

spec_url="$API_URL/api/v1/devices/$DEVICE_ID/spec"
admin_get "/api/v1/devices/$DEVICE_ID" | jq -e '.spec' > "$RUN_DIR/pre-protection-spec.json"
update_protection_spec() {
    api_curl -fsS -H "@$RUN_DIR/admin.header" -H "X-CSRF-Token: $CSRF_TOKEN" \
        -H 'Content-Type: application/json' -X PUT --data-binary @- "$spec_url" >/dev/null
}
jq '.protection = {dns_bypass:true,report_events:false}' "$RUN_DIR/pre-protection-spec.json" | update_protection_spec
if ! ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 bash -s \
    < "$ROOT_DIR/tests/e2e/qemu/protection-status.sh" 2> "$RUN_DIR/first-ipc-failure.log" |
    sed -n '/^{/,$p' | jq -e '.engine_health.dns_bypass_protection_active' >/dev/null; then
    cat "$RUN_DIR/first-ipc-failure.log" >&2
    exit 1
fi
ssh "${SSH_OPTS[@]}" -p "$SERVER_SSH_PORT" fedora@127.0.0.1 'sudo systemctl stop mdm-api'
ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 bash -s <<'REMOTE_CACHED_PROTECTION'
set -euo pipefail
sudo python3 -c 'import sqlite3; db = sqlite3.connect("file:/var/lib/zorva/protection/eep.db?mode=ro", uri=True); print(db.execute("SELECT snapshot FROM agent_state").fetchone()[0])' |
    jq -e '.check_snapshot.results | length > 0' >/dev/null
sudo systemctl restart zorvad
for attempt in $(seq 1 30); do
    if zorva-cli protect status --json 2>/dev/null | jq -e '.engine_health.dns_bypass_protection_active' >/dev/null; then
        break
    fi
    sleep 1
done
zorva-cli protect status --json | jq -e '.engine_health.dns_bypass_protection_active' >/dev/null
zorva-cli status --json | jq -e '.device.spec.protection.report_events == false' >/dev/null
zorva-cli checks list --json | jq -e '.results | length > 0' >/dev/null
if sudo zorva-cli protect dns-bypass disable; then
    echo "error: CLI overrode cached DNS bypass policy" >&2
    exit 1
fi
sudo zorva-cli protect rules block fqdn policy-offline.zorva.test >/dev/null
dig +tries=1 +time=3 @127.0.0.55 policy-offline.zorva.test | grep -F 'status: NXDOMAIN' >/dev/null
sudo zorva-cli protect events --json | jq -e 'any(.[]; .target == "policy-offline.zorva.test")' >/dev/null
REMOTE_CACHED_PROTECTION
ssh "${SSH_OPTS[@]}" -p "$SERVER_SSH_PORT" fedora@127.0.0.1 'sudo systemctl start mdm-api'
for _ in $(seq 1 30); do
    if api_curl -fsS "$API_URL/readyz" >/dev/null 2>&1; then break; fi
    sleep 1
done
ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 'sudo zorva-cli sync'
echo "  Checking that the server did not receive the offline protection event while reporting was disabled."
admin_get "/api/v1/devices/$DEVICE_ID/protection/events" |
    jq -e 'all(.[]; .target != "policy-offline.zorva.test")' >/dev/null
echo "  Restoring the previous protection policy and syncing the device."
update_protection_spec < "$RUN_DIR/pre-protection-spec.json"
ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 \
    'sudo zorva-cli sync && sudo zorva-cli sync && zorva-cli protect status --json' |
    sed -n '/^{/,$p' | jq -e '.engine_health.dns_bypass_protection_active == false' >/dev/null
admin_get "/api/v1/devices/$DEVICE_ID/protection/events" |
    jq -e '[.[] | select(.target == "policy-offline.zorva.test")] | length == 1' >/dev/null
echo "  The signed protection policy survived an offline restart and queued events until reporting resumed."

echo "  Enabling device telemetry metrics and system logs for the VM scenario."
jq -n '{metrics:{interval_secs:15},logs:{min_priority:"info",include_user_sessions:false,exclude_units:[]}}' |
    api_curl -fsS -H "@$RUN_DIR/admin.header" -H "X-CSRF-Token: $CSRF_TOKEN" \
        -H 'Content-Type: application/json' -X PUT --data-binary @- \
        "$API_URL/api/v1/devices/$DEVICE_ID/telemetry-policy" >/dev/null
ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 \
    'sudo zorva-cli sync && sudo zorva-cli sync'
sleep 35
ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 \
    'sudo systemd-run --quiet --collect --wait --unit=zorva-e2e-marker logger -p user.err zorva-e2e-marker'
summary=""
for _ in $(seq 1 30); do
    summary="$(admin_get "/api/v1/devices/$DEVICE_ID/telemetry/summary" || true)"
    if jq -e '.values | length > 0' >/dev/null 2>&1 <<<"$summary"; then break; fi
    sleep 2
done
jq -e '.values | length > 0' <<<"$summary" >/dev/null
log_page=""
for _ in $(seq 1 30); do
    log_page="$(api_curl -fsS -H "@$RUN_DIR/admin.header" -H "X-CSRF-Token: $CSRF_TOKEN" \
        -H 'Content-Type: application/json' --data-binary '{"text":"zorva-e2e-marker","limit":50}' \
        "$API_URL/api/v1/devices/$DEVICE_ID/logs/search" || true)"
    if jq -e '.records | length == 1' >/dev/null 2>&1 <<<"$log_page"; then break; fi
    sleep 2
done
jq -e '.records | length == 1 and (.[0].message | contains("zorva-e2e-marker"))' <<<"$log_page" >/dev/null
echo "  Telemetry metrics populated the device summary and the system-unit marker log search returned one record."

last_seen="$(admin_get "/api/v1/devices/$DEVICE_ID" | jq -er '.status.last_seen')"
api_curl -fsS -H "@$RUN_DIR/admin.header" -H "X-CSRF-Token: $CSRF_TOKEN" \
    -X POST "$API_URL/api/v1/devices/$DEVICE_ID/revoke" |
    jq -e --arg id "$DEVICE_ID" '.device_id == $id and .enrollment == "revoked"' >/dev/null
ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 bash -s <<'REMOTE_REVOKED'
set -euo pipefail
if result="$(sudo zorva-cli sync 2>&1)"; then
    echo "error: revoked device synced with the server" >&2
    exit 1
fi
printf '%s\n' "$result" | grep -F 'Remote MDM API returned HTTP 403.' >/dev/null
zorva-cli status --json | jq -e '.device.enrollment == "revoked"' >/dev/null
dig +tries=1 +time=3 @127.0.0.55 policy-offline.zorva.test | grep -F 'status: NXDOMAIN' >/dev/null
REMOTE_REVOKED
admin_get "/api/v1/devices/$DEVICE_ID" |
    jq -e --arg last_seen "$last_seen" '.enrollment == "revoked" and .status.last_seen == $last_seen' >/dev/null
echo "  Revocation rejected authenticated sync and local DNS protection stayed active."

ssh "${SSH_OPTS[@]}" -p "$CLIENT_SSH_PORT" fedora@127.0.0.1 bash -s <<'REMOTE_REMOVE'
set -euo pipefail
if rpm -q zorva-agent-selinux; then
    sudo dnf5 -y remove zorva-agent-selinux
    sudo semodule --list-modules=full | awk '$2 == "mdm_serviced" { found=1 } END { exit found }'
    [[ "$(stat -c %C /usr/bin/zorvad)" != *:mdm_serviced_exec_t:* ]]
    curl -fsS --retry 20 --retry-all-errors --retry-delay 1 --max-time 3 \
        --unix-socket /run/zorva/zorva.sock http://localhost/v1/health | grep -Fx ok
    echo "  Policy RPM removal unloaded the module and restored the agent file label."
fi
sudo dnf5 -y remove zorva-agent
if rpm -q zorva-agent || systemctl is-active --quiet zorvad; then
    echo "error: agent package or running service remains after removal" >&2
    exit 1
fi
test ! -e /usr/share/applications/org.openhatos.zorva.desktop
test ! -e /etc/xdg/autostart/org.openhatos.zorva.notifier.desktop
test ! -e /usr/share/polkit-1/actions/org.openhatos.zorva.policy
test ! -x /usr/bin/zorva
test ! -L /usr/bin/mdm-gui
test ! -e /usr/bin/zorvad
test ! -L /usr/bin/mdm-serviced
test ! -L /usr/lib/systemd/system/mdm-serviced.service
test ! -e /usr/lib/systemd/system/zorvad.service
test ! -e /usr/bin/zorva-cli
test ! -L /usr/bin/mdm
sudo test ! -e /var/lib/zorva/state.json
sudo python3 -c 'import sqlite3; db = sqlite3.connect("file:/var/lib/zorva/protection/eep.db?mode=ro", uri=True); assert db.execute("SELECT count(*) FROM agent_state").fetchone() == (1,)'
sudo test -s /etc/zorva/agent.env
sudo test -s /etc/zorva/agent-policy.json
[[ "$(readlink /var/lib/mdm-service)" == /var/lib/zorva ]]
if sudo test -f /sys/kernel/tracing/instances/eep/tracing_on; then
    [[ "$(sudo cat /sys/kernel/tracing/instances/eep/tracing_on)" == 0 ]]
fi
if sudo nft list table inet zorva >/dev/null 2>&1; then
    echo "error: unified firewall table remains after agent removal" >&2
    exit 1
fi
sudo nft list table inet vm_unrelated >/dev/null
resolver_restored=0
for _ in $(seq 1 30); do
    if ! sudo test -e /run/systemd/resolved.conf.d/80-zorva.conf &&
       resolver_dns="$(resolvectl dns 2>/dev/null)" &&
       ! grep -F '127.0.0.55' <<<"$resolver_dns" >/dev/null; then
        resolver_restored=1
        break
    fi
    sleep 1
done
if [[ "$resolver_restored" != 1 ]]; then
    echo "error: unified resolver setting remains after agent removal" >&2
    sudo ls -l /run/systemd/resolved.conf.d
    resolvectl dns
    sudo journalctl -u zorvad -u systemd-resolved --no-pager -n 24
    exit 1
fi
sudo test -f /etc/systemd/resolved.conf.d/40-vm-unrelated.conf
if dig +tries=1 +time=1 @127.0.0.55 allowed.zorva.test >/dev/null 2>&1; then
    echo "error: unified DNS filter still responds after agent removal" >&2
    exit 1
fi
REMOTE_REMOVE
echo "  Agent RPM removal stopped the service and preserved device state."

ssh "${SSH_OPTS[@]}" -p "$SERVER_SSH_PORT" fedora@127.0.0.1 bash -s "${ZORVA_TEST_RELAY:-0}" <<'REMOTE_SERVER_REMOVE'
set -euo pipefail
sudo dnf5 -y remove zorva-server
test ! -e /usr/bin/zorva-server
test ! -e /usr/bin/zorva-relay
test ! -L /usr/bin/mdm-api
test ! -L /usr/bin/mdm-relay
if rpm -q zorva-server || systemctl is-active --quiet mdm-api mdm-relay; then
    echo "error: server package or running service remains after removal" >&2
    exit 1
fi
if [[ "$1" == 1 ]]; then
    sudo test -s /etc/zorva/relay.env
fi
sudo test -s /etc/zorva/server.env
sudo -u postgres psql -d mdm -Atc 'SELECT count(*) > 0 FROM protection_events' | grep -qx 't'
REMOTE_SERVER_REMOVE
echo "  Server RPM removal stopped the packaged services and preserved the configuration and database."

if [[ -n "${ZORVA_TESTED_RPM_DIR:-}" ]]; then
    if [[ "$(read_release_source)" != "$RELEASE_SOURCE" ]]; then
        echo "error: the source changed while building or testing the candidate" >&2
        exit 1
    fi
    release_parent="$(dirname -- "$ZORVA_TESTED_RPM_DIR")"
    mkdir -p -- "$release_parent"
    RELEASE_STAGE="$(mktemp -d "$release_parent/.zorva-tested-XXXXXX")"
    cp -- "$AGENT_RPM" "$SERVER_RPM" "$RELEASE_STAGE/"
    verify_options=()
    if [[ -n "$POLICY_RPM" ]]; then
        cp -- "$POLICY_RPM" "$RELEASE_STAGE/"
        verify_options+=(--with-selinux)
    fi
    (
        cd "$RELEASE_STAGE"
        printf '%s\n' "$RELEASE_SOURCE" > SOURCE_COMMIT
        sha256sum -- SOURCE_COMMIT ./*.rpm > SHA256SUMS
        sha256sum --check SHA256SUMS
    )
    bash "$ROOT_DIR/scripts/verify-fedora-release-candidate.sh" "$RELEASE_STAGE" "$RELEASE_SOURCE" "${verify_options[@]}"
    mv -nT -- "$RELEASE_STAGE" "$ZORVA_TESTED_RPM_DIR"
    if [[ -d "$RELEASE_STAGE" ]]; then
        echo "error: release output already exists: $ZORVA_TESTED_RPM_DIR" >&2
        exit 1
    fi
    RELEASE_STAGE=""
    echo "  VM-tested RPMs and SHA-256 checksums saved to $ZORVA_TESTED_RPM_DIR"
fi

echo "PASS: All Fedora 45 two-VM QEMU functional tests succeeded!"
