#!/usr/bin/env bash
# End-to-end test of deep scan with real parts.
#
# This computer runs the Zorva server, PostgreSQL, a Garage object store and the
# analysis service. One disposable Fedora 45 VM runs two agents, device A and
# device B. SSH tunnels connect the agents to the server and to the store. Thus,
# each part uses the same loopback addresses.
#
# The test does not change the configuration of this computer. In CI, it uses
# sudo only to start the analysis service, because the Firecracker jailer needs
# root. With ZORVA_TEST_FAKE_JAILER=1, a script replaces the jailer and the test
# needs no root.
#
# Necessary variables:
#   ZORVA_TEST_ANALYZER_IMAGE  directory with the guest images
#   ZORVA_TEST_IMAGE_KEY       public key of the guest images
# Optional variables:
#   ZORVA_E2E_SERVER_BIN_DIR, ZORVA_E2E_CLIENT_BIN_DIR, FEDORA_BASE_IMAGE,
#   QEMU_CACHE_DIR, KEEP_E2E_ARTIFACTS=1
set -euo pipefail
umask 077

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SERVER_BIN="${ZORVA_E2E_SERVER_BIN_DIR:-$ROOT_DIR/server/target/debug}"
CLIENT_BIN="${ZORVA_E2E_CLIENT_BIN_DIR:-$ROOT_DIR/client/target/debug}"
CACHE_DIR="${QEMU_CACHE_DIR:-$ROOT_DIR/target/qemu-cache}"
IMAGE_DIR="$(realpath "${ZORVA_TEST_ANALYZER_IMAGE:?set the directory of the guest images}")"
IMAGE_KEY="$(realpath "${ZORVA_TEST_IMAGE_KEY:?set the public key of the guest images}")"
POSTGRES_IMAGE="mirror.gcr.io/library/postgres:18-alpine"
GARAGE_IMAGE="docker.io/dxflrs/garage:v2.1.0"
SERVER_PORT=24443
STORE_PORT=24390
DATABASE_PORT=24432
SSH_PORT=24422
API="https://127.0.0.1:$SERVER_PORT"
TOKEN="deep-scan-e2e-token"

# The path must be short, because the path of a VM socket has a limit of 107 bytes.
RUN_DIR="$(mktemp -d "${TMPDIR:-/var/tmp}/zds-XXXXXX")"
NAME="$(basename "$RUN_DIR")"
SERVER_PID="" VM_PID="" TUNNEL_PID="" ANALYZER_PID=""

for program in curl jq openssl podman qemu-img qemu-system-x86_64 sha256sum ssh ssh-keygen; do
    command -v "$program" >/dev/null || { echo "error: $program is not installed" >&2; exit 2; }
done
for file in "$SERVER_BIN/zorva-server" "$SERVER_BIN/zorva-analyzer" "$CLIENT_BIN/zorvad" "$CLIENT_BIN/zorva-cli"; do
    [[ -x "$file" ]] || { echo "error: build $file first" >&2; exit 2; }
done

step() { printf '==> %s\n' "$*"; }
fail() { printf 'error: %s\n' "$*" >&2; exit 1; }

stop() {
    [[ -n "$1" ]] && kill "$1" 2>/dev/null && wait "$1" 2>/dev/null
    return 0
}

stop_analyzer() {
    [[ -n "$ANALYZER_PID" ]] || return 0
    if [[ -n "${ZORVA_TEST_FAKE_JAILER:-}" ]]; then
        kill "$ANALYZER_PID" 2>/dev/null
    else
        sudo kill "$ANALYZER_PID" 2>/dev/null
    fi
    wait "$ANALYZER_PID" 2>/dev/null
    ANALYZER_PID=""
}

cleanup() {
    local result=$?
    set +e
    trap - EXIT
    if ((result != 0)); then
        echo "--- server"; tail -n 30 "$RUN_DIR/server.log" 2>/dev/null | cut -c1-600
        echo "--- analysis service"; tail -n 30 "$RUN_DIR/analyzer.log" 2>/dev/null | cut -c1-600
        echo "--- agents"; vm 'sudo journalctl -u "zorva-*" --no-pager -o cat -n 80' 2>/dev/null | cut -c1-600
    fi
    stop_analyzer
    stop "$TUNNEL_PID"
    stop "$VM_PID"
    stop "$SERVER_PID"
    podman rm -f -t 2 "$NAME-db" "$NAME-store" >/dev/null 2>&1
    if [[ "${KEEP_E2E_ARTIFACTS:-0}" == 1 ]]; then
        echo "The files of the run are in $RUN_DIR"
    elif [[ -n "${ZORVA_TEST_FAKE_JAILER:-}" ]]; then
        rm -rf "$RUN_DIR"
    else
        sudo rm -rf "$RUN_DIR"
    fi
    exit "$result"
}
trap cleanup EXIT

# wait_for DESCRIPTION SECONDS COMMAND...
wait_for() {
    local description="$1" end=$((SECONDS + $2))
    shift 2
    until "$@" >/dev/null 2>&1; do
        ((SECONDS < end)) || fail "timeout: $description"
        sleep 1
    done
    echo "  $description"
}

step "Start PostgreSQL and the object store"
podman run -d --rm --name "$NAME-db" -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_USER=zorva \
    -p "127.0.0.1:$DATABASE_PORT:5432" "$POSTGRES_IMAGE" >/dev/null
cat > "$RUN_DIR/garage.toml" <<EOF
metadata_dir = "/var/lib/garage/meta"
data_dir = "/var/lib/garage/data"
db_engine = "sqlite"
replication_factor = 1
rpc_bind_addr = "127.0.0.1:3901"
rpc_secret = "$(openssl rand -hex 32)"
[s3_api]
s3_region = "garage"
api_bind_addr = "0.0.0.0:3900"
EOF
podman run -d --rm --name "$NAME-store" -v "$RUN_DIR/garage.toml:/etc/garage.toml:ro,Z" \
    -p "127.0.0.1:$STORE_PORT:3900" "$GARAGE_IMAGE" >/dev/null
garage() { podman exec "$NAME-store" /garage "$@" 2>/dev/null; }
wait_for "PostgreSQL is ready" 60 podman exec "$NAME-db" pg_isready -h 127.0.0.1 -U zorva
wait_for "Garage is ready" 60 garage status
garage layout assign -z e2e -c 2G "$(garage node id -q | cut -c1-16)" >/dev/null
garage layout apply --version 1 >/dev/null
wait_for "the bucket exists" 30 garage bucket create deep-scan
garage key create e2e > "$RUN_DIR/store.key"
garage bucket allow --read --write --owner deep-scan --key e2e >/dev/null
STORE_KEY_ID="$(grep -oE 'GK[0-9a-f]+' "$RUN_DIR/store.key" | head -n 1)"
STORE_SECRET="$(sed -n 's/^Secret key: *//p' "$RUN_DIR/store.key")"
objects() { garage bucket info deep-scan | sed -nE 's/^Objects: *([0-9]+).*/\1/p'; }
[[ "$(objects)" == 0 ]] || fail "the new bucket is not empty"

step "Start the Zorva server"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=Deep scan test CA" \
    -keyout "$RUN_DIR/ca.key" -out "$RUN_DIR/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=127.0.0.1" \
    -keyout "$RUN_DIR/tls.key" -out "$RUN_DIR/tls.csr" 2>/dev/null
openssl x509 -req -days 2 -in "$RUN_DIR/tls.csr" -CA "$RUN_DIR/ca.pem" -CAkey "$RUN_DIR/ca.key" -CAcreateserial \
    -extfile <(printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n') \
    -out "$RUN_DIR/tls.pem" 2>/dev/null
openssl genpkey -algorithm ed25519 -out "$RUN_DIR/policy.pem"
POLICY_SEED="$(openssl pkey -in "$RUN_DIR/policy.pem" -outform DER | tail -c 32 | base64)"
POLICY_KEY="$(openssl pkey -in "$RUN_DIR/policy.pem" -pubout -outform DER | tail -c 32 | base64)"
env DATABASE_URL="postgres://zorva@127.0.0.1:$DATABASE_PORT/zorva" \
    MDM_API_BIND="127.0.0.1:$SERVER_PORT" \
    MDM_ENROLLMENT_TOKEN="$TOKEN" \
    MDM_POLICY_SIGNING_KEY="e2e:$POLICY_SEED" \
    MDM_CA_KEY="$(openssl rand -base64 32)" \
    MDM_ESCROW_MASTER_KEY="$(openssl rand -hex 32)" \
    ZORVA_TLS_CERT_PATH="$RUN_DIR/tls.pem" ZORVA_TLS_KEY_PATH="$RUN_DIR/tls.key" \
    "$SERVER_BIN/zorva-server" > "$RUN_DIR/server.log" 2>&1 &
SERVER_PID=$!
wait_for "the server is ready" 60 grep -q 'setup?token=' "$RUN_DIR/server.log"

# api METHOD PATH [JSON]
api() {
    local arguments=(-fsS --cacert "$RUN_DIR/ca.pem" -H "@$RUN_DIR/admin.headers" -X "$1")
    if [[ -n "${3:-}" ]]; then
        arguments+=(-H 'Content-Type: application/json' --data-binary "$3")
    fi
    curl "${arguments[@]}" "$API$2"
}
ssh-keygen -q -t ed25519 -N "" -f "$RUN_DIR/ssh"
jq -n --arg token "$(sed -nE 's/.*setup\?token=([A-Za-z0-9_-]+).*/\1/p' "$RUN_DIR/server.log" | tail -n 1)" \
    --arg key "$(cut -d ' ' -f 2 "$RUN_DIR/ssh.pub" | base64 -d | tail -c 32 | base64)" \
    '{token: $token, email: "admin@example.test", display_name: "Test", credential_id: "e2e", public_key_b64: $key}' |
    curl -fsS --cacert "$RUN_DIR/ca.pem" -H 'Content-Type: application/json' --data-binary @- \
        -D "$RUN_DIR/login" -o "$RUN_DIR/login.json" "$API/api/v1/auth/bootstrap"
{
    sed -nE 's/^[Ss]et-[Cc]ookie: (mdm_session=[^;]+).*/Cookie: \1/p' "$RUN_DIR/login"
    printf 'x-csrf-token: %s\n' "$(jq -er .csrf_token "$RUN_DIR/login.json")"
} > "$RUN_DIR/admin.headers"
SCAN=/api/v1/admin/deep-scan
api PUT "$SCAN/settings" "$(jq -n --arg endpoint "http://127.0.0.1:$STORE_PORT" --arg id "$STORE_KEY_ID" \
    --arg secret "$STORE_SECRET" '{endpoint: $endpoint, region: "garage", bucket: "deep-scan", addressing: "path",
    access_key_id: $id, secret_access_key: $secret, max_upload_mib: 20, sample_retention_days: 30,
    artifact_retention_days: 90}')" >/dev/null
api GET "$SCAN/status" | jq -e .configured >/dev/null

step "Start the analysis service"
MARKER="zorva-deep-scan-e2e-$(openssl rand -hex 8)"
# The parts keep the EICAR string out of the repository.
# shellcheck disable=SC2016 # The string has no variable.
printf '%s%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$' 'EICAR-STANDARD-' 'ANTIVIRUS-TEST-FILE!$H+H*' > "$RUN_DIR/eicar"
hex() { od -An -v -tx1 | tr -d ' \n'; }
mkdir -p "$RUN_DIR/tools" "$RUN_DIR/s"
# Two signatures in place of the download from ClamAV.
cat > "$RUN_DIR/tools/freshclam" <<EOF
#!/bin/sh
for argument; do
    case "\$argument" in --datadir=*) directory="\${argument#--datadir=}" ;; esac
done
printf 'Eicar-Test:0:0:%s\nMarker-Test:0:*:%s\n' '$(hex < "$RUN_DIR/eicar")' '$(printf %s "$MARKER" | hex)' > "\$directory/test.ndb"
EOF
chmod 755 "$RUN_DIR/tools/freshclam"
cat > "$RUN_DIR/analyzer.toml" <<EOF
[server]
url = "$API"
ca_file = "$RUN_DIR/ca.pem"
state_dir = "$RUN_DIR/s"
[sandbox]
max_parallel_runs = 1
[images]
dir = "$IMAGE_DIR"
public_key_file = "$IMAGE_KEY"
EOF
as_root=(sudo env "PATH=$RUN_DIR/tools:$PATH")
if [[ -n "${ZORVA_TEST_FAKE_JAILER:-}" ]]; then
    cat > "$RUN_DIR/tools/jailer" <<'EOF'
#!/bin/sh
if [ "$1" = --version ]; then firecracker --version | sed 's/Firecracker/Jailer/'; exit; fi
while [ $# -gt 0 ]; do
  case "$1" in
    --id) id=$2 ;;
    --exec-file) exec=$2 ;;
    --chroot-base-dir) base=$2 ;;
    --) shift; break ;;
  esac
  shift
done
cd "$base/${exec##*/}/$id/root" || exit 1
exec "$exec" --id "$id" "$@"
EOF
    chmod 755 "$RUN_DIR/tools/jailer"
    mkdir "$RUN_DIR/cgroup"
    # A user namespace has only 65536 user IDs.
    sed -i "s|^max_parallel_runs.*|&\nuid_base = 4321\njailer_path = \"$RUN_DIR/tools/jailer\"|" "$RUN_DIR/analyzer.toml"
    # shellcheck disable=SC2016 # The inner shell expands the variables.
    as_root=(env "PATH=$RUN_DIR/tools:$PATH" unshare --map-root-user --map-auto --mount
        sh -c 'mount --bind "$0" /sys/fs/cgroup && exec "$@"' "$RUN_DIR/cgroup")
fi
CODE="$(api POST "$SCAN/services/codes" | jq -er .code)"
"${as_root[@]}" "$SERVER_BIN/zorva-analyzer" --config "$RUN_DIR/analyzer.toml" enroll --code "$CODE"
"${as_root[@]}" "$SERVER_BIN/zorva-analyzer" --config "$RUN_DIR/analyzer.toml" run > "$RUN_DIR/analyzer.log" 2>&1 &
ANALYZER_PID=$!
wait_for "the analysis service is ready" 180 grep -q 'the service is ready' "$RUN_DIR/analyzer.log"

step "Start the Fedora 45 VM"
# Without the folder, `find` fails and the script ends without a message.
mkdir -p "$CACHE_DIR"
BASE_IMAGE="${FEDORA_BASE_IMAGE:-$(find "$CACHE_DIR" -maxdepth 1 -name 'Fedora-Cloud-Base-Generic-45*.x86_64.qcow2' 2>/dev/null | head -n 1)}"
if [[ -z "$BASE_IMAGE" ]]; then
    source_url="https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/x86_64/images/"
    file="$(curl -fsSL "$source_url" | grep -oE 'Fedora-Cloud-Base-Generic-45-[0-9.]+\.x86_64\.qcow2' | head -n 1)"
    curl -fsSL "$source_url$file" -o "$CACHE_DIR/$file.part"
    mv "$CACHE_DIR/$file.part" "$CACHE_DIR/$file"
    BASE_IMAGE="$CACHE_DIR/$file"
fi
qemu-img create -q -f qcow2 -b "$(realpath "$BASE_IMAGE")" -F qcow2 "$RUN_DIR/disk.qcow2" 8G
mkdir "$RUN_DIR/seed"
printf 'instance-id: %s\nlocal-hostname: deep-scan-e2e\n' "$NAME" > "$RUN_DIR/seed/meta-data"
cat > "$RUN_DIR/seed/user-data" <<EOF
#cloud-config
users:
  - name: fedora
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - $(cat "$RUN_DIR/ssh.pub")
ssh_pwauth: false
EOF
if command -v xorriso >/dev/null; then iso=(xorriso -as mkisofs); else iso=(genisoimage); fi
"${iso[@]}" -quiet -output "$RUN_DIR/seed.iso" -volid cidata -joliet -rock "$RUN_DIR/seed" 2>/dev/null
qemu-system-x86_64 -enable-kvm -cpu host -m 1536 -smp 2 -display none -monitor none \
    -serial "file:$RUN_DIR/console.log" \
    -drive "file=$RUN_DIR/disk.qcow2,if=virtio,format=qcow2" \
    -drive "file=$RUN_DIR/seed.iso,media=cdrom,readonly=on" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$SSH_PORT-:22" -device virtio-net-pci,netdev=net0 &
VM_PID=$!
SSH=(-i "$RUN_DIR/ssh" -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR)
vm() { ssh "${SSH[@]}" -p "$SSH_PORT" fedora@127.0.0.1 "$@"; }
wait_for "the VM accepts SSH" 240 vm true
# The SELinux policy of Fedora 45 does not let sshd open the two tunnel ports.
vm 'echo "(allow sshd_session_t unreserved_port_t (tcp_socket (name_bind)))" > tunnel.cil && sudo semodule -i tunnel.cil'
ssh "${SSH[@]}" -p "$SSH_PORT" -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=5 \
    -R "127.0.0.1:$SERVER_PORT:127.0.0.1:$SERVER_PORT" \
    -R "127.0.0.1:$STORE_PORT:127.0.0.1:$STORE_PORT" fedora@127.0.0.1 2> "$RUN_DIR/tunnel.log" &
TUNNEL_PID=$!
wait_for "the tunnels are open" 30 vm "curl -s -o /dev/null http://127.0.0.1:$STORE_PORT"

step "Enrol the devices A and B"
cp /usr/bin/true "$RUN_DIR/marked" && printf %s "$MARKER" >> "$RUN_DIR/marked"
cp /usr/bin/true "$RUN_DIR/harmless" && printf 'harmless %s' "$NAME" >> "$RUN_DIR/harmless"
chmod 755 "$RUN_DIR/marked" "$RUN_DIR/harmless"
scp "${SSH[@]}" -q -P "$SSH_PORT" "$CLIENT_BIN/zorvad" "$CLIENT_BIN/zorva-cli" "$RUN_DIR/ca.pem" \
    "$RUN_DIR/marked" "$RUN_DIR/harmless" "$RUN_DIR/eicar" fedora@127.0.0.1:
vm "sudo bash -s '$API' '$TOKEN' 'e2e:$POLICY_KEY'" <<'EOF'
set -euo pipefail
install -m 0755 zorvad zorva-cli /usr/local/bin/
install -D -m 0644 ca.pem /etc/zorva/ca.pem
restorecon -R /usr/local/bin /etc/zorva
cat > /etc/systemd/system/zorva-test@.service <<UNIT
[Service]
RuntimeDirectory=zorva-%i
Environment=MDM_HOSTNAME=device-%i MDM_SYNC_INTERVAL_SECS=3 MDM_COLLECT_PACKAGES=false
Environment=MDM_SERVICE_SOCKET=/run/zorva-%i/agent.sock MDM_STATE_PATH=/srv/%i/state/state.json
Environment=MDM_POLICY_TRUSTED_KEYS=$3 ZORVA_TLS_CA_PATH=/etc/zorva/ca.pem
Environment=ZORVA_PROTECTION_DATA_DIR=/srv/%i/protection ZORVA_PROTECTION_WATCH_DIRS=/srv/%i/downloads
Environment=ZORVA_PROTECTION_EXEC_TIMEOUT_MS=5000
ExecStart=/usr/local/bin/zorvad
UNIT
systemctl daemon-reload
for device in a b; do
    mkdir -p "/srv/$device/state" "/srv/$device/protection" "/srv/$device/downloads"
    systemctl start "zorva-test@$device"
    for _ in $(seq 30); do [[ -S "/run/zorva-$device/agent.sock" ]] && break; sleep 1; done
    MDM_SERVICE_URL="unix:///run/zorva-$device/agent.sock" MDM_ENROLLMENT_TOKEN="$2" \
        zorva-cli enroll --api-url "$1" >/dev/null
done
EOF
# agent DEVICE ARGUMENTS...
agent() {
    local device="$1"
    shift
    vm "sudo MDM_SERVICE_URL=unix:///run/zorva-$device/agent.sock zorva-cli $*"
}
# started DEVICE FILE CODE: starts the program and compares the exit code.
started() { [[ "$(vm "sudo bash -c '/srv/$1/downloads/$2 2>/dev/null; echo \$?'")" == "$3" ]]; }
runs() { started "$1" "$2" 0; }
# The shell gives 126 when the kernel refuses the start, and 127 when there is no file.
blocked() { started "$1" "$2" 126; }
enrolled() { agent "$1" status --json | jq -e '.device.enrollment == "enrolled"'; }
wait_for "device A is enrolled" 60 enrolled a
wait_for "device B is enrolled" 60 enrolled b
DEVICE_A="$(agent a status --json | jq -er .device.id)"
DEVICE_B="$(agent b status --json | jq -er .device.id)"
[[ "$DEVICE_A" != "$DEVICE_B" ]] || fail "the two agents have the same identity"
agent b protect status --json | jq -e .engine_health.fanotify_active >/dev/null || fail "device B cannot block a start"

# policy DEVICE_ID QUARANTINED UNKNOWN
policy() {
    api PUT "/api/v1/devices/$1/deep-scan-policy" \
        "{\"upload_quarantined\": \"$2\", \"upload_unknown_executables\": $3, \"max_upload_mib\": 20}" >/dev/null
}
sha() { sha256sum "$1" | cut -d ' ' -f 1; }
EICAR="$(sha "$RUN_DIR/eicar")"
MARKED="$(sha "$RUN_DIR/marked")"
HARMLESS="$(sha "$RUN_DIR/harmless")"

step "1. Without permission, the server gets only the hash"
policy "$DEVICE_A" ask_admin false
shows_policy() { agent a status | grep -F 'uploads: quarantined files, after admin request'; }
wait_for "device A shows the policy to its user" 60 shows_policy
vm 'sudo cp eicar /srv/a/downloads/eicar && sudo MDM_SERVICE_URL=unix:///run/zorva-a/agent.sock \
    zorva-cli protect scan --quarantine /srv/a/downloads/eicar || true' >/dev/null
waiting() { api GET "$SCAN/submissions?approval=pending" | jq -er --arg sha "$EICAR" '.[] | select(.sha256 == $sha) | .submission_id'; }
wait_for "the server has the hash" 90 waiting
[[ "$(objects)" == 0 ]] || fail "device A sent the file without permission"

step "2. The device sends the file after a request, and shows it"
api POST "$SCAN/requests" "{\"submission_id\": \"$(waiting)\"}" >/dev/null
shows_upload() { agent a status | grep -E "^Last upload:.*sha256 $EICAR"; }
wait_for "device A shows the upload to its user" 90 shows_upload
[[ "$(objects)" -ge 1 ]] || fail "the object store has no file"

step "3. The analysis blocks the file for all devices"
# verdict SHA256
verdict() { api GET "$SCAN/verdicts/$1" | jq -e '.verdict == "malicious"'; }
# denied SHA256
denied() { api GET "$SCAN/lists" | jq -e --arg sha "$1" 'any(.entries[]; .sha256 == $sha and .kind == "deny" and .source == "analysis")'; }
wait_for "the verdict is malicious" 300 verdict "$EICAR"
wait_for "the list has a deny entry" 10 denied "$EICAR"

step "4. A verdict for device A blocks the program on device B"
vm 'sudo install -m 0755 marked harmless /srv/b/downloads/ && sudo install -m 0755 marked /srv/a/downloads/'
runs b marked || fail "device B blocked an unknown program"
policy "$DEVICE_A" ask_admin true
shows_unknown() { agent a status | grep -F 'unknown programs'; }
wait_for "device A shows the new policy" 60 shows_unknown
runs a marked || fail "device A blocked an unknown program"
wait_for "the unknown program is malicious" 300 verdict "$MARKED"
wait_for "device B blocks the program" 60 blocked b marked
vm "sudo test ! -e /srv/b/downloads/marked" || fail "device B did not move the program to quarantine"

step "5. run-script starts only a script that is known to be good"
vm "mkdir scripts && cat > scripts/serve.sh" <<EOF
printf 'echo STARTED BAD # %s\n' '$MARKER' > scripts/bad.sh
printf 'echo STARTED GOOD "\$1" # %s\n' '$NAME' > scripts/good.sh
printf 'echo STARTED LOCAL # %s\n' '$NAME' > scripts/local.sh
sudo mkdir -p /etc/zorva/hash-lists.d
printf '[[entry]]\nsha256 = "%s"\nkind = "deny"\n' "\$(sha256sum scripts/local.sh | cut -d ' ' -f 1)" |
    sudo tee /etc/zorva/hash-lists.d/local.toml >/dev/null
sudo systemd-run --quiet --unit=e2e-web --working-directory="\$PWD/scripts" python3 -m http.server --bind 127.0.0.1 8000
sudo mkdir -p /srv/c/state /srv/c/protection /srv/c/downloads
sudo systemctl start zorva-test@c
EOF
vm 'bash scripts/serve.sh'
# script DEVICE NAME CODE TEXT: starts a script, and compares the exit code and the text.
script() {
    local output code=0
    output="$(agent "$1" run-script --yes "http://127.0.0.1:8000/$2.sh" -- argument 2>&1)" || code=$?
    [[ "$code" == "$3" && "$output" == *"$4"* ]] && return
    printf 'exit code %s\n%s\n' "$code" "$output" > "$RUN_DIR/script.log"
    return 1
}
wait_for "a device without enrolment uses its local list" 60 script c local 126 "deny list"
api PUT "/api/v1/devices/$DEVICE_A/deep-scan-policy" '{"upload_scripts": true}' >/dev/null
shows_scripts() { agent a status | grep -F 'uploads: scripts of run-script'; }
wait_for "device A shows the new policy" 60 shows_scripts
script a bad 126 "Verdict: malicious" || { cat "$RUN_DIR/script.log"; fail "device A did not block the script"; }
wait_for "device B blocks the script without an upload" 60 script b bad 126 "deny list"
GOOD="$(vm sha256sum scripts/good.sh | cut -d ' ' -f 1)"
api PUT "$SCAN/lists/$GOOD" '{"kind": "allow", "note": "test"}' >/dev/null
wait_for "device B starts a permitted script" 60 script b good 0 "STARTED GOOD argument"

step "6. An administrator blocks a program, also offline"
runs b harmless || fail "device B blocked a harmless program"
api PUT "$SCAN/lists/$HARMLESS" '{"kind": "deny", "note": "test"}' >/dev/null
wait_for "device B blocks the program" 60 blocked b harmless
kill "$SERVER_PID"
stopped() { ! kill -0 "$SERVER_PID"; }
# The agents have open command streams. They must not keep the server alive.
wait_for "the server stopped" 20 stopped
SERVER_PID=""
vm 'sudo systemctl restart zorva-test@b && sudo install -m 0755 harmless /srv/b/downloads/again'
fanotify_active() { agent b protect status --json | jq -e .engine_health.fanotify_active; }
wait_for "device B started again without the server" 60 fanotify_active
blocked b again || fail "device B forgot the list without the server"

echo "PASS: deep scan end-to-end test"
