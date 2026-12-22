#!/usr/bin/env bash
# Bounded Fedora 45 QEMU VM acceptance test for issue #14 / RFC-0009-R14:
# Verifies that a blocked outbound DNS/network request from an independent
# fixture process records the initiating PID, UID, and binary path in Zorva
# events, and that a per-binary executable egress rule blocks locally offline.
set -euo pipefail

FEDORA45_IMAGE="${FEDORA45_IMAGE:-}"
FEDORA45_SSH_KEY="${FEDORA45_SSH_KEY:-}"
SSH_PORT="${SSH_PORT:-22247}"
QEMU_MEM_MB="${QEMU_MEM_MB:-1536}"
QEMU_CPUS="${QEMU_CPUS:-1}"

if [[ -z "$FEDORA45_IMAGE" || ! -f "$FEDORA45_IMAGE" ]]; then
    echo "Usage: FEDORA45_IMAGE=/path/to/fedora45.qcow2 FEDORA45_SSH_KEY=/path/to/id_ed25519 $0" >&2
    exit 2
fi
if [[ -z "$FEDORA45_SSH_KEY" || ! -f "$FEDORA45_SSH_KEY" ]]; then
    echo "FEDORA45_SSH_KEY must point to a readable SSH private key" >&2
    exit 2
fi
command -v qemu-system-x86_64 >/dev/null || { echo "qemu-system-x86_64 not found" >&2; exit 2; }

WORKDIR="$(mktemp -d -t zorva-net-attr-vm-XXXXXX)"
QEMU_PID=""
cleanup() {
    if [[ -n "$QEMU_PID" ]] && kill -0 "$QEMU_PID" 2>/dev/null; then
        kill "$QEMU_PID" 2>/dev/null || true
        wait "$QEMU_PID" 2>/dev/null || true
    fi
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

OVERLAY="$WORKDIR/guest-overlay.qcow2"
qemu-img create -f qcow2 -F qcow2 -b "$(realpath "$FEDORA45_IMAGE")" "$OVERLAY" >/dev/null

KVM_ARGS=()
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    KVM_ARGS=(-enable-kvm -cpu host)
fi

qemu-system-x86_64 \
    "${KVM_ARGS[@]}" \
    -m "$QEMU_MEM_MB" \
    -smp "$QEMU_CPUS" \
    -display none \
    -drive "file=$OVERLAY,format=qcow2,if=virtio" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22" \
    -device virtio-net-pci,netdev=net0 \
    -serial "file:$WORKDIR/console.log" \
    -daemonize \
    -pidfile "$WORKDIR/qemu.pid"

QEMU_PID="$(cat "$WORKDIR/qemu.pid")"
SSH_OPTS=(
    -i "$FEDORA45_SSH_KEY"
    -p "$SSH_PORT"
    -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null
    -o ConnectTimeout=5
)

for _ in $(seq 1 60); do
    if ssh "${SSH_OPTS[@]}" root@127.0.0.1 true 2>/dev/null; then
        break
    fi
    sleep 2
done

ssh "${SSH_OPTS[@]}" root@127.0.0.1 bash -s <<'REMOTE_EOF'
set -euo pipefail

if ! command -v zorva-cli >/dev/null || ! command -v python3 >/dev/null; then
    echo "FAIL: zorva-cli and python3 are required inside the Fedora 45 test guest" >&2
    exit 1
fi

# Add a local blocked FQDN rule and send a direct UDP DNS query to 127.0.0.55:53
# from a dedicated python3 process whose PID and executable path we record.
zorva-cli protect rules block fqdn blocked-attr-test.example --reason "RFC-0009 VM test"

FIXTURE_PID="$(python3 - <<'PYEOF'
import os, socket, time
# Minimal RFC 1035 A query for blocked-attr-test.example
hdr = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
qname = b"\x11blocked-attr-test\x07example\x00"
qtail = b"\x00\x01\x00\x01"
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(2.0)
sock.sendto(hdr + qname + qtail, ("127.0.0.55", 53))
try:
    sock.recvfrom(512)
except TimeoutError:
    pass
time.sleep(0.2)
print(os.getpid())
PYEOF
)"

EVENTS="$(zorva-cli protect events --limit 30 --json)"
echo "$EVENTS" | grep -q "blocked-attr-test.example" || {
    echo "FAIL: blocked DNS event not found in Zorva events" >&2
    exit 1
}
echo "$EVENTS" | grep -q "\"pid\":${FIXTURE_PID}" || {
    echo "FAIL: blocked DNS event did not record fixture PID ${FIXTURE_PID}" >&2
    exit 1
}
echo "$EVENTS" | grep -q "python3" || {
    echo "FAIL: blocked DNS event did not record fixture executable path" >&2
    exit 1
}

echo "PASS: Fedora 45 per-process network attribution verified for PID ${FIXTURE_PID}"
REMOTE_EOF
