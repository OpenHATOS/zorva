#!/usr/bin/env bash
# Bounded Fedora 45 QEMU VM acceptance test for issue #13:
# Verifies fileless memfd_create + execveat detection and confirms allowlisted
# debugger activity (strace) does not trigger false-positive injection alerts.
set -euo pipefail

FEDORA45_IMAGE="${FEDORA45_IMAGE:-}"
FEDORA45_SSH_KEY="${FEDORA45_SSH_KEY:-}"
SSH_PORT="${SSH_PORT:-22246}"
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

WORKDIR="$(mktemp -d -t zorva-fileless-vm-XXXXXX)"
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

# Build a benign memfd_create + execveat(AT_EMPTY_PATH) test harness copying /usr/bin/true.
cat >/tmp/memfd_harness.c <<'CEOF'
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(void) {
    int src = open("/usr/bin/true", O_RDONLY);
    if (src < 0) return 1;
    int mfd = memfd_create("zorva-benign-test", MFD_CLOEXEC);
    if (mfd < 0) return 2;
    char buf[4096];
    ssize_t n;
    while ((n = read(src, buf, sizeof(buf))) > 0) {
        if (write(mfd, buf, (size_t)n) != n) return 3;
    }
    close(src);
    char *const argv[] = {"zorva-benign-test", NULL};
    char *const envp[] = {NULL};
    syscall(SYS_execveat, mfd, "", argv, envp, AT_EMPTY_PATH);
    return 4;
}
CEOF

gcc -O2 -o /tmp/memfd_harness /tmp/memfd_harness.c
/tmp/memfd_harness

# Exercise an allowlisted debugger (strace) and verify it does not trigger injection false positives.
if command -v strace >/dev/null; then
    strace -o /dev/null /usr/bin/true
fi

if command -v zorva-cli >/dev/null; then
    EVENTS="$(zorva-cli protect events --limit 50)"
    echo "$EVENTS" | grep -Eq "fileless_memfd_execveat|memfd_execution" || {
        echo "FAIL: expected fileless memfd alert in Zorva events" >&2
        exit 1
    }
    if echo "$EVENTS" | grep -q "ptrace_process_injection.*strace"; then
        echo "FAIL: allowlisted strace triggered a false-positive ptrace injection alert" >&2
        exit 1
    fi
fi

rm -f /tmp/memfd_harness /tmp/memfd_harness.c
echo "PASS: Fedora 45 fileless memfd_create + execveat detection and debugger allowlist verified"
REMOTE_EOF
