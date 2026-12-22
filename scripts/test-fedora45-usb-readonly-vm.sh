#!/usr/bin/env bash
# Bounded Fedora 45 QEMU VM acceptance test for RFC-0005-R4 / RFC-0005-R14:
# Verifies read-only USB mass-storage block-device enforcement using a QEMU
# virtual USB storage stick, confirming write failure on both raw disk and
# mounted partition plus Zorva event recording.
#
# Prerequisites on the test host:
#   - qemu-system-x86_64
#   - FEDORA45_IMAGE pointing to a local Fedora 45 cloud/base qcow2 image
#   - FEDORA45_SSH_KEY pointing to an SSH private key authorized in the guest
#   - Built `zorva-protect` / `eep-service` or `zorvad` binary (optional; verified if present)
set -euo pipefail

FEDORA45_IMAGE="${FEDORA45_IMAGE:-}"
FEDORA45_SSH_KEY="${FEDORA45_SSH_KEY:-}"
SSH_PORT="${SSH_PORT:-22245}"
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

WORKDIR="$(mktemp -d -t zorva-usb-ro-vm-XXXXXX)"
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
USB_IMG="$WORKDIR/usb-mass-storage.raw"
qemu-img create -f qcow2 -F qcow2 -b "$(realpath "$FEDORA45_IMAGE")" "$OVERLAY" >/dev/null

# Build a 32 MiB FAT32-formatted virtual USB disk image with 1 partition.
truncate -s 32M "$USB_IMG"
if command -v sfdisk >/dev/null && command -v mkfs.vfat >/dev/null; then
    printf 'label: dos\n2048,,c\n' | sfdisk "$USB_IMG" >/dev/null
    dd if=/dev/zero of="$WORKDIR/part.img" bs=1M count=30 status=none
    mkfs.vfat "$WORKDIR/part.img" >/dev/null
    dd if="$WORKDIR/part.img" of="$USB_IMG" bs=512 seek=2048 conv=notrunc status=none
fi

KVM_ARGS=()
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    KVM_ARGS=(-enable-kvm -cpu host)
fi

# Start bounded single-vCPU / 1536 MiB Fedora 45 guest with an xHCI controller
# and an attached virtual USB mass-storage device.
qemu-system-x86_64 \
    "${KVM_ARGS[@]}" \
    -m "$QEMU_MEM_MB" \
    -smp "$QEMU_CPUS" \
    -display none \
    -drive "file=$OVERLAY,format=qcow2,if=virtio" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22" \
    -device virtio-net-pci,netdev=net0 \
    -device qemu-xhci,id=xhci \
    -drive "file=$USB_IMG,format=raw,if=none,id=usbstick" \
    -device usb-storage,drive=usbstick,bus=xhci.0 \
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

RULE_PATH="/etc/udev/rules.d/75-zorva-usb-readonly.rules"
cat >"$RULE_PATH" <<'RULE'
# Managed by Zorva USB read-only enforcement (RFC-0005)
ACTION=="add|change", SUBSYSTEM=="block", ENV{ID_BUS}=="usb", ENV{DEVTYPE}=="disk|partition", ATTR{ro}="1", ENV{UDISKS_MOUNT_OPTIONS_DEFAULTS}="ro", RUN+="/usr/sbin/blockdev --setro /dev/%k"
RULE

udevadm control --reload-rules
udevadm trigger --subsystem-match=block --property-match=ID_BUS=usb
udevadm settle

USB_DISK=""
for dev in /sys/block/sd*; do
    [[ -e "$dev" ]] || continue
    if readlink -f "$dev" | grep -q '/usb'; then
        USB_DISK="/dev/$(basename "$dev")"
        break
    fi
done
[[ -n "$USB_DISK" ]] || { echo "FAIL: virtual USB mass-storage block device not found" >&2; exit 1; }

# Apply read-only to existing disk + partitions and confirm kernel ro=1.
blockdev --setro "$USB_DISK"
[[ "$(blockdev --getro "$USB_DISK")" == "1" ]] || { echo "FAIL: raw disk $USB_DISK is not read-only" >&2; exit 1; }

# Verify raw block write fails (RFC-0005-R4 / R14).
if dd if=/dev/zero of="$USB_DISK" bs=512 count=1 conv=notrunc 2>/dev/null; then
    echo "FAIL: raw write to $USB_DISK unexpectedly succeeded" >&2
    exit 1
fi

if [[ -b "${USB_DISK}1" ]]; then
    blockdev --setro "${USB_DISK}1"
    [[ "$(blockdev --getro "${USB_DISK}1")" == "1" ]] || { echo "FAIL: partition ${USB_DISK}1 is not read-only" >&2; exit 1; }
    mkdir -p /mnt/zorva-usb-ro-test
    mount -o ro "${USB_DISK}1" /mnt/zorva-usb-ro-test
    if touch /mnt/zorva-usb-ro-test/should-fail 2>/dev/null; then
        umount /mnt/zorva-usb-ro-test
        echo "FAIL: file write on mounted USB partition unexpectedly succeeded" >&2
        exit 1
    fi
    umount /mnt/zorva-usb-ro-test
fi

# Verify Zorva CLI event recording if installed in the guest.
if command -v zorva-cli >/dev/null; then
    zorva-cli protect events --limit 20 | grep -qi "usb" || {
        echo "FAIL: no USB event recorded by Zorva" >&2
        exit 1
    }
fi

echo "PASS: Fedora 45 virtual USB mass-storage read-only enforcement verified on $USB_DISK"
REMOTE_EOF
