#!/usr/bin/env bash
# Build the phase 2 static guest image (kernel, rootfs, manifest and optional
# Ed25519 signature) with rootless podman.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTPUT=""
VERSION="$(date -u +%Y%m%d)"
SIGNING_KEY=""
SKIP_SIGN=0
GUEST_AGENT="${ZORVA_GUEST_AGENT_BIN:-}"

usage() {
  cat <<'EOF'
Usage: build.sh --output DIR [options]

Options:
  --output DIR         Output directory (default: server/deploy/analyzer-images/out)
  --version VERSION    Image version string (default: UTC date)
  --guest-agent PATH   Static zorva-analyzer-guest binary
  --signing-key PEM    Ed25519 private key in PEM (default: SIGNING_KEY_FILE)
  --skip-sign          Do not create static.manifest.json.sig
  -h, --help           Show this help
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --output)
      OUTPUT="${2:?--output requires a value}"
      shift 2
      ;;
    --version)
      VERSION="${2:?--version requires a value}"
      shift 2
      ;;
    --guest-agent)
      GUEST_AGENT="${2:?--guest-agent requires a value}"
      shift 2
      ;;
    --signing-key)
      SIGNING_KEY="${2:?--signing-key requires a value}"
      shift 2
      ;;
    --skip-sign)
      SKIP_SIGN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ -z "$OUTPUT" ]; then
  OUTPUT="$SCRIPT_DIR/out"
fi
if [ "$SKIP_SIGN" -eq 0 ] && [ -z "$SIGNING_KEY" ]; then
  SIGNING_KEY="${SIGNING_KEY_FILE:-}"
fi

if [ -z "$GUEST_AGENT" ]; then
  for candidate in \
    "$SCRIPT_DIR/../../target/x86_64-unknown-linux-musl/release/zorva-analyzer-guest" \
    "$SCRIPT_DIR/../../target/release/zorva-analyzer-guest"; do
    if [ -f "$candidate" ]; then
      GUEST_AGENT="$candidate"
      break
    fi
  done
fi
if [ -z "$GUEST_AGENT" ] || [ ! -f "$GUEST_AGENT" ]; then
  echo "guest agent binary not found; set --guest-agent or ZORVA_GUEST_AGENT_BIN" >&2
  exit 1
fi

mkdir -p "$OUTPUT"
CONTEXT="$(mktemp -d)"
trap 'rm -rf "$CONTEXT"' EXIT

cp "$SCRIPT_DIR/Containerfile.kernel" "$SCRIPT_DIR/Containerfile.rootfs" \
   "$SCRIPT_DIR/kernel-zorva.fragment" "$SCRIPT_DIR/versions.lock.json" \
   "$SCRIPT_DIR/requirements-unblob.txt" "$CONTEXT/"
mkdir -p "$CONTEXT/guest-agent" "$CONTEXT/external"
cp "$GUEST_AGENT" "$CONTEXT/guest-agent/zorva-analyzer-guest"
chmod 0644 "$CONTEXT/guest-agent/zorva-analyzer-guest"

python3 - "$SCRIPT_DIR/versions.lock.json" > "$CONTEXT/external.list" <<'PY'
import json
import pathlib
import sys

lock = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
for item in lock.get("external", []):
    print("\t".join([item["name"], item["version"], item["filename"], item["url"], item["sha256"]]))
PY
: > "$CONTEXT/external/checksums.txt"
while IFS=$'\t' read -r name version filename url sha; do
  [ -n "$name" ] || continue
  curl -fsSL --retry 3 --max-time 600 -o "$CONTEXT/external/$filename" "$url"
  printf '%s  %s\n' "$sha" "$filename" >> "$CONTEXT/external/checksums.txt"
done < "$CONTEXT/external.list"

KERNEL_TAG="zorva-analyzer-kernel:local-${VERSION}"
ROOTFS_TAG="zorva-analyzer-rootfs:local-${VERSION}"
# The kernel build is slow, so an error in the root file system shows first.
podman build --pull=missing -t "$ROOTFS_TAG" -f "$CONTEXT/Containerfile.rootfs" "$CONTEXT"
podman build --pull=missing -t "$KERNEL_TAG" -f "$CONTEXT/Containerfile.kernel" "$CONTEXT"

KERNEL_CONTAINER="zorva-analyzer-kernel-$$-$RANDOM"
ROOTFS_CONTAINER="zorva-analyzer-rootfs-$$-$RANDOM"
cleanup_containers() {
  podman rm -f "$KERNEL_CONTAINER" "$ROOTFS_CONTAINER" >/dev/null 2>&1 || true
}
trap 'cleanup_containers; rm -rf "$CONTEXT"' EXIT

# The images have no command. Podman before version 5 needs one, also when the
# container never starts.
podman create --name "$KERNEL_CONTAINER" "$KERNEL_TAG" none >/dev/null
# The analyzer makes verified files read-only, so remove the files of an
# earlier build.
rm -f "$OUTPUT"/{vmlinux,static-rootfs.ext4,static.manifest.json}
podman cp "$KERNEL_CONTAINER:/vmlinux" "$OUTPUT/vmlinux"
podman create --name "$ROOTFS_CONTAINER" "$ROOTFS_TAG" none >/dev/null
podman cp "$ROOTFS_CONTAINER:/static-rootfs.ext4" "$OUTPUT/static-rootfs.ext4"
podman cp "$ROOTFS_CONTAINER:/rpm-tools.json" "$CONTEXT/rpm-tools.json"
cleanup_containers

KERNEL_SHA="$(sha256sum "$OUTPUT/vmlinux" | awk '{print $1}')"
ROOTFS_SHA="$(sha256sum "$OUTPUT/static-rootfs.ext4" | awk '{print $1}')"
AGENT_SHA="$(sha256sum "$CONTEXT/guest-agent/zorva-analyzer-guest" | awk '{print $1}')"

python3 - "$OUTPUT" "$VERSION" "$KERNEL_SHA" "$ROOTFS_SHA" "$AGENT_SHA" "$SCRIPT_DIR/versions.lock.json" "$CONTEXT/rpm-tools.json" <<'PY'
import json
import pathlib
import sys

out, version, kernel_sha, rootfs_sha, agent_sha, lock_path, rpm_tools_path = sys.argv[1:8]
lock = json.loads(pathlib.Path(lock_path).read_text(encoding="utf-8"))
rpm_tools = json.loads(pathlib.Path(rpm_tools_path).read_text(encoding="utf-8"))
tools = dict(rpm_tools)
for item in lock.get("external", []):
    tools[item["name"]] = item["version"]
manifest = {
    "schema_version": 1,
    "name": "static",
    "version": version,
    "kernel": "vmlinux",
    "kernel_sha256": kernel_sha,
    "rootfs": "static-rootfs.ext4",
    "rootfs_sha256": rootfs_sha,
    "guest_agent_sha256": agent_sha,
    "tools": tools,
}
manifest_path = pathlib.Path(out) / "static.manifest.json"
manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY

MANIFEST="$OUTPUT/static.manifest.json"
SIGNATURE="$OUTPUT/static.manifest.json.sig"
# A signature from an earlier build does not match the new manifest.
rm -f "$SIGNATURE"
if [ "$SKIP_SIGN" -eq 0 ] && [ -n "$SIGNING_KEY" ]; then
  openssl pkeyutl -sign -rawin -inkey "$SIGNING_KEY" -in "$MANIFEST" -out "$SIGNATURE"
elif [ "$SKIP_SIGN" -eq 0 ]; then
  echo "warning: no signing key; static.manifest.json is not signed" >&2
fi

ARCHIVE="$OUTPUT/zorva-analyzer-static-${VERSION}.tar.gz"
FILES=("$OUTPUT/static.manifest.json" "$OUTPUT/vmlinux" "$OUTPUT/static-rootfs.ext4")
if [ -f "$SIGNATURE" ]; then
  FILES+=("$SIGNATURE")
fi
tar -czf "$ARCHIVE" -C "$OUTPUT" "${FILES[@]##*/}"

echo "Built static image $VERSION in $OUTPUT"
