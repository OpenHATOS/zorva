#!/usr/bin/env bash
# Real Flatpak and peer-credential test without a VM or host user installation.
# Requires bubblewrap, subordinate UID/GID mappings, Flatpak, setpriv and a built agent.
set -euo pipefail
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
root=$(cd -- "$script_dir/../.." && pwd)
agent=${ZORVA_AGENT_BINARY:-$root/client/target/debug/zorvad}
[[ -x "$agent" ]] || { echo "Agent executable not found: $agent" >&2; exit 1; }
agent=$(realpath "$agent")
work=$(mktemp -d "${TMPDIR:-/tmp}/zorva-two-user.XXXXXX")
chmod 755 "$work"
trap 'rm -rf -- "$work"' EXIT
cat > "$work/passwd" <<'PASSWD'
root:x:0:0:root:/root:/bin/sh
fixture1:x:1001:1001:Fixture One:/tmp/users/1001:/bin/sh
fixture2:x:1002:1002:Fixture Two:/tmp/users/1002:/bin/sh
PASSWD
# Hide host D-Bus sockets as well as network access. Delete subordinate-user
# files while still inside the namespace, where their owners are mapped.
unshare --user --map-root-user --map-auto --fork bwrap --unshare-net \
    --ro-bind / / --bind "$work" /tmp --ro-bind "$work/passwd" /etc/passwd \
    --ro-bind "$agent" /tmp/zorvad --ro-bind "$script_dir" /opt \
    --tmpfs /var/lib --tmpfs /run --proc /proc --dev /dev -- \
    /bin/bash -c 'set -e; trap "rm -rf /tmp/users" EXIT; bash /opt/flatpak-namespace-fixture.sh; python3 /opt/flatpak-namespace-check.py'
