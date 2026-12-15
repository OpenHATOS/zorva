#!/usr/bin/env bash
# Run the WireGuard recovery tests without changing the host network.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
for tool in cargo unshare nsenter mount ip wg ping; do
    command -v "$tool" >/dev/null || { echo "missing tool: $tool" >&2; exit 1; }
done
for module in wireguard veth dummy; do
    [[ -d "/sys/module/$module" ]] || {
        echo "required kernel module is not loaded: $module" >&2
        exit 1
    }
done
parent_netns="$(readlink /proc/self/ns/net)"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}"
# The inner shell receives the root and namespace as positional arguments.
# shellcheck disable=SC2016
exec unshare --user --map-root-user --mount --net sh -c '
    set -eu
    mount -t sysfs sysfs /sys
    cd "$1"
    export ZORVA_TEST_PARENT_NETNS="$2"
    cargo test --locked --manifest-path client/Cargo.toml -p zorva-mesh --lib \
        bootstrap_recovery_ -- --ignored --test-threads=1
    exec cargo test --locked --manifest-path server/Cargo.toml -p zorva-server --lib \
        peer_command_adds_and_removes_a_real_wireguard_peer -- --ignored
' sh "$root" "$parent_netns"
