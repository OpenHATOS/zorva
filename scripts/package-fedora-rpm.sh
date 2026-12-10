#!/usr/bin/env bash
# Package native release binaries in an installable Fedora RPM.
set -euo pipefail

if [[ $# -ne 3 ]]; then
    echo "Usage: $0 {agent|agent-selinux|server} RELEASE_BIN_DIR OUTPUT_DIR" >&2
    exit 2
fi

case "$1" in
    agent|agent-selinux) workspace=client; crate=zorva-agent ;;
    server) workspace=server; crate=zorva-server ;;
    *) echo "error: unknown package '$1'" >&2; exit 2 ;;
esac
package="$1"
repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
release_dir="$(cd "$2" && pwd)"
mkdir -p "$3"
output_dir="$(cd "$3" && pwd)"
version="$(cargo metadata --manifest-path "$repo_dir/$workspace/Cargo.toml" \
    --no-deps --locked --format-version 1 |
    jq -er --arg crate "$crate" '.packages[] | select(.name == $crate) | .version')"

console_args=()
if [[ "$package" == server ]]; then
    if [[ -z "${ZORVA_CONSOLE_BUILD_DIR:-}" ]]; then
        NUXT_PUBLIC_API_BASE= npm --prefix "$repo_dir/server/console" ci
        NUXT_PUBLIC_API_BASE= npm --prefix "$repo_dir/server/console" run generate
    fi
    console_dir="$(cd "${ZORVA_CONSOLE_BUILD_DIR:-$repo_dir/server/console/.output/public}" && pwd)"
    test -f "$console_dir/index.html"
    test -f "$console_dir/200.html"
    console_args+=(--define "zorva_console $console_dir")
fi

# Keep each build's intermediate files separate.
rpm_tree="$(mktemp -d)"
trap 'rm -rf -- "$rpm_tree"' EXIT
rpmbuild -bb "$repo_dir/$workspace/deploy/rpm/zorva-$package.spec" \
    --define "_topdir $rpm_tree" \
    --define "_rpmdir $output_dir" \
    --define 'debug_package %{nil}' \
    --define "zorva_version ${version/-/~}" \
    --define "zorva_workspace $repo_dir/$workspace" \
    --define "zorva_binaries $release_dir" "${console_args[@]}"
