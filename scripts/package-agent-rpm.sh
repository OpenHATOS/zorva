#!/usr/bin/env bash
# Package native release binaries in an installable Fedora RPM.
set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "Usage: $0 RELEASE_BIN_DIR OUTPUT_DIR" >&2
    exit 2
fi

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
release_dir="$(cd "$1" && pwd)"
mkdir -p "$2"
output_dir="$(cd "$2" && pwd)"
version="$(cargo metadata --manifest-path "$repo_dir/client/Cargo.toml" \
    --no-deps --locked --format-version 1 |
    jq -er '.packages[] | select(.name == "mdm-service") | .version')"

# Keep each build's intermediate files separate.
rpm_tree="$(mktemp -d)"
trap 'rm -rf -- "$rpm_tree"' EXIT
rpmbuild -bb "$repo_dir/client/deploy/rpm/zorva-agent.spec" \
    --define "_topdir $rpm_tree" \
    --define "_rpmdir $output_dir" \
    --define 'debug_package %{nil}' \
    --define "zorva_version ${version/-/~}" \
    --define "zorva_client $repo_dir/client" \
    --define "zorva_binaries $release_dir"
