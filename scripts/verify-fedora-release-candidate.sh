#!/usr/bin/env bash
# Verify the exact package set and source revision of a Fedora release candidate.
set -euo pipefail

if [[ $# -lt 2 || $# -gt 3 || ! "$2" =~ ^[0-9a-f]{40}$ || ( $# -eq 3 && "$3" != --with-selinux ) ]]; then
    echo "Usage: $0 CANDIDATE_DIR EXPECTED_GIT_COMMIT [--with-selinux]" >&2
    exit 2
fi
expected_names=$'zorva-agent.x86_64\nzorva-server.x86_64'
expected_count=2
if [[ "${3:-}" == --with-selinux ]]; then
    expected_names=$'zorva-agent-selinux.noarch\nzorva-agent.x86_64\nzorva-server.x86_64'
    expected_count=3
fi

cd -- "$1"
if [[ ! -f SOURCE_COMMIT || -L SOURCE_COMMIT ]] || [[ "$(cat SOURCE_COMMIT)" != "$2" ]]; then
    echo "error: candidate does not match source commit $2" >&2
    exit 1
fi
shopt -s nullglob
rpms=(./*.rpm)
if [[ "${#rpms[@]}" -ne "$expected_count" || ! -f SHA256SUMS || -L SHA256SUMS ]]; then
    echo "error: the candidate must contain exactly $expected_count RPMs and a checksum file" >&2
    exit 1
fi
for package in "${rpms[@]}"; do
    if [[ ! -f "$package" || -L "$package" ]]; then
        echo "error: candidate package is not a regular file" >&2
        exit 1
    fi
done
# Compute checksums for known local files instead of opening paths from the manifest.
if ! cmp -s SHA256SUMS <(sha256sum -- SOURCE_COMMIT "${rpms[@]}"); then
    echo "error: the candidate files do not match SHA256SUMS" >&2
    exit 1
fi
names="$(rpm -qp --queryformat '%{NAME}.%{ARCH}\n' -- "${rpms[@]}" | LC_ALL=C sort)"
if [[ "$names" != "$expected_names" ]]; then
    echo "error: unexpected package name or architecture in the candidate" >&2
    exit 1
fi
echo "Verified Fedora RPMs for $2"
