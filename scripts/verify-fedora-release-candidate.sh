#!/usr/bin/env bash
# Verify the exact package pair and source revision of a Fedora release candidate.
set -euo pipefail

if [[ $# -ne 2 || ! "$2" =~ ^[0-9a-f]{40}$ ]]; then
    echo "Usage: $0 CANDIDATE_DIR EXPECTED_GIT_COMMIT" >&2
    exit 2
fi

cd -- "$1"
if [[ ! -f SOURCE_COMMIT || -L SOURCE_COMMIT ]] || [[ "$(cat SOURCE_COMMIT)" != "$2" ]]; then
    echo "error: candidate does not match source commit $2" >&2
    exit 1
fi
shopt -s nullglob
rpms=(./*.rpm)
if [[ "${#rpms[@]}" -ne 2 || ! -f SHA256SUMS || -L SHA256SUMS ]]; then
    echo "error: the candidate must contain exactly two RPMs and a checksum file" >&2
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
names="$(rpm -qp --queryformat '%{NAME}.%{ARCH}\n' -- "${rpms[@]}" | sort)"
if [[ "$names" != $'zorva-agent.x86_64\nzorva-server.x86_64' ]]; then
    echo "error: expected the Zorva agent and server x86-64 RPMs" >&2
    exit 1
fi
echo "Verified Fedora RPMs for $2"
