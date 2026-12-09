#!/usr/bin/env bash
set -euo pipefail

# A workspace can inherit its Rust version or declare one per package.
metadata=$(cargo metadata --locked --no-deps --format-version 1)
msrv=$(python3 -c '
import json
import sys

metadata = json.load(sys.stdin)
members = set(metadata["workspace_members"])
versions = []
for package in metadata["packages"]:
    if package["id"] not in members:
        continue
    version = package["rust_version"]
    if version is None:
        sys.exit("{} must declare rust-version".format(package["name"]))
    parts = tuple(map(int, version.split(".")))
    versions.append(parts + (0,) * (3 - len(parts)))

print(".".join(map(str, max(versions))))
' <<< "$metadata")

rustup toolchain install "$msrv" --profile minimal
rustc "+$msrv" --version
cargo "+$msrv" test --workspace --all-features --locked
