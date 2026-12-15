#!/usr/bin/env bash
# Exercise a real Flatpak CLI and isolated user installation without a VM or network.
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/zorva-real-flatpak.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
export FLATPAK_USER_DIR="$work/user"
export XDG_CACHE_HOME="$work/cache"
export XDG_CONFIG_HOME="$work/config"
export XDG_DATA_HOME="$work/data"
mkdir -p "$work/app/files/bin" "$work/app/files/share/app-info/xmls" "$FLATPAK_USER_DIR" "$work/runtime/files" "$work/runtime/usr/bin"
cat > "$work/app/metadata" <<'META'
[Application]
name=org.example.ZorvaTest
runtime=org.example.Platform/x86_64/stable
sdk=org.example.Sdk/x86_64/stable
command=zorva-test
META
printf '#!/bin/sh\nexit 0\n' > "$work/app/files/bin/zorva-test"
chmod +x "$work/app/files/bin/zorva-test"
cat > "$work/catalog.xml" <<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<components version="0.9" origin="zorva-fixture"><component type="desktop-application"><id>org.example.ZorvaTest</id><name>Zorva Test</name><summary>Local test fixture</summary><bundle type="flatpak">app/org.example.ZorvaTest/x86_64/stable</bundle><releases><release version="1.0" date="2026-01-01"/></releases></component></components>
XML
gzip -c "$work/catalog.xml" > "$work/app/files/share/app-info/xmls/org.example.ZorvaTest.xml.gz"
flatpak build-finish --command=zorva-test "$work/app" >/dev/null
flatpak build-export "$work/repo" "$work/app" stable >/dev/null
flatpak build-update-repo "$work/repo" >/dev/null
flatpak remote-add --user --no-gpg-verify zorva-fixture "file://$work/repo"
flatpak install --user --noninteractive --no-deps --no-related zorva-fixture org.example.ZorvaTest stable
flatpak update --user --appstream zorva-fixture
# An app without catalog release data has no version in `flatpak list`.
mkdir -p "$work/unversioned/files/bin"
cat > "$work/unversioned/metadata" <<'META'
[Application]
name=org.example.ZorvaUnversioned
runtime=org.example.Platform/x86_64/stable
sdk=org.example.Sdk/x86_64/stable
command=fixture
META
printf '#!/bin/sh\nexit 0\n' > "$work/unversioned/files/bin/fixture"
chmod +x "$work/unversioned/files/bin/fixture"
flatpak build-finish --command=fixture "$work/unversioned" >/dev/null
flatpak build-export "$work/repo" "$work/unversioned" stable >/dev/null
flatpak install --user --noninteractive --no-deps --no-related zorva-fixture org.example.ZorvaUnversioned stable
cat > "$work/runtime/metadata" <<'META'
[Runtime]
name=org.example.Platform
runtime=org.example.Platform/x86_64/stable
sdk=org.example.Sdk/x86_64/stable
META
printf '#!/bin/sh\nexit 0\n' > "$work/runtime/usr/bin/fixture"
chmod +x "$work/runtime/usr/bin/fixture"
flatpak build-finish --no-exports "$work/runtime" >/dev/null
flatpak build-export --runtime "$work/repo" "$work/runtime" stable >/dev/null
flatpak install --user --runtime --noninteractive --no-deps --no-related zorva-fixture org.example.Platform stable
ZORVA_TEST_FLATPAK_USER_DIR="$FLATPAK_USER_DIR" CARGO_BUILD_JOBS=1 cargo test --manifest-path "$root/client/Cargo.toml" -p zorva-agent --test user_flatpak real_user_flatpak_inventory_matches_local_advisory -- --ignored
