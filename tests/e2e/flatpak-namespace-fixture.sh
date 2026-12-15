#!/usr/bin/env bash
set -euo pipefail
    mkdir -p /tmp/zorva-flatpak-repo-build
    for id in 1001 1002; do
        app="org.example.User$id"
        runtime="org.example.Runtime$id"
        appdir="/tmp/zorva-flatpak-repo-build/$app"
        runtimedir="/tmp/zorva-flatpak-repo-build/$runtime"
        mkdir -p "$appdir/files/bin" "$appdir/files/share/app-info/xmls" "$runtimedir/files" "$runtimedir/usr/bin"
        printf '[Application]\nname=%s\nruntime=%s/x86_64/stable\nsdk=org.example.Sdk/x86_64/stable\ncommand=fixture\n' "$app" "$runtime" > "$appdir/metadata"
        printf '#!/bin/sh\nexit 0\n' > "$appdir/files/bin/fixture"
        chmod +x "$appdir/files/bin/fixture"
        printf '<components version="0.9" origin="zorva-fixture"><component type="desktop-application"><id>%s</id><name>Fixture</name><summary>Local fixture</summary><bundle type="flatpak">app/%s/x86_64/stable</bundle><releases><release version="1.0" date="2026-01-01"/></releases></component></components>\n' "$app" "$app" | gzip -c > "$appdir/files/share/app-info/xmls/$app.xml.gz"
        flatpak build-finish --command=fixture "$appdir" >/dev/null
        flatpak build-export /tmp/zorva-flatpak-repo "$appdir" stable >/dev/null
        printf '[Runtime]\nname=%s\nruntime=%s/x86_64/stable\nsdk=org.example.Sdk/x86_64/stable\n' "$runtime" "$runtime" > "$runtimedir/metadata"
        printf '#!/bin/sh\nexit 0\n' > "$runtimedir/usr/bin/fixture"
        chmod +x "$runtimedir/usr/bin/fixture"
        flatpak build-finish --no-exports "$runtimedir" >/dev/null
        flatpak build-export --runtime /tmp/zorva-flatpak-repo "$runtimedir" stable >/dev/null
    done
    flatpak build-update-repo /tmp/zorva-flatpak-repo >/dev/null
