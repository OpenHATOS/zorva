#!/usr/bin/env bash
# Scan the active Zorva projects. Run from the repository root.
set -euo pipefail

: "${SNYK_ORG:?Set SNYK_ORG to the Snyk organization ID.}"
status=0

scan() {
    snyk "$@" --org="$SNYK_ORG" || status=1
}

scan code test client
scan code test server
scan code test web

for project in server/console web; do
    scan test --file="$project/package-lock.json" --package-manager=npm
done

for workspace in client server; do
    cargo cyclonedx --manifest-path "$workspace/Cargo.toml" --format json \
        --spec-version 1.6 --all-features --override-filename zorva-snyk.cdx
    mapfile -d '' -t sboms < <(find "$workspace/crates" -name zorva-snyk.cdx.json -print0)
    if [[ "${#sboms[@]}" -eq 0 ]]; then
        echo "No Cargo SBOMs generated for $workspace." >&2
        exit 1
    fi
    for sbom in "${sboms[@]}"; do
        scan sbom test --file="$sbom"
    done
done

rendered_chart="$(mktemp -d)"
trap 'rm -- "$rendered_chart/zorva.yaml"; rmdir -- "$rendered_chart"' EXIT
helm template zorva server/deploy/helm/zorva \
    --set image=example.invalid/zorva:scan \
    --set serverSecret=scan-server,tlsSecret=scan-tls \
    --set relay.enabled=true,relay.ticketSecret=scan-relay > "$rendered_chart/zorva.yaml"
scan iac test "$rendered_chart/zorva.yaml"
exit "$status"
