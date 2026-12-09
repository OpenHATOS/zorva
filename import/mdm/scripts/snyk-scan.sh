#!/usr/bin/env bash
# Runs Snyk dependency, code, and IaC scans across OpenHATOS/mdm, writing reports to build/snyk/.
set -euo pipefail

mkdir -p build/snyk

echo "==> Snyk Open Source (Cargo)"
snyk test --all-projects --json-file-output=build/snyk/snyk-oss.json || true

echo "==> Snyk Code (SAST)"
snyk code test --sarif-file-output=build/snyk/snyk-code.sarif || true

echo "==> Snyk IaC (Helm & Dockerfile)"
snyk iac test deploy/helm/mdm-api --json-file-output=build/snyk/snyk-iac.json || true

echo "Snyk reports written to build/snyk/"
