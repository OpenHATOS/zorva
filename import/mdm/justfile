set shell := ["bash", "-euo", "pipefail", "-c"]

# Run all Rust checks (format, clippy, docs, tests)
ci: fmt-check clippy doc test

# Format Rust workspace
fmt:
    cargo fmt --all

# Verify formatting
fmt-check:
    cargo fmt --all --check

# Run Clippy with zero warnings
clippy:
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings

# Build Rust documentation with zero warnings
doc:
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked

# Run unit, integration, and doc tests
test:
    cargo nextest run --workspace --locked
    cargo test --workspace --doc --locked

# Run the Web API locally
run-api:
    cargo run -p mdm-api

# Run the local device service daemon
run-service:
    cargo run -p mdm-service

# Run the CLI against the local service
run-cli *ARGS:
    cargo run -p mdm-cli -- {{ARGS}}

# Run the desktop GUI against the local service
run-gui:
    cargo run -p mdm-gui

# Generate static Nuxt web UI
web-generate:
    cd web && npm run generate

# Lint Helm chart
helm-lint:
    helm lint deploy/helm/mdm-api
    helm template mdm-api deploy/helm/mdm-api > /dev/null

# Run supply-chain and workflow security checks
security:
    cargo deny check
    cargo audit
    cargo vet --locked
    zizmor .github/workflows

# Check rusty-dev maturity gate
maturity:
    bessemer

# Generate LCOV coverage for SonarCloud
coverage:
    mkdir -p build/sonar
    cargo llvm-cov nextest --workspace --locked --lcov --output-path build/sonar/lcov.info

# Run Snyk scans (requires snyk CLI and SNYK_TOKEN or `snyk auth`)
snyk:
    bash scripts/snyk-scan.sh

# Run isolated two-VM QEMU/KVM functional test (Fedora 45 client + PostgreSQL server)
e2e-qemu:
    bash tests/e2e/qemu/run-e2e.sh
