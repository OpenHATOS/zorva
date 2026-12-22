# Run local checks for the documentation and any imported Rust workspaces.
ci: workflows docs
    @for workspace in client server; do \
        if [ -f "$workspace/Cargo.toml" ]; then \
            just rust "$workspace" && just rust-msrv "$workspace" && just rust-security "$workspace" || exit "$?"; \
        else \
            echo "Rust checks skipped: $workspace/Cargo.toml is absent"; \
        fi; \
    done
    just license-boundary

workflows:
    actionlint
    zizmor --offline .github/workflows

docs:
    npm --prefix web ci
    npm --prefix web run build

[working-directory: workspace]
rust workspace:
    cargo fmt --all --check
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked
    cargo nextest run --workspace --locked
    cargo nextest run --workspace --all-features --locked
    cargo test --workspace --doc --all-features --locked

[working-directory: workspace]
rust-msrv workspace:
    bash ../scripts/check-rust-msrv.sh

[working-directory: workspace]
rust-security workspace:
    test -f deny.toml
    test -f supply-chain/config.toml
    cargo deny check
    cargo audit
    cargo vet --locked

license-boundary:
    @if [ -f client/Cargo.toml ]; then bash -o pipefail -c 'cargo metadata --manifest-path client/Cargo.toml --locked --all-features --format-version 1 | python3 scripts/check-client-dependencies.py'; fi

# Run the inherited device management scenario in two Fedora VMs.
vm-mdm:
    bash tests/e2e/qemu/run-e2e.sh

# Collect the inherited agent domain’s SELinux denials in disposable guests.
vm-selinux-audit:
    ZORVA_TEST_SELINUX_AUDIT=1 KEEP_E2E_ARTIFACTS=1 bash tests/e2e/qemu/run-e2e.sh

vm-selinux-enforcing:
    ZORVA_TEST_SELINUX_ENFORCING=1 KEEP_E2E_ARTIFACTS=1 bash tests/e2e/qemu/run-e2e.sh

# Build both Fedora RPMs and export them only after the two-VM test passes.
fedora-release-candidate output="target/fedora-release-candidate":
    ZORVA_TEST_RELAY=1 SKIP_CARGO_BUILD=0 ZORVA_TEST_RPM_DIR= ZORVA_TESTED_RPM_DIR={{quote(output)}} bash tests/e2e/qemu/run-e2e.sh

fedora-enforcing-release-candidate output="target/fedora-enforcing-release-candidate":
    ZORVA_TEST_SELINUX_ENFORCING=1 ZORVA_TEST_RELAY=1 SKIP_CARGO_BUILD=0 ZORVA_TEST_RPM_DIR= ZORVA_TESTED_RPM_DIR={{quote(output)}} bash tests/e2e/qemu/run-e2e.sh

# Run deep scan from a file on one device to the block on a second device.
# Refer to the start of the script for the necessary variables.
vm-deep-scan:
    bash tests/e2e/deep-scan/run.sh

# Run the inherited endpoint protection scenarios in a Fedora VM.
vm-eep:
    bash tests/vm/run-fedora-vm-tests.sh
