# AGENTS.md

Instructions for coding agents working in `OpenHATOS/mdm`.

## Purpose

Open source, self-hostable device management and compliance tools that give families, small businesses, and nonprofits enterprise-grade control at little or no software cost. Paid SaaS hosting and consulting fund the project, but never gate features. Read [`MISSION.md`](MISSION.md) before planning features, and use its guiding principles to resolve design trade-offs.

## Architecture

- **Rust Edition 2024 / Resolver v3** multi-crate workspace (MSRV is defined in `Cargo.toml` and verified in CI; `rust-toolchain.toml` tracks `stable`).
- **Client & shared crates (`MIT OR Apache-2.0`):** `mdm-core`, `mdm-ipc`, `mdm-service` (`mdm-serviced`), `mdm-cli` (`mdm`), `mdm-gui` (Iced).
- **Server & Web UI (`AGPL-3.0-or-later`):** `mdm-api` (Axum + PostgreSQL via `sqlx`), `web/` (Nuxt 3 static site), `Dockerfile`, `deploy/helm/mdm-api/`.
- **Data flow:** `mdm` / `mdm-gui` ↔ `mdm-serviced` (localhost IPC) → `mdm-api` (optional remote sync) ← `web/` (static Nuxt UI).

## Mandatory Quality Gates

Run these before reporting any task complete:

```bash
just ci            # fmt-check, clippy (-D warnings), doc (-D warnings), nextest, doctests
just helm-lint     # helm lint + helm template
just web-generate  # static Nuxt build
cargo deny check   # license, advisory, ban, and source policy
bessemer           # rusty-dev maturity gate (configured in bessemer.toml)
```

## Coding & Safety Rules

- `unsafe_code = "forbid"` workspace-wide. Never use bare `#[allow(...)]`; use `#[expect(clippy::..., reason = "...")]`.
- Never panic (`unwrap`, `expect`, unchecked indexing) on untrusted input in handlers, parsers, or CLI/GUI code.
- Return RFC 9457 Problem Details (`application/problem+json`) for all `mdm-api` errors; never leak internal SQL or stack errors to clients.
- Use pure-Rust TLS (`rustls`), never `openssl-sys`.
- **All functional and end-to-end (E2E) tests MUST run strictly inside isolated VMs** (QEMU/KVM via `just e2e-qemu`), **never directly on the dev workstation**. Only pure unit and in-memory tests (`just ci`) run on the host; **never mutate dev workstation packages, systemd units, firewall/nftables, dconf, CA trust stores, WireGuard interfaces, or host networking**.
