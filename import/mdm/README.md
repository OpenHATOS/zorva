<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/header-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/header.svg" />
    <img src="assets/header.svg" alt="OpenHATOS MDM Banner" width="100%" />
  </picture>
</p>

[![CI](https://github.com/OpenHATOS/mdm/actions/workflows/ci.yml/badge.svg)](https://github.com/OpenHATOS/mdm/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/version-0.1.0-blue.svg)](Cargo.toml)
[![License](https://img.shields.io/badge/license-MIT%2FApache--2.0%20%7C%20AGPL--3.0-green.svg)](LICENSE)

OpenHATOS MDM helps households and small businesses keep Fedora workstations encrypted, patched, and securely configured with clear check packs and guided fixes.

<p align="center">
  <img src="assets/logo.svg" alt="OpenHATOS MDM Shield Logo" height="80" />
</p>

## 📋 Table of Contents

- [✨ Features](#-features)
- [🚀 Quick Start](#-quick-start)
- [💡 Why OpenHATOS MDM?](#-why-openhatos-mdm)
- [📦 Installation](#-installation)
- [🛠️ Usage](#-usage)
- [📚 Documentation & Roadmap](#-documentation--roadmap)
- [🤝 Contributing](#-contributing)
- [⚖️ License](#️-license)

## ✨ Features

- **🛡️ Security Check Packs ([RFC-0002](https://github.com/OpenHATOS/mdm/wiki/RFC-0002-Check-Packs-Security-Baselines)):** Built-in `Essentials`, `Recommended`, and `Strict` baselines across disk encryption, firewall, Secure Boot, SELinux, SSH, updates, backups, and browsers.
- **🔒 Passkey-First Admin Console:** WebAuthn/passkey and OIDC SSO authentication with RBAC (`owner`, `admin`, `auditor`, `viewer`) and append-only audit trails.
- **🩹 Safe Remediation Guardrails:** Automatic enforcement previews changes first, validates syntax before replacing configs, rolls back on connectivity loss, and trips a 3-failure circuit breaker.
- **🏠 Built for Real People:** Single-host Podman Quadlet/Compose deployment, one-command `mdm enroll <code>`, offline `mdm checks` fix guides, alerts (SMTP, ntfy, webhook), and CSV/PDF compliance exports.
- **🗝️ Recovery Escrow & Incident Response:** AES-256-GCM LUKS2/Stratis recovery key escrow, signed remote lock/reboot/isolation/wipe commands, and staged rollout rings.

## 🚀 Quick Start

Start the server stack on one machine and check `/readyz`:

```bash
POSTGRES_PASSWORD=change-me podman compose -f deploy/single-host/compose.yaml up -d
curl -fsS http://127.0.0.1:8080/readyz
```

On a Fedora workstation, enroll with a code from `/fleet` and inspect checks:

```bash
mdm enroll mdm-enroll:<code-from-console>
mdm sync
mdm checks
```

## 💡 Why OpenHATOS MDM?

Enterprise MDM tools assume large IT teams, cloud lock-in, and opaque binary
agents. Households and small offices need something transparent, self-hosted,
and safe: one shared check model where every security setting reports clear
`pass`/`fail` status, explains why it matters, and lets non-specialists fix issues
step by step.

## 📦 Installation

Follow the full [Getting Started Guide](docs/GETTING_STARTED.md) for single-host
setup, admin bootstrap, and enrollment.

<details>
<summary>Alternative installs: Podman Quadlet, Kubernetes Helm, or building from source</summary>

- **Podman Quadlet (Fedora Server / CoreOS):** Copy `deploy/single-host/*.network`
  and `*.container` to `/etc/containers/systemd/`.
- **Kubernetes Helm:** Deploy the chart under `deploy/helm/mdm-api/`.
- **From Source (Rust 1.88+):**
  ```bash
  cargo build --workspace --locked
  ```

</details>

## 🛠️ Usage

| Command | Purpose | Auth Level |
| :--- | :--- | :--- |
| `mdm status` | Show local enrollment and patch summary | Any local user |
| `mdm checks` | List cached check results (failing first) | Any local user |
| `mdm checks show <id>` | Show why a check matters and how to fix it | Any local user |
| `mdm checks run` | Re-run all local security checks immediately | Any local user |
| `mdm enroll <code>` | Enroll device with pinned CA and default pack | Polkit admin |

Check compliance or export reports from `mdm-api` (or the Nuxt console):

```bash
curl -fsS -b cookies.txt http://127.0.0.1:8080/api/v1/fleet/compliance
curl -fsS -b cookies.txt "http://127.0.0.1:8080/api/v1/reports/compliance?format=pdf" -o report.pdf
```

## 📚 Documentation & Roadmap

- [Getting Started Guide](docs/GETTING_STARTED.md) — Server setup, admin passkey bootstrap, enrollment, and check packs.
- [RFC-0002: Check Packs & Security Baselines](https://github.com/OpenHATOS/mdm/wiki/RFC-0002-Check-Packs-Security-Baselines) — Design spec for checks, modes, scoring, and guardrails.
- [Compliance Overview](https://github.com/OpenHATOS/mdm/wiki/Compliance-Overview) — Mapping to CIS, DISA STIG, and cyber-insurance evidence.
- [Single-Host Deployment Guide](deploy/single-host/README.md) — Hardware requirements, Caddy TLS, and backup/restore.

## 🤝 Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and our
[Code of Conduct](CODE_OF_CONDUCT.md) before opening a pull request. Run the full
local verification suite (`fmt`, `clippy`, `doc`, `nextest`, and `doctests`) via:

```bash
just ci
```

Questions or ideas? Start a thread in
[GitHub Discussions](https://github.com/OpenHATOS/mdm/discussions) or open an issue.
To report vulnerabilities privately, follow [SECURITY.md](SECURITY.md).

## ⚖️ License

OpenHATOS MDM uses a clear split license:

- **Client & Shared Crates (`mdm-core`, `mdm-ipc`, `mdm-service`, `mdm-cli`, `mdm-gui`):** Dual-licensed under [`MIT`](LICENSE-MIT) OR [`Apache-2.0`](LICENSE-APACHE).
- **Server, Web UI & Deployment (`mdm-api`, `web/`, `deploy/helm/`):** Licensed under [`AGPL-3.0-or-later`](LICENSE-AGPL).

## 🙏 Acknowledgements

Built with pure-Rust cryptography (`ring`, `rustls`, `rcgen`), Axum, Iced,
and Nuxt 3, inspired by Fedora Workstation security best practices.
