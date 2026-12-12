<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/header-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/header.svg">
    <img src="assets/header.svg" alt="Zorva: device management, endpoint protection and VPN for families, small businesses and nonprofits" width="100%">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/OpenHATOS/zorva/actions/workflows/docs.yml"><img src="https://github.com/OpenHATOS/zorva/actions/workflows/docs.yml/badge.svg" alt="Documentation website build"></a>
  <a href="https://github.com/OpenHATOS/zorva/releases/latest"><img src="https://img.shields.io/github/v/release/OpenHATOS/zorva" alt="Latest release"></a>
  <a href="https://openhatos.github.io/zorva/"><img src="https://img.shields.io/badge/docs-openhatos.github.io%2Fzorva-4338CA" alt="Documentation"></a>
  <a href="https://github.com/OpenHATOS/zorva/wiki"><img src="https://img.shields.io/badge/design%20docs-wiki-475569" alt="Design documents in the wiki"></a>
</p>
<p align="center">
  <a href="#-license"><img src="https://img.shields.io/badge/client-MIT%20OR%20Apache--2.0-0F172A" alt="Client license: MIT OR Apache-2.0"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/server-AGPL--3.0--only-0F172A" alt="Server license: AGPL-3.0-only"></a>
</p>

Zorva is an open source suite for device management, endpoint protection, VPN and compliance that small groups can run themselves.

Families, small businesses and nonprofits get the same kind of tools that
large enterprises and governments use. You can host the server yourself for
little or no software cost. The client tools also work on their own, offline
and without a server.

> [!NOTE]
> Zorva is in early development. See [GitHub Releases](https://github.com/OpenHATOS/zorva/releases)
> for Fedora packages and checksums. See the
> [migration RFC](https://github.com/OpenHATOS/zorva/wiki/RFC-0001-Unify-MDM-and-EEP-into-Zorva)
> for progress on the MDM and EEP integration.

## 📋 Table of Contents

- [Features](#-features)
- [Quick Start](#-quick-start)
- [Why Zorva?](#-why-zorva)
- [Repository layout](#%EF%B8%8F-repository-layout)
- [Build and install](#%EF%B8%8F-build-and-install)
- [Usage](#-usage)
- [Documentation](#-documentation)
- [Getting help](#-getting-help)
- [Contributing](#-contributing)
- [License](#-license)
- [Acknowledgements](#-acknowledgements)

## ✨ Features

<img src="assets/logo.svg" alt="Zorva logo" width="96" align="right">

These are the parts of the suite. Each one starts from the code of the
earlier projects and grows from there.

- **🖥️ Device management (MDM):** enrol devices, set policy, then apply and
  verify the configuration.
- **🛡️ Endpoint protection (EPP):** find, stop and report threats on each
  managed device.
- **🔐 Secure networking (VPN):** connect managed devices to each other and
  to the resources they need.
- **✅ Compliance:** check each device against the policies and baselines
  you choose, such as CIS Benchmarks, NIST guidance or DISA STIGs.
- **📴 Works offline:** the client keeps your last policy when it loses its
  connection. It also works with a local policy file and no server at all.
- **👀 Transparent:** a managed device always shows that it is managed and
  which policy applies. Zorva does no hidden monitoring.

## 🚀 Quick Start

Download the Fedora packages from [GitHub Releases](https://github.com/OpenHATOS/zorva/releases/latest).
For installation and server setup, follow the
[Administrator guide](https://openhatos.github.io/zorva/admin/overview/).
To run the documentation website locally, install Git and Node.js 24.

```bash
git clone https://github.com/OpenHATOS/zorva.git
cd zorva/web
npm ci
npm run dev
```

Then open <http://localhost:4321/zorva/> in your browser.

## 🎯 Why Zorva?

Strong device security costs a lot today. Enterprise tools need large
budgets and trained staff. Consumer "family safety" apps are cheap, but
they do much less, and many of them hide from the people they watch.

Zorva closes that gap. A parent with a few laptops, a volunteer who runs IT
for a church, and the owner of a ten-person office should all get tools as
good as a government IT team's. They should own those tools, read the code,
and keep them forever.

The full mission, vision and design principles are in
[docs/MISSION.md](docs/MISSION.md).

## 🗂️ Repository layout

This is a monorepo with three parts and two license zones.

| Folder | Contents | License |
|--------|----------|---------|
| `client/` | Rust workspace for the agent, local tools and shared crates | MIT OR Apache-2.0 |
| `server/` | Rust workspace for the management server | AGPL-3.0-only |
| `web/` | User and administrator docs (Astro Starlight) | CC BY 4.0 text, MIT code |
| `docs/` | Mission document and design document templates | Same as the repo |

Client code never depends on server code. Shared crates, such as the
protocol and the policy schema, live in `client/` so they stay permissive.

## 🛠️ Build and install

Download the Fedora 45 x86-64 RPMs, `SOURCE_COMMIT`, and `SHA256SUMS` from
[GitHub Releases](https://github.com/OpenHATOS/zorva/releases/latest).
In the download directory, check the files with `sha256sum -c SHA256SUMS`.
For version 0.1.0, install the agent with
`sudo dnf install ./zorva-agent-0.1.0-1.fc45.x86_64.rpm`.
For server setup and source builds, see the
[Administrator guide](https://openhatos.github.io/zorva/admin/overview/).

<details>
<summary><b>Documentation website</b></summary>

```bash
cd web
npm ci
npm run build      # writes the static site to web/dist/
npm run preview    # serves the built site on port 4321
```

GitHub Actions builds the site for each pull request. It deploys to
GitHub Pages on each push to `main`.

</details>

<details>
<summary><b>Client and server (Rust)</b></summary>

The `client/` and `server/` folders are separate Cargo workspaces.
From the repository root, build and test each workspace:

```bash
cargo build --manifest-path client/Cargo.toml --release --locked
cargo test --manifest-path client/Cargo.toml --locked
cargo build --manifest-path server/Cargo.toml --release --locked
cargo test --manifest-path server/Cargo.toml --locked
```

The root `rust-toolchain.toml` selects the development toolchain.
The minimum Rust version is 1.100. The agent, CLI, and desktop binaries
are `zorvad`, `zorva-cli`, and `zorva`. The server package includes
`zorva-server` and `zorva-relay`. To build the server console, use Node.js
24 and run `npm --prefix server/console ci` followed by
`npm --prefix server/console run generate`.

</details>

## 📖 Usage

Common tasks:

| Task | How |
|------|-----|
| Read the user and admin guides | Open <https://openhatos.github.io/zorva/> |
| Change the guides | Edit the Markdown in `web/src/content/docs/` |
| Propose a design (PRD, RFC or ADR) | Copy a template from `docs/templates/` into the wiki |
| Find a design decision | Open the PRD, RFC or ADR index in the wiki |
| Check the docs build | Run `npm run build` in `web/` |

## 📚 Documentation

- **User and administrator guides:**
  [openhatos.github.io/zorva](https://openhatos.github.io/zorva/)
- **Design documents (PRDs, RFCs, ADRs) and research:**
  [the project wiki](https://github.com/OpenHATOS/zorva/wiki)
- **Mission and design principles:** [docs/MISSION.md](docs/MISSION.md)
- **Rules for contributors and AI agents:** [AGENTS.md](AGENTS.md)
- **Document templates:** [docs/templates/](docs/templates/README.md)

## 💬 Getting help

- Found a bug or have an idea? Open an
  [issue](https://github.com/OpenHATOS/zorva/issues).
- Found a security problem? Do not open a public issue. Follow
  [SECURITY.md](SECURITY.md).

## 🤝 Contributing

We welcome help from people and from AI agents. Start with
[CONTRIBUTING.md](CONTRIBUTING.md). It explains the license zones, how to
keep the docs current, and how testing works (`cargo test` for Rust,
`npm run build` for the website). Please follow our
[Code of Conduct](CODE_OF_CONDUCT.md). See [CHANGELOG.md](CHANGELOG.md) for
what changed.

## 📄 License

Zorva uses two license zones so that the client stays free for anyone to
reuse, and the server stays open when someone hosts it.

- **Client** (`client/`): MIT OR Apache-2.0, at your option
- **Server** (`server/`): AGPL-3.0-only (see [LICENSE](LICENSE))
- **Documentation website** (`web/`): text in `web/src/content/` is
  [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), and the site
  code is MIT

## 🙏 Acknowledgements

- [Astro Starlight](https://starlight.astro.build/) powers the docs website.
- [MADR](https://adr.github.io/madr/) and the
  [Rust RFC process](https://github.com/rust-lang/rfcs) shape our design
  documents.
- [ASD-STE100](https://www.asd-ste100.org/) and
  [EARS](https://alistairmavin.com/ears/) keep our docs and requirements
  clear.
- The [Contributor Covenant](https://www.contributor-covenant.org/) is the
  base of our Code of Conduct.
