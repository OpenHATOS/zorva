# Changelog

All notable changes to this project are recorded in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project will use
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) from its first
release.

## [Unreleased]

### Added

- Mission, vision and design principles in `docs/MISSION.md`.
- Guidance for contributors and AI agents in `AGENTS.md`.
- PRD, RFC and ADR (MADR 4.0.0) templates in `docs/templates/`.
- Documentation website in `web/`, deployed to
  [GitHub Pages](https://openhatos.github.io/zorva/).
- Logo, README header banners, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`
  and `SECURITY.md`.
- Renovate configuration in `renovate.json`. It merges minor and patch
  updates of npm and Cargo packages after CI passes.
- CI workflow in `.github/workflows/ci.yml` that builds the documentation
  website and runs the Rust checks for each workspace that exists.
- Windows device status: a read-only snapshot on the local named pipe
  `\\.\pipe\ZorvaAgentStatus`, shown by `zorva-cli status` and in a sign-in
  message box registered at install time.

### Changed

- The server license is AGPL-3.0-only.
- On Windows, the agent service no longer serves the loopback HTTP API. Its
  clients use the read-only status pipe instead.

[Unreleased]: https://github.com/OpenHATOS/zorva/commits/main
