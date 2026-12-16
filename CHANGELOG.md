# Changelog

All notable changes to this project are recorded in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project will use
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) from its first
release.

## [Unreleased]

### Added

- Optional `agent` object in device status. It carries the Windows edition,
  build, revision and architecture, the observation time, the sync protocol
  revision, and separate report and enforcement capability tokens. The server
  stores it in the additive `device_agent_details` table and refuses remote
  commands that the device does not declare, with `422`.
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
- Windows MSI source in `client/deploy/windows/zorva.wxs`, built with a pinned
  WiX Toolset. It installs the agent service with the native `ServiceInstall`
  element, starts it with `ServiceControl`, and writes the sign-in entry with
  `RegistryValue`. It supports interactive and unattended install, repair,
  upgrade and removal. The agent creates the protected data folder before the
  service starts.
- Tag workflow `.github/workflows/windows-release.yml` for `windows-v*.*.*`
  tags. It tests the MSI lifecycle on Windows, attests the MSI and both
  executables, and verifies the attestations before it publishes.
- Installer guide for administrators, with verification, repair, upgrade and
  removal. The removal steps explain that the data folder is kept.

- Built-in Windows baseline in report mode with four checks:
  `windows.firewall.enabled`, `windows.defender.realtime`,
  `windows.disk.protected` and `windows.update.restart`. The agent applies it
  on a standalone Windows computer without a local policy file. The file path can be
  replaced with `ZORVA_LOCAL_POLICY_PATH`. Unknown is never a pass. The status view shows
  each result with a local next step.
- Read-only Windows native reader for the baseline. It reads the Windows Firewall
  state of each profile (Domain, Private and Public) and the Defender antivirus mode,
  real-time protection, antivirus state and signature age. Defender in passive mode
  gives Unknown. Windows Server is not applicable. It also reads the protection and
  encryption progress of the operating system volume, without recovery keys, and the
  Windows Update restart state with the time of the last update check. Protection that
  is off on an encrypted volume is reported as suspended. A computer without device
  encryption support gives Unknown, separate from a failed read.

### Changed

- Windows results no longer use the 24-hour grace period for Unknown or Error
  checks, and they no longer score 100 without an assessed check. A Windows
  computer with no assessed check is at risk and has score 0. Linux results
  are unchanged.

- Removing the Windows agent keeps `%ProgramData%\Zorva`, which holds the
  device identity, the last policy and unsent reports. The installer never
  removes that folder, and a downgrade is refused.

- The server license is AGPL-3.0-only.
- On Windows, the agent service no longer serves the loopback HTTP API. Its
  clients use the read-only status pipe instead.

[Unreleased]: https://github.com/OpenHATOS/zorva/commits/main
