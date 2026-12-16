# Changelog

All notable changes to this project are recorded in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project will use
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) from its first
release.

## [Unreleased]

### Added

- Windows pilot release decision and rollout guide (issue #67). The guide records the pilot
  prerelease `windows-v0.2.0`, the results by stage, the open limits and the stop rules for
  loss of access, false passes, duplicate identities and results, unexplained report loss,
  failed release checks, firewall trials that do not recover and changed identity or policy.
  It explains rollback from the manager and the computer, and states that no earlier attested
  Windows client is published, so the rollback to a previous signed client has not been tested.
  General availability remains on hold.
- Administrators can select **No default pack** in Fleet Operations to issue a recovery code
  without a new assignment. The default selection remains Recommended (issue #66).
- Windows quick start and recovery documentation (issue #66). The website now has a support status
  page that lists the tested builds, the unverified Windows 10 and Enterprise editions, the four status
  checks and what they do not cover, and the data that a managed computer sends. It adds an administrator
  walkthrough from MSI install to a mixed-fleet report, a procedure for a private HTTPS pilot certificate
  authority that sets `ZORVA_TLS_CA_PATH` for the agent service only, and recovery steps for rollback,
  offline restart, lost manager contact, certificate expiry, firewall trial recovery and removal. A user
  guide explains what the device user sees. General availability remains on hold. The website build
  now runs tests for its Windows pages and checks its internal links.
- Opt-in Windows Firewall trial with automatic recovery (issue #64). `zorva-cli firewall-trial
  enable <domain|private|public>` runs in an elevated console. It reads the firewall locally, takes
  the typed profile name and review code, and saves the previous values in a journal before any
  write. It schedules boot and deadline recovery, writes only the persistent store, and checks the
  active store. The change stays only after the typed code arrives in time. Otherwise, or after a
  restart, Zorva reverts only its own change. Repeated failed trials suspend new trials until an
  administrator clears the suspension. Enrolled computers also require a fresh signed
  response from the manager after the trial write. The service keeps the `LocalService` account and its report-only
  baseline.
- Windows Firewall enable review, preview and approval (issue #63). `zorva-cli enable-firewall
  <domain|private|public>` runs in an elevated console. It reviews one profile and shows the
  active and persistent settings, Group Policy and domain control, other management, the current
  profile and its local policy state, the inbound allow rules and the remote access risk. It
  blocks the change when a value cannot be read, when the stores disagree, when Group Policy,
  a domain join or another management provider controls the profile, when the profile is already
  on, when local policy locks it, or without a one-time `--request-approval` request. A confirmation needs
  the profile name and a review code typed on the console. The service checks the review again
  before it records the approval. A standalone computer needs local consent. An enrolled computer
  also needs an administrator to sign the review in Windows Fleet. Each confirmation and each refusal
  is written to `%ProgramData%\Zorva\firewall\firewall-enable-audit.jsonl` before the answer is
  shown. The review command makes no firewall changes. See the administrator guide, "Review a Windows Firewall change".
- The service saves each signed policy and revision together before activation. It rejects
  older cached policies and keeps the previous policy if a save fails. Administrators can read
  queued report history at `GET /api/v1/devices/{id}/reports`.
- Windows device report queue. When a sync cannot reach the manager, the agent keeps a compact
  copy of the device state and check results in `report-queue.json`, beside the service state file.
  The queue belongs to one device and one manager, and it never sends a report to another manager.
  It keeps at most 96 reports and 512 KiB, drops reports older than 7 days, and retries with
  backoff up to one hour. Dropped reports are counted, and `zorva-cli status` shows the count.
  Reports carry no inventories, diagnostic details or raw logs. Other platforms do not queue reports.
- Windows baseline assignments. The pack `windows-baseline` can be assigned to a device or a
  group. The server signs only the checks that apply to each device: Windows Home, Pro or
  Enterprise on build 19045 or 22000 and later, with a device that reports it can evaluate checks.
  Linux controls such as RPM, Flatpak and disk encryption never reach a Windows device, and Windows
  checks never reach a Linux device. `POST /api/v1/devices/{id}/assignment/preview` and
  `GET /api/v1/groups/{group_id}/assignment-preview` show the checks each device receives and the
  reason for each exclusion. A preview saves nothing. The agent checks each signed policy again.
  A signed check replaces a local check with the same ID. Unassigned local checks stay in force.
  Refused remote commands are recorded in the administrator audit log.
- Administrator console Windows fleet view. The **Windows Fleet** page filters Windows computers
  by edition and build, previews the baseline for filtered devices or a saved group pack with
  the existing preview APIs, and shows the reason and next step for each excluded check. It shows
  last full sync, policy check and evidence age as separate times, and it reports a health result
  that is never healthy when a time, a result or a compliance flag is missing. It warns that Windows 10
  22H2 standard support ended on 14 October 2025, shows ESU coverage as unknown, and handles LTSC
  editions separately.
- Windows enrolment with an enrolment code. Run `zorva-cli enroll -` in an
  administrator console and paste the code on standard input. The command shows
  the manager host, the CA fingerprint, the policy keys and the default pack
  before it enrols. The manager host and a policy code must be typed on the
  console. The service rechecks both, and it refuses the enrolment if the review
  changed. The device key stays in the service account's DPAPI and ACL protected
  storage. Enrolment runs through an admin-only folder, `%ProgramData%\Zorva\enrollment`.
  See the administrator guide, "Enrol a Windows computer".
- Windows recovery: a fresh code without a default pack, the same device key and
  the same manager recover the original record after certificate expiry.
  Revocation blocks recovery. A code for another manager is refused until the device is unenrolled
  locally, which the Windows release does not yet provide.
- Management server: `POST /api/v1/enroll/preview` describes an enrolment code
  without using it. The server records the identity of each device certificate
  (migration `0034_device_certificate_identity`). A retry with the same identity
  gets a certificate for the same record, and a different identity cannot take
  over an enrolled device ID.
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

- The Windows release workflow publishes each `windows-v*.*.*` tag as a GitHub prerelease that is
  not marked as the latest release, with the MSI and both executables. It still runs the MSI
  lifecycle test and the attestation check before it publishes (issue #67). The release notes
  link to the rollout guide and say that general availability is on hold.
- On Windows, `zorva-cli enroll` takes the code only from standard input
  (`enroll -`). A code given as an argument, or `--api-url`, is refused, because
  other users can see command-line arguments.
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

### Fixed

- Windows status now tells users to check the certificate and enrolment when the manager
  denies a sync. An expired certificate could appear as a revoked enrolment (issue #65).
- Windows Update restart check shows the last update check in the right UTC time (issue #65).
  Windows already reports that time in UTC, but the agent converted it again with the local
  offset. A clear restart state now passes only when the check time is not in the future. A
  check time in the future gives Unknown. A pending restart still fails.

[Unreleased]: https://github.com/OpenHATOS/zorva/commits/main
