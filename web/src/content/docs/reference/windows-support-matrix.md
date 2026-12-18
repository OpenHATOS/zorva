---
title: Windows support status and limits
description: Read which Windows builds are tested, which Windows versions are not verified, what Zorva checks and what it sends to the manager.
sidebar:
  order: 2
---

This page states what is tested, what is not tested, and what Zorva does not do on Windows.
Read it before you install the Windows agent on a computer that you manage.

:::caution[General availability is on hold]
Use only a [Windows prerelease](https://github.com/OpenHATOS/zorva/releases) with verified GitHub attestations.
Use the Windows agent only for pilot tests on the builds in this page.
Do not use Zorva as your only control for a Windows computer.
:::

## Release decision

Zorva publishes the Windows agent as a pilot prerelease. The prerelease is not marked as the latest release.
The release workflow publishes the three files only after the MSI lifecycle test and the attestation check pass.
General availability is on hold until the open limits below are closed.

The decision, the stop rules, the rollback steps and the open limits are in [Windows pilot rollout, stop rules and rollback](/zorva/admin/windows-rollout/).

## Tested builds

Zorva is tested on the builds below only. All tests used x64 computers.

| Edition | Build | Test environment | Recorded result |
|---|---|---|---|
| Windows 11 Home | 26300.9457 | Disposable virtual machine with no network adapter | Installer, service, local policy, standard-user access, restart, repair, upgrade and removal passed. Status matched Windows tools. |
| Windows 11 Pro | 26300.9457 | Offline lab virtual machine with no network adapter | Installer, service, local policy, restart, repair, upgrade, failed upgrade rollback, downgrade refusal and removal passed. Status matched Windows tools. |
| Windows 11 Pro | 26300.9457 | Managed pilot with a Fedora 45 container control | Enrolment, group assignment, report delivery, queue replay, certificate expiry recovery and firewall trial passed. |
| Windows 11 Pro with German regional settings | 26300.9457 | de-DE system locale and user culture, en-US display language, Pacific time | Status matched Windows on all four checks. The update time appeared in UTC. |

Other Windows 11 builds are not tested.
The baseline rules apply to Windows 11 builds 22000 and later.
These rules do not prove that Zorva works on a build that is not in this table.

The test installers used version numbers 0.0.1, 0.0.2 and 0.0.3.
The 0.0.3 installer failed on purpose. These versions identify test packages only.

## Windows versions that are not verified

| Version or edition | Status |
|---|---|
| Windows 10 22H2, build 19045 | Not verified. Standard support ended on 14 October 2025. See the next section. |
| Windows 10 Enterprise and Windows 11 Enterprise | Not verified. |
| Windows Server | Outside the baseline. Zorva reports its checks as not applicable. |
| S mode | Outside the baseline. Zorva does not support installation. |
| Education and LTSC editions | Not qualified. The baseline reports Unknown for these editions. |
| ARM64 and 32-bit x86 | Not tested. |

## Windows 10 lifecycle limits

[Standard support for Windows 10 version 22H2 ended on 14 October 2025](https://learn.microsoft.com/en-us/lifecycle/products/windows-10-home-and-pro).
Microsoft offers [Extended Security Updates (ESU)](https://learn.microsoft.com/en-us/windows/whats-new/extended-security-updates) for some computers.
Zorva does not check ESU enrolment. The console shows ESU coverage as unknown.
A build number cannot prove that a computer receives updates.

Use a tested Windows 11 build for a pilot.

## What Zorva checks on Windows

On a standalone computer, Zorva runs the built-in baseline in report mode.
The baseline has four checks. Each check reads a setting and reports a result.

| Check ID | What Zorva reads | Fail when | Unknown when |
|---|---|---|---|
| `windows.firewall.enabled` | The Domain, Private and Public firewall profiles | A profile is off | A profile is not reported |
| `windows.defender.realtime` | Defender antivirus mode, real-time protection, antivirus state and signature age | Antivirus or real-time protection is off, or the signatures are more than 7 days old | Defender is in passive mode, or the signature age is not reported |
| `windows.disk.protected` | Protection and encryption progress of the system volume | Protection is off, suspended, or decryption has started | Encryption is in progress or paused, or Windows does not report the status |
| `windows.update.restart` | A restart that Windows Update requires, and the time of the last Windows Update search | A restart is required | No search time is recorded, or the search time is in the future |

The baseline does not read recovery keys or change these settings.
Unknown is never a pass.

For managed fleets or local policies that want broader workstation coverage, the built-in `windows-hardening` pack adds ten report-only checks: `windows.uac.enabled`, `windows.smbv1.disabled`, `windows.smb.signing_required`, `windows.rdp.nla_required`, `windows.lsass.protected`, `windows.updates.automatic`, `windows.audit.logging_enabled`, `windows.time.synced`, `windows.usb.storage_restricted` and `windows.screenlock.enabled`.

### Status checks are not malware scanning

Zorva reads settings on Windows. Zorva does not scan files.
Zorva does not detect malware, block programs, inspect network traffic or read the results of other antivirus products.

A pass means that the checked setting meets the baseline.
A pass does not prove that the computer has no malware.
Use Microsoft Defender or another antivirus product to scan files.

### Firewall trial

The firewall trial is separate from the baseline.
It changes one firewall profile after an administrator confirms the change.
The trial reverts its own change if it is not confirmed. See [Review a Windows Firewall change](/zorva/admin/windows-firewall/).

## What Zorva sends to the manager

A standalone computer sends nothing to a manager.

An enrolled Windows computer sends these categories:

- Device status and facts.
- Check results.
- Windows edition, build, revision, processor architecture and agent capabilities.
- The observation time and the sync protocol revision.
- Tamper events, when the agent records one.

An enrolled Windows computer does not send these items in this release:

- Package, firmware or Flatpak inventories. Those inventories exist on Linux only.
- Telemetry metrics or logs. Telemetry capture is limited to Fedora and HatOS.
- Protection events. Those events exist on Linux only.
- Recovery keys, file contents or raw logs.

The agent keeps a local queue when the manager is not reachable.
The queue holds at most 96 reports and 512 KiB. It drops reports older than 7 days.
The queue holds no inventories, diagnostic details or raw logs.
The local limits do not delete reports from the manager.

The device identity and device key stay in protected storage that only SYSTEM, Administrators and the `LocalService` account can use. When a ready TPM 2.0 is available, new Windows device keys are sealed with the Windows TPM 2.0 CNG provider (`Microsoft Platform Crypto Provider`) and fall back to user-scope DPAPI on machines without a TPM; existing DPAPI-sealed identities continue to load without rotating the device ID.

## Limits in this release

- General availability is on hold.
- The installers are not signed with Authenticode. Verify the files with GitHub attestations.
  See [Install, repair and remove the Windows agent](/zorva/admin/windows-installer/).
- The pilot had no earlier attested Windows client for a rollback test. See [the rollout page](/zorva/admin/windows-rollout/#no-earlier-attested-client).
- The live MSI and managed pilot records use commit `9efabbd`. The release tag points to a later commit, so run the [offline install check](/zorva/admin/windows-rollout/#before-the-pilot) on the release MSI before you use it.
- Sleep and standby are not tested. The test virtual machine reports no supported standby state.
- The tests used US and German regional settings with English display. Other display languages are not tested.
- The live exception checks used Windows 11 Pro build 26300.9457 and the 0.2.0 test MSI. Suspended protection, another antivirus product and a required restart passed. The first denied probe returned Unknown. The corrected native probe returned denied in the VM; unit tests map that gap to Error. See the [test matrix](#test-matrix).
- Mixed-version tests are not recorded.
- Certificate renewal is not recorded as a separate test.
- See the release verification record in [issue 67](https://github.com/OpenHATOS/zorva/issues/67).
- Remote console VT lockdown (`console.lockdown`) is Linux-only and is always refused for Windows computers. Windows agents that declare enforcement capabilities support signed remote lock, reboot, host isolation/release and BitLocker cryptographic wipe; older report-only Windows agents continue to refuse enforcement commands.
- Local unenrolment on Windows requires an elevated administrator console running `zorva-cli unenroll -` with a server-issued single-use token on standard input. See [Recover, roll back and remove the Windows agent](/zorva/admin/windows-recovery/).

## Test matrix

The results come from the issue records. They describe tests run on disposable Windows virtual machines and in one managed pilot.

| Test | Result | Record |
|---|---|---|
| MSI lifecycle on Windows 11 Home: install, repair, upgrade, failed upgrade, downgrade refusal and removal | Passed | [Issue 65](https://github.com/OpenHATOS/zorva/issues/65) |
| MSI lifecycle on Windows 11 Pro, offline: install, repair, upgrade, failed upgrade, downgrade refusal and removal | Passed | [Issue 65](https://github.com/OpenHATOS/zorva/issues/65) |
| Offline restart: the local policy applies before any user signs in | Passed | [Issue 65](https://github.com/OpenHATOS/zorva/issues/65) |
| Standard user: status read allowed, policy and status pipe writes refused | Passed | [Issue 65](https://github.com/OpenHATOS/zorva/issues/65), [Issue 47](https://github.com/OpenHATOS/zorva/issues/47) |
| Read-only status compared with Windows tools on Home and Pro | Passed | [Issue 47](https://github.com/OpenHATOS/zorva/issues/47) |
| German regional settings with English display language | Passed | [Issue 65](https://github.com/OpenHATOS/zorva/issues/65), [Issue 47](https://github.com/OpenHATOS/zorva/issues/47) |
| Managed pilot: enrolment, mixed group assignment and report delivery | Passed | [Issue 65](https://github.com/OpenHATOS/zorva/issues/65) |
| Managed pilot: manager contact lost, assignment withdrawn, restart, queue replay with no loss | Passed | [Issue 65](https://github.com/OpenHATOS/zorva/issues/65) |
| Device certificate expiry in the test database, then recovery with a fresh code | Passed. The status text was corrected in PR 83. | [Issue 65](https://github.com/OpenHATOS/zorva/issues/65) |
| Managed firewall trials with loss of contact, an external change and successful confirmation | Passed | [Issue 65](https://github.com/OpenHATOS/zorva/issues/65) |
| Local firewall trial with confirmation and restart recovery | Passed | [Issue 49](https://github.com/OpenHATOS/zorva/issues/49) |
| Fedora 45 container control: platform exclusions and an unchanged check fingerprint | Passed | [Issue 65](https://github.com/OpenHATOS/zorva/issues/65) |
| Suspended protection | Passed. The check failed and reported that protection of the system volume is suspended. | [Issue 47](https://github.com/OpenHATOS/zorva/issues/47), [Issue 65](https://github.com/OpenHATOS/zorva/issues/65) |
| Another antivirus product | Passed. Defender was in passive mode and the check stayed Unknown. | [Issue 47](https://github.com/OpenHATOS/zorva/issues/47), [Issue 65](https://github.com/OpenHATOS/zorva/issues/65) |
| Required restart | Passed. The check failed and reported that a restart is pending to finish installed updates. | [Issue 47](https://github.com/OpenHATOS/zorva/issues/47), [Issue 65](https://github.com/OpenHATOS/zorva/issues/65) |
| Denied probe | Verified probe mapping with the corrected native reader. The probe returned denied in the VM, and unit tests map that gap to Error with the message "Zorva lacks access to read the Windows edition and build." | [Issue 47](https://github.com/OpenHATOS/zorva/issues/47), [Issue 65](https://github.com/OpenHATOS/zorva/issues/65) |
| Windows 10 22H2 and Enterprise editions | Not verified | [Issue 47](https://github.com/OpenHATOS/zorva/issues/47), [Issue 49](https://github.com/OpenHATOS/zorva/issues/49) |
| Sleep and standby | Not tested | [Issue 65](https://github.com/OpenHATOS/zorva/issues/65) |
| Mixed-version tests and rollback to an earlier attested client | Not tested | None |
| Release workflow: MSI lifecycle test, attestation and verification before publication | Runs for each release tag. The prerelease is not published until these gates pass. | [Issue 67](https://github.com/OpenHATOS/zorva/issues/67) |
