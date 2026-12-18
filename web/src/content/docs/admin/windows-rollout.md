---
title: Windows pilot rollout, stop rules and rollback
description: Read the release decision for the Windows agent, the recorded pilot results, the stop rules, the rollback steps and the limits that remain open before general availability.
sidebar:
  order: 9
---

This page records the release decision for the Windows agent.
It gives the rules for a pilot, the steps to take when a rule applies, and the limits that remain open.
Read it before you install a Windows prerelease.
Read [Windows support status and limits](/zorva/reference/windows-support-matrix/) too.

:::caution[General availability is on hold]
Use the Windows agent only in a pilot, on the builds in the support page.
Do not use Zorva as your only control for a Windows computer.
:::

## Release decision

| Item | Decision |
| --- | --- |
| Release | Pilot prerelease with the tag `windows-v0.2.0`. |
| GitHub status | The release is marked as a prerelease. It is not marked as the latest release. |
| Files | The MSI `zorva-device-agent-0.2.0-x64.msi`, `zorvad.exe` and `zorva-cli.exe`. Each file has a GitHub keyless attestation from the release workflow. |
| Publication gate | The workflow publishes only after the build, the MSI lifecycle test on Windows and the attestation check all pass. |
| General availability | On hold. |
| Tested builds | Windows 11 Home and Windows 11 Pro, build 26300.9457, x64. |
| Not verified | Windows 10 22H2, Windows 10 Enterprise and Windows 11 Enterprise. Windows 10 and Enterprise are deferred by administrator direction. |

The live tests for the MSI and the managed pilot used commit `9efabbd`. That is the branch head of [pull request 83](https://github.com/OpenHATOS/zorva/pull/83), which contains the Windows Update time correction.
Commit `9c7961e` is the squash merge of that pull request.
In the client code, the only difference between the two commits is the status text for a denied manager sync.
The release tag points to a later commit on main, so the live test records do not cover the release files.

## Results recorded

The full matrix is in [Windows support status and limits](/zorva/reference/windows-support-matrix/#test-matrix).

| Stage | Result | Record |
| --- | --- | --- |
| Offline install on Windows 11 Home: install, standard-user read, offline restart, repair, upgrade, failed upgrade, downgrade refusal and removal | Passed | [Issue 65](https://github.com/OpenHATOS/zorva/issues/65) |
| Offline install on Windows 11 Pro: the same lifecycle steps | Passed | [Issue 65](https://github.com/OpenHATOS/zorva/issues/65) |
| Local firewall trial on Windows 11 Pro: confirmation and restart recovery | Passed | [Issue 65](https://github.com/OpenHATOS/zorva/issues/65#issuecomment-7785295054) |
| Managed pilot: enrolment, mixed group with a Fedora 45 control, report delivery | Passed | [Issue 65](https://github.com/OpenHATOS/zorva/issues/65) |
| Managed pilot: manager contact lost, assignment withdrawn, restart, queue replay with no loss and one copy of each report ID | Passed | [Issue 65](https://github.com/OpenHATOS/zorva/issues/65) |
| Certificate expiry in the test database, then recovery with a fresh code | Passed | [Issue 65](https://github.com/OpenHATOS/zorva/issues/65) |
| Managed firewall trials: loss of contact recovered, an external change refused, and a signed confirmation kept the change | Passed | [Issue 65](https://github.com/OpenHATOS/zorva/issues/65#issuecomment-7785831468), [Issue 49](https://github.com/OpenHATOS/zorva/issues/49#issuecomment-7785990455) |
| Suspended protection | Passed live on Windows 11 Pro build 26300.9457 with the 0.2.0 test MSI | [Issue 47](https://github.com/OpenHATOS/zorva/issues/47), [Issue 65](https://github.com/OpenHATOS/zorva/issues/65) |
| Another antivirus product | Passed live. Defender was in passive mode and the check stayed Unknown | [Issue 47](https://github.com/OpenHATOS/zorva/issues/47), [Issue 65](https://github.com/OpenHATOS/zorva/issues/65) |
| Required restart | Passed live. The check failed and reported that a restart is pending to finish installed updates | [Issue 47](https://github.com/OpenHATOS/zorva/issues/47), [Issue 65](https://github.com/OpenHATOS/zorva/issues/65) |
| Denied probe | Verified probe mapping with the corrected native reader. The probe returned denied in the VM, and unit tests map that gap to Error with the message "Zorva lacks access to read the Windows edition and build" | [Issue 47](https://github.com/OpenHATOS/zorva/issues/47), [Issue 65](https://github.com/OpenHATOS/zorva/issues/65) |

## Before the pilot

1. Verify all three files with the commands in [Install, repair and remove the Windows agent](/zorva/admin/windows-installer/).
2. Use only the three release files from the tag. Do not use the CI test MSIs.
3. Run the offline install check on its MSI on a disposable computer with no network.
   Check that installation succeeds and the service is `RUNNING`.
   Set a local policy as described in the [administrator quick start](/zorva/admin/windows-quick-start/#3-set-a-local-policy-for-a-standalone-computer).
   Check that CLI status shows the local policy source and that the sign-in status shows the same source and no manager.
4. Start the pilot in this order. Do not start the next step until the stop rules have been checked.
   1. One local computer with no manager. Use a local policy file in report mode.
   2. A small mixed fleet in report mode. Include a control computer that does not run Windows.
   3. Enforcement on one consenting computer. The firewall trial is the only change to a protection setting in this release.

## Stop rules

Stop expansion at once when one of these rules applies.

- **Loss of access.** An enrolled computer shows access denied, and a fresh code from the same manager does not restore sync.
- **False pass.** A check shows Pass while Windows shows a failed or incomplete setting. Unknown is never a pass.
- **Duplicate identity.** One computer has two device records, or two identities for one computer.
- **Duplicate result.** The manager stores two copies of one report ID.
- **Unexplained loss.** The status shows lost reports, and the queue limits of 96 reports, 512 KiB and 7 days do not explain the loss.
- **Failed release file check.** A file fails attestation verification, or the MSI lifecycle test fails.
- **Firewall trial does not recover.** A trial that is not confirmed does not restore the value that it recorded.
- **Changed identity or policy.** An upgrade, repair or removal changes the device ID, the protected identity file or the local policy file.

When a stop rule applies:

1. Stop installs on other computers.
2. Remove the Windows baseline from the affected device or group on the manager, or assign a different pack.
3. Keep the manager running and compatible until every affected computer recovers.
4. Record the time, the Windows edition and build, the computer role and the stop rule. Tell the Zorva maintainers.
5. Resume only after the cause is known and recorded.

## Rollback

### Manager

- A device keeps its last signed policy while it has no manager contact.
  In the managed pilot, a device kept its signed policy and its queue after the assignment was withdrawn while it was offline.
  After it reconnected, it took the newer policy revision.
- Changes to an assignment appear in the audit log.
- Keep the manager available until every computer recovers. Do not remove the manager during a rollback.

### Computer

- Before removal, recover any unconfirmed firewall trial and verify the saved values in both firewall stores.
  If recovery fails, reconcile the values by hand first. See [Interrupted firewall trial](/zorva/admin/windows-recovery/#interrupted-firewall-trial).
- Remove the agent with the MSI, as described in [Recover, roll back and remove the Windows agent](/zorva/admin/windows-recovery/).
  Removal stops the service and keeps `%ProgramData%\Zorva`.
- Do not delete `%ProgramData%\Zorva` as part of a rollback. The folder holds the device identity and any reports that have not been sent.
- Do not install a test MSI on a managed computer.

## No earlier attested client

The first pilot had no earlier attested Windows client. This affects the rollback plan in these ways.

- The rollback test to a previous attested client did not run.
- The downgrade test used test MSIs 0.0.1 and 0.0.2. The CI workflow built them as CI artifacts, not release files.
  Windows refused the older MSI with `1603` and kept the newer version.
- In a rollback, no published older client is available to install.
  Recover any unconfirmed firewall trial, remove the agent and remove the baseline from the manager.
- Before general availability, the release gate needs downgrade and mixed-version tests.
  Those tests are not recorded.

## Open limits before general availability

| Limit | Status |
| --- | --- |
| Windows 10 22H2 and Enterprise editions | Not verified. Deferred by administrator direction. |
| Non-English installation and display languages | Not tested. The tests used German regional settings with an English display language. |
| Sleep and standby | Not tested. The test computer reports no supported standby state. |
| Certificate renewal | Not recorded as a separate test. |
| Mixed-version tests and rollback to an earlier attested client | Not tested. |
| Live tests on the release files | Not recorded for the tag. The live records use commit `9efabbd`. |

General availability needs all of these:

1. Each open limit is closed, or the maintainers accept it in writing.
2. The support page publishes the verified matrix for the release build.
3. The downgrade and mixed-version tests pass.
