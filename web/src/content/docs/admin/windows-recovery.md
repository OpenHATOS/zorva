---
title: Recover, roll back and remove the Windows agent
description: Recover from a failed upgrade, an offline restart, lost manager contact, an expired certificate or an interrupted firewall trial, and remove the agent while keeping its data.
sidebar:
  order: 8
---

Use this guide when the Windows agent does not work as expected.
It covers rollback after a failed upgrade, recovery without a manager, certificate recovery, recovery of an interrupted firewall trial, and removal.

Read [Windows support status and limits](/zorva/reference/windows-support-matrix/) first.
The steps below match the recorded test results. Some paths are not tested, and this guide says so.

## Keep the data folder

The folder `%ProgramData%\Zorva` holds the device identity, the last signed policy and any reports that have not been sent.
Do not delete this folder during recovery. Repair, upgrade, rollback and removal keep it.

## Failed upgrade: Windows keeps the old version

In the failed upgrade test, Windows Installer returned `1603` and restored the previous version.
Check the installed version after any failure.

1. Read the log file that you set with `/l*v` when you ran the MSI.
2. Run `sc.exe query ZorvaAgent` and check that the state is `RUNNING`.
3. Run `"%ProgramFiles%\Zorva\zorva-cli.exe" status` and check that the device still shows the same manager and last policy.
4. Fix the cause in the log. Then run the upgrade again.

The offline tests preserved the device ID, identity and local policy.

## Downgrade: Windows refuses an older MSI

In the downgrade test, the older MSI returned `1603`. The newer version stayed installed.

No earlier attested Windows client is published. The downgrade test used CI test MSIs, not release files.
Do not install a test MSI on a managed computer. See [the pilot rollout page](/zorva/admin/windows-rollout/#no-earlier-attested-client).

If you have an earlier release file from a published tag, verify it and check data compatibility before you remove the current version.
If the versions are compatible, remove the newer version. Then install the older MSI.

:::caution
The recorded tests did not cover removal followed by an older install. Check the device status after each step.
:::

## Repair

Repair restores missing files, the service and the sign-in entry. It keeps the identity, the policy and the reports.

```
start "" /wait msiexec /famus zorva-device-agent-<version>-x64.msi /qn /norestart
echo %ERRORLEVEL%
```

Repair returned `0` in the recorded offline tests.

## Offline restart

Use this section when a computer restarts with no manager contact.

1. Start the computer. The service starts before any user signs in.
2. After sign-in, run `"%ProgramFiles%\Zorva\zorva-cli.exe" status` in Command Prompt.
3. Check the policy source and the policy sequence. The last signed policy stays in force.
4. Check the `Reports waiting for the manager` line. The reports wait in the local queue.

The recorded offline test showed the local policy before any interactive user or Explorer process started.

## Manager contact lost

Check the last successful sync time. The status can still show **recent** after contact stops.
After more than 24 hours without another successful sync, the status shows **stale**.
The agent keeps the last signed policy and runs its local checks.

The queue holds at most 96 reports and 512 KiB. It drops reports older than 7 days.
The status line `lost` counts reports that the queue dropped or the manager rejected.

When contact returns, the agent sends the queued reports. The manager records each report ID once.
To check the history, an administrator reads `GET /api/v1/devices/{id}/reports`.

In the managed pilot, the agent drained three queued reports after reconnection and lost none. Restored copies of two of those reports created no duplicates. The manager kept exactly three distinct report IDs.

## Access denied after a certificate expires

When the status shows **access denied, check certificate and enrolment**, the manager refused a sync.
An expired certificate and a revoked device can both cause this message.

1. Open the device record in the console.
2. If the device is revoked, stop here. A new code cannot restore a revoked identity. Contact your administrator.
3. If the device is not revoked, ask the same manager for a fresh single-use code **without a default pack**.
4. Open Command Prompt as administrator in its own console window.
5. Run `"%ProgramFiles%\Zorva\zorva-cli.exe" enroll -` and follow the [review](/zorva/admin/windows-enrolment/).
6. Run `"%ProgramFiles%\Zorva\zorva-cli.exe" status`.
7. Check for a successful sync time after re-enrolment.
8. Check the device record and its assigned policy on the manager.

A previous policy sequence can remain on the computer. If the last sync shows **never**, wait for a successful sync.
If the time does not update, check the connection and the service.

The recorded test used a certificate record that had expired in an isolated database. It did not wait for the X.509 lifetime to end.
A fresh code without a default pack restored sync, and the device kept its original record and assigned group.

## Interrupted firewall trial

A firewall trial changes one profile and records its previous value first. The trial reverts its own change when it is not confirmed.

Run this command in an elevated console to revert an unconfirmed trial now.

```powershell
& "C:\Program Files\Zorva\zorva-cli.exe" firewall-trial recover
```

If the console stops, scheduled tasks attempt recovery at the deadline or at the next boot.
Keep local access. Follow [Recovery by hand](/zorva/admin/windows-firewall/#recovery-by-hand) to read the journal.
Compare the saved values with both `ActiveStore` and `PersistentStore`.
Preserve changes that another administrator made.

Two trials that end in recovery suspend new trials. Clear the suspension only after you check the computer.

## Remove the agent

Removal keeps the data folder.
Before removal, recover any unconfirmed firewall trial using the command in [Interrupted firewall trial](#interrupted-firewall-trial).
Check the saved values against both firewall stores. If recovery fails, reconcile the values by hand before removal.
Removal deletes the CLI that the scheduled recovery tasks use.

1. Run this command in an administrator Command Prompt:

```
start "" /wait msiexec /x zorva-device-agent-<version>-x64.msi /qn /norestart
echo %ERRORLEVEL%
```

2. Check for `0` or `3010`. Restart Windows if the command returns `3010`.
3. Check that `sc.exe query ZorvaAgent` reports that the service does not exist.

The recorded uninstall tests returned `0` on Windows 11 Home and Pro. Removal deleted the service, the CLI, the sign-in entry and the product. It kept the device ID, the identity and the local policy.

:::caution[Delete the data folder only when you no longer need it]
The folder holds the device identity and any reports that have not been sent. If you delete it, those items are lost.
Do this only when the device must get a new record, or when the device is retired.
:::

## Unenrol a Windows device locally

To leave the current manager cleanly while the manager is reachable:

1. Issue a single-use unenrollment token for the device on the manager.
2. Open Command Prompt or PowerShell as administrator.
3. Run `"%ProgramFiles%\Zorva\zorva-cli.exe" unenroll -` and paste the token on standard input. Do not pass the token as a command-line argument.
4. Confirm that `zorva-cli status` shows the device as revoked/standalone and reverts to local policy.

## Move a device to another manager

A device enrolled with one manager cannot enrol with another until it leaves the first manager.
If the first manager is reachable, unenrol locally with `zorva-cli unenroll -` above.
If the first manager is gone and you can discard the identity and all unsent reports:

1. Remove the agent.
2. Delete `%ProgramData%\Zorva` only after you confirm removal.
3. [Reinstall the agent](/zorva/admin/windows-installer/).
4. [Enrol the new identity](/zorva/admin/windows-enrolment/) with the new manager.

The old record stays on the first manager.
This path is not part of the recorded tests.
