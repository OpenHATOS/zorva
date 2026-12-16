---
title: Windows quick start for administrators
description: Install the Windows agent, set local policy, enrol a computer, assign the Windows baseline and read a mixed-fleet report.
sidebar:
  order: 3
---

This guide walks through one Windows computer from installation to a managed report.
It also shows a mixed-fleet report with a Windows computer and a Fedora control.

Read [Windows support status and limits](/zorva/reference/windows-support-matrix/) first.
General availability is on hold. Use this guide for pilot tests on the tested builds only.

## Before you start

- Use Windows 11 Home or Pro, x64, build 26300.9457. Other builds are not tested.
- Use a disposable or test computer for the first install.
- Have administrator rights on the computer.
- For managed use, update the Linux manager first. Check access to its administrator console.
- For enrolment, the computer must reach the manager over HTTPS. For a private HTTPS certificate, see [Trust a private HTTPS certificate for a pilot](/zorva/admin/windows-pilot-ca/).

## 1. Verify and install the MSI

1. Download the MSI, `zorvad.exe` and `zorva-cli.exe` from the same Windows release into one folder.
2. Verify each file with GitHub attestations. Follow the commands in [Install, repair and remove the Windows agent](/zorva/admin/windows-installer/).
3. Do not install a file that fails verification.
4. Open a 64-bit Command Prompt as administrator in the folder.
5. Run the MSI with the unattended command in the installer guide.
6. Check that the command returns `0`, or `3010` when Windows asks for a restart.

GitHub attestations identify the build. Windows can show an unknown publisher.

## 2. Check the service and the status

1. Run `sc.exe query ZorvaAgent`.
2. Check that the state is `RUNNING`.
3. Run `"%ProgramFiles%\Zorva\zorva-cli.exe" status`.
4. Read the policy source line. A fresh installation without a local policy shows the built-in Windows baseline.

Windows starts the service at boot under the `LocalService` account.

## 3. Set a local policy for a standalone computer

Skip this step if you use the built-in baseline only.

A local policy file replaces the built-in baseline. Zorva then runs only the checks in the file.

1. On a fresh installation, create `%ProgramData%\Zorva\agent-policy.json` in UTF-8 without a byte order mark.
2. Add the checks that you want to run. The example below keeps one check in report mode.

```json
{
  "checks": [
    {"check_id": "windows.firewall.enabled", "mode": "report"}
  ]
}
```

3. In administrator PowerShell, run `Restart-Service ZorvaAgent`.
4. In Command Prompt, run `"%ProgramFiles%\Zorva\zorva-cli.exe" status`. Check that the policy source line shows the local policy file.

To use another path, set `ZORVA_LOCAL_POLICY_PATH` to the full path. Restart Windows after the change.

## 4. Enrol the computer

Stop here for standalone use. Enrolment sends device status to the [manager](/zorva/admin/windows-enrolment/).

1. In **Fleet Operations**, set **Max uses** to 1 under **Guided Device Enrollment Codes**.
2. Select **No default pack**, then **Generate Enrollment Code**. Assign the baseline in step 5.
3. Open an administrator Command Prompt on the computer, in its own console window.
4. Run `"%ProgramFiles%\Zorva\zorva-cli.exe" enroll -`.
5. Paste the enrolment code and press Enter. Do not type the code on the command line.
6. Compare the review with the console. Check the manager host, the CA fingerprint, the policy keys and the code expiry.
7. At `Type the manager host to confirm`, type the manager host that the review shows.
8. At `Type the policy code to confirm`, type the policy code that the review shows.
9. Check the result line. `Enrolled with` and the manager host show that the device is enrolled.

The command stops with no change if a value does not match. Run it again to get a new review.

## 5. Assign the Windows baseline

Wait for the first successful sync. Check the last sync time with `"%ProgramFiles%\Zorva\zorva-cli.exe" status`.
Check the unfiltered Windows Fleet table for the edition and build.
If either value is missing, clear the filters and check the device status locally.
Wait for another sync. If the values are still missing, check the Windows service and the local checks before assignment.

1. In the console, open **Windows Fleet**.
2. Set the **Edition** and **Build** filters to show the test computer.
3. In **Windows baseline**, select **Preview baseline**. A preview saves nothing.
4. Read the compatible checks for each computer. Read the reason for each excluded check.
5. Select the computer name to open **Check Pack Assignment**.
6. Select the Windows baseline and select **Save Pack Assignment**.

The server signs only the checks that apply to the computer. The computer checks the signed policy again before it runs the checks.

## 6. Read a mixed-fleet report

This example uses one group with two members:

- A Windows 11 Pro computer, with the Windows baseline assigned.
- A Fedora 45 container, as a control. Package collection is off.

### Group preview

The group preview shows the compatible checks for each member. It saves nothing.

| Member | Platform | Compatible checks | Excluded checks | Reason |
|---|---|---|---|---|
| Windows 11 Pro, Professional x64 26300.9457 | Windows | 4 | 0 | Not applicable |
| Fedora 45 container | Fedora | 0 | 4 | `platform_mismatch` |

The Fedora container keeps its own check fingerprint. It does not receive the Windows checks.

### Console view for the Windows computer

The table below shows one set of recorded results from the offline Pro test in [issue 65](https://github.com/OpenHATOS/zorva/issues/65).
The managed pilot recorded four report-mode results for the same build. This table shows the layout only. It is not an export from the pilot.

| Check | Result | Summary from Zorva | Next step from Zorva |
|---|---|---|---|
| `windows.firewall.enabled` | Pass | The firewall is on for every profile. | No action needed. |
| `windows.defender.realtime` | Fail | Protection signatures are 456 days old. | Update protection in Windows Security. |
| `windows.disk.protected` | Unknown | Encryption of the system volume is still in progress. | Wait until encryption finishes, then run the check again. |
| `windows.update.restart` | Unknown | The restart state has no assessment time. | Open Windows Update, check for updates, then run the check again. |

With these results and current evidence, the console shows **Failed**.
The console uses the strictest result. A failed check sets the health result to **Failed**, even when other checks are unknown.
Unknown results stay unknown. They never count as a pass.

The same results appear in the status view on the computer:

```text
Checks:        1 pass, 1 fail, 2 error or unknown, 0 not applicable
  - windows.firewall.enabled: pass
      The firewall is on for every profile.
      Next: No action needed.
  - windows.defender.realtime: fail
      Protection signatures are 456 days old.
      Next: Update protection in Windows Security.
```

### What the report does not show

- The report does not show malware scans. Zorva does not scan files.
- The report does not show Windows 10 coverage. Windows 10 is not verified.
- The recorded tests did not check the compliance CSV export for Windows computers. Use the console and the device report history.

## 7. Next steps

- For recovery steps, read [Recover, roll back and remove the Windows agent](/zorva/admin/windows-recovery/).
- To review a firewall change, read [Review a Windows Firewall change](/zorva/admin/windows-firewall/).
- To read the sync and evidence times, read [Windows fleet view and baseline preview](/zorva/admin/windows-fleet/).
- To give device users the steps in this guide, send them [Windows quick start for device users](/zorva/user/windows-quick-start/).
