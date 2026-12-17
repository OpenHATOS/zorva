---
title: Install, repair and remove the Windows agent
description: Install the Zorva Device Agent with its MSI, verify the files, upgrade, repair and remove it.
sidebar:
  order: 4
---

The Zorva Device Agent MSI installs the agent as a Windows service on one computer.
Run the commands in a 64-bit Command Prompt (cmd.exe). Open it as administrator for install, repair, upgrade and removal.

Use the [GitHub releases](https://github.com/OpenHATOS/zorva/releases) page to find a tag that starts with `windows-v`.
If there is no such tag, there is no published Windows installer.
The pilot build is a prerelease and is not marked as the latest release.
Read [Windows pilot rollout, stop rules and rollback](/zorva/admin/windows-rollout/) before you install it.
Developers can build a test MSI from source with `client/deploy/windows/build-msi.ps1`.

Before you install, read [Windows support status and limits](/zorva/reference/windows-support-matrix/).
For a step-by-step pilot, read [Windows quick start for administrators](/zorva/admin/windows-quick-start/).
For upgrade rollback, offline recovery and removal, read [Recover, roll back and remove the Windows agent](/zorva/admin/windows-recovery/).

## What the installer does

- Copies `zorvad.exe` and `zorva-cli.exe` to `%ProgramFiles%\Zorva`.
- Creates `%ProgramData%\Zorva` before the service starts. Only SYSTEM, Administrators
  and the `LocalService` account can access this folder.
- Registers the `ZorvaAgent` service. The service starts at boot and runs as `LocalService`.
- Adds a per-machine sign-in entry, `ZorvaDeviceStatus`, that shows the device status
  at each sign-in.

The installer does not sign the files with an Authenticode certificate. Check the files
with the attestations described below.

## Verify the files before you install

Download the MSI, `zorvad.exe` and `zorva-cli.exe` from the same Windows release into one folder.
Open Command Prompt in that folder for verification and all MSI commands.

Each release file has a build attestation from the release workflow. Install
[GitHub CLI](https://cli.github.com/) and run these commands on a computer you trust.
Run `gh auth status` first. If you have no active account on GitHub.com, run `gh auth login --hostname github.com` as a standard user.
Replace `<version>` with the release version, for example `0.1.0`.

```
gh attestation verify zorva-device-agent-<version>-x64.msi --repo OpenHATOS/zorva --signer-workflow OpenHATOS/zorva/.github/workflows/windows-release.yml --source-ref refs/tags/windows-v<version> --deny-self-hosted-runners
gh attestation verify zorvad.exe --repo OpenHATOS/zorva --signer-workflow OpenHATOS/zorva/.github/workflows/windows-release.yml --source-ref refs/tags/windows-v<version> --deny-self-hosted-runners
gh attestation verify zorva-cli.exe --repo OpenHATOS/zorva --signer-workflow OpenHATOS/zorva/.github/workflows/windows-release.yml --source-ref refs/tags/windows-v<version> --deny-self-hosted-runners
```

Each command must print a successful verification. Do not install a file that fails verification.

GitHub keyless signatures identify the build workflow and tag. The files have no Authenticode signature. Windows can show an unknown publisher.
Verify the files before you transfer them to an offline computer.

## Install

Interactive install: double-click the MSI, then follow the steps.

Unattended install, with no windows:

```
start "" /wait msiexec /i zorva-device-agent-<version>-x64.msi /qn /norestart /l*v "%TEMP%\zorva-install.log"
echo %ERRORLEVEL%
```

The installer returns `0` on success. It returns `3010` if Windows asks for a restart.
Read the log file if the return value is any other number.

## Repair

Repair replaces missing or changed program files and restores the service and sign-in entry.
It keeps the identity, policy and queued reports.

```
start "" /wait msiexec /famus zorva-device-agent-<version>-x64.msi /qn /norestart
echo %ERRORLEVEL%
```

## Upgrade

Run the newer MSI in the same way as a new install. The installer stops the old service,
replaces the files and starts the new service. The identity, policy and queued reports stay in
`%ProgramData%\Zorva`.

If an upgrade fails, Windows Installer restores the previous version. The data folder is not changed.
Installing an older version than the one on the computer is refused. Remove the newer version first
if you need an older one.

## Remove

Remove the program with **Settings > Apps > Installed apps**, or run:

```
start "" /wait msiexec /x zorva-device-agent-<version>-x64.msi /qn /norestart
echo %ERRORLEVEL%
```

Removal does the following:

- Stops and deletes the `ZorvaAgent` service.
- Removes the sign-in entry.
- Deletes `%ProgramFiles%\Zorva`.

Removal keeps `%ProgramData%\Zorva`. This folder holds the device identity, the last
policy and any reports that have not been sent. A new install reads the same folder.

:::caution
Delete `%ProgramData%\Zorva` only when you no longer need the device identity or the queued reports.
Deleting it removes the identity. The device then needs enrolment again. Do this after removal, as an administrator.
:::

## Remote commands on Windows

The Windows agent does not run remote enforcement commands. Lock, reboot,
console lockdown, disk wipe and host isolation are Linux-only actions. The
management server returns `422` when you try to queue one for a Windows
device, even if the device claims the capability. Check re-evaluation remains
available. See "Agent capabilities and command refusals" in the administrator overview.

The server records each command it refuses to queue in the administrator audit log with the action
`remote_command_denied`. The agent also refuses host isolation for Windows. It returns a failed
result that starts with "Refused". The device command list shows that result.

## Built-in Windows baseline

A standalone agent without a local policy file uses the built-in Windows baseline. The agent looks for the
file at `%ProgramData%\Zorva\agent-policy.json`. To use another file, set the system environment variable
`ZORVA_LOCAL_POLICY_PATH` to the full path of that file, then restart Windows. Restrict write access to administrators. The variable
replaces the default path. The baseline runs in report mode. It reads settings only and never changes them.

| Check | Setting | Result in this release |
| --- | --- | --- |
| `windows.firewall.enabled` | Each firewall profile: Domain, Private and Public | Pass or Fail, read for each profile |
| `windows.defender.realtime` | Defender antivirus, real-time protection and signature age | Pass, Fail or Unknown |
| `windows.disk.protected` | Protection and encryption progress of the system volume | Pass, Fail or Unknown |
| `windows.update.restart` | A restart that is pending for installed updates, and the time of the last Windows Update check | Pass, Fail or Unknown |

This release reads the firewall profiles, the Defender status, the protection of the system volume and
the restart state. The status view shows a next step for each check.

- **Firewall:** Zorva reads each profile through the Windows Firewall interface. Each profile that is off is named in the result.
- **Defender:** Zorva reads the antivirus mode, real-time protection, the antivirus state and the signature age. Signatures older than 7 days fail.
- **Defender in passive mode:** another antivirus product may be the main protection. Zorva does not check that product, so the result is Unknown. Check that product in its own console. Unknown is not a pass, and it does not show that the computer is unprotected.
- **Device encryption:** Zorva reads the protection and the encryption progress of the operating system volume only. It never reads recovery keys or other key material, and it never changes this setting. Windows does not report a suspended state, so Zorva reports protection that is off on a fully encrypted volume as suspended. Suspended and unprotected volumes fail. Active or paused encryption gives Unknown until it finishes. Decryption fails the check. A computer that does not provide device encryption is Unknown. If Windows denies the service access, check Device encryption in Settings. Keep the service on its standard account.
- **Restart under Windows Update:** A pending restart fails the check. Otherwise, Zorva checks the time of the last Windows Update search. Zorva shows this time in UTC. A missing or future time gives **Unknown**. Check the computer clock and correct it if necessary. Run Windows Update. Wait for the next automatic check. By default, the service checks policy every minute. Read the latest results in PowerShell with `& "$env:ProgramW6432\Zorva\zorva-cli.exe" status`. A pass means no restart is pending. It does not show that every update is installed.

- **Pass:** the setting meets the baseline.
- **Fail:** the setting does not meet the baseline. The next step says what to change.
- **Unknown:** Zorva cannot confirm the setting. Unknown is never counted as a pass.
- **Error:** Zorva could not read the setting, usually because the agent lacks access rights.
- **Not applicable:** Windows Server is outside this baseline. Zorva does not support installation in S mode.

The baseline targets Home, Pro and Enterprise on Windows 10 22H2 (build 19045) and Windows 11
(build 22000 and later). These rules describe applicability. Only Windows 11 Home and Pro, build 26300.9457, are tested.
Windows 10 and Enterprise are not verified. See [Windows support status and limits](/zorva/reference/windows-support-matrix/).

The local score is 0 until at least one active check gives Pass or Fail.
An Unknown or Error result puts the device at risk unless the check has an active exception.
An exception does not change the underlying result or count as evidence.

On a standalone device, a local policy file replaces the baseline. Zorva runs only the checks in the file.
A managed device runs the signed checks that apply to it, and it keeps each local check that the signed
policy does not name. While it waits for its first policy, it does not select the standalone baseline.

## Assign the Windows baseline to devices and groups

Use the pack `windows-baseline` to assign the baseline to one device with `PUT /api/v1/devices/{id}/assignment`.
Use the group pack field of `POST /api/v1/groups` to assign it to a group. The pack is report only.

Preview the result before you save an assignment. A preview saves nothing.
Include the session CSRF token in the `x-csrf-token` header for POST and PUT requests.

- For one device, send the same body to `POST /api/v1/devices/{id}/assignment/preview`.
- For a group, read `GET /api/v1/groups/{group_id}/assignment-preview`. It lists each member device.

The device preview lists compatible checks. The group preview counts compatible checks for each member of the saved group.
Both previews list excluded checks and give a reason for each exclusion.
The preview and the signed policy use the same rules.

| Reason | Meaning |
| --- | --- |
| `platform_mismatch` | The check is for another operating system. A Windows device does not receive Linux checks, and a Linux device does not receive Windows checks. |
| `linux_only_control` | The control exists only on Linux, for example RPM, Flatpak or disk encryption. |
| `unknown_check` | This server version does not know the check. |
| `capability_missing` | The device does not report that it can evaluate checks. |
| `unknown_build_identity` | The device did not report its Windows edition and build. |
| `unqualified_edition` | The edition is not Home, Pro or Enterprise. Server, S mode, Education and LTSC editions are not qualified. |
| `unqualified_build` | The build is not 19045 or 22000 and later. |
| `enforcement_unsupported` | The check asks for enforcement. Baseline checks report only. |

The server signs only the checks that apply to a device. The agent checks the same rules again before it runs them.
A device that is not qualified gets no baseline check. The preview gives the reason for each excluded check.

- **Managed checks:** a check that a signed assignment names is managed. The signed entry replaces a local
  entry with the same check ID. If the managed check does not apply to the computer, the computer does not use the
  local entry.
- **Local checks:** a local check that the signed policy does not name stays in force. Its result stays on the device.
  The service sends only results for assigned checks. Without assigned results the server cannot confirm compliance.
- **Audit:** a saved assignment records how many checks were excluded for the device. A refused remote command is recorded.

## Check the result

Run `.\zorva-cli.exe status` from `%ProgramFiles%\Zorva` to see the management status and policy source.
The list of settings can be incomplete. The view shows values only for recognized Boolean values of
`patches.auto_apply` and `patches.offline_update`. It hides other values.
The status view also shows `Reports waiting for the manager` and `lost`. A nonzero loss count means
that some device reports were too old, did not fit the queue limit, or were rejected by the manager.
The manager keeps the reports that arrived, so an administrator can compare its device history with the
device status.
Run `sc.exe query ZorvaAgent` to see the service state.
