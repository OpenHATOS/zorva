---
title: Windows quick start for device users
description: See what Zorva shows on your Windows computer, read the check results, and know what your administrator can see.
sidebar:
  order: 3
---

Zorva checks some settings on your Windows computer. This guide explains what you see and what you can do.
Zorva does not read your files or your messages. It does not scan for malware.

## What you see at sign-in

When you sign in, Zorva shows a status message. The message lists:

- The manager, if your computer is managed. A standalone computer has no manager.
- The policy source. For example, the built-in Windows baseline or a policy from your manager.
- The check results.
- The data that the agent shares with the manager.

The message is for information only. You do not need to act on it each time.

## Read the status

You do not need administrator rights to read the status.

1. Open PowerShell.
2. Run this command:

```powershell
& "$env:ProgramW6432\Zorva\zorva-cli.exe" status
```

3. Read the **Checks** line and each check result.

The service checks the policy about once a minute. If the status does not change, wait a few minutes and run the command again.

## What the results mean

| Result | Meaning | What to do |
|---|---|---|
| Pass | The setting meets the active policy. | No action is needed. |
| Fail | The setting does not meet the active policy. | Follow the next step that Zorva shows. |
| Unknown | Zorva cannot confirm the setting yet. | Check the setting in Windows Settings or Windows Security. |
| Error | Zorva could not read the setting. | Ask your administrator to check the service. |
| Not applicable | The check does not apply to this computer. | No action is needed. |

Unknown is not a pass. A pass does not prove that the computer has no malware.

## The four checks

- **Firewall:** Zorva reads each firewall profile. A profile that is off fails the check.
- **Microsoft Defender:** Zorva reads antivirus status, real-time protection and the age of the protection updates. Updates older than 7 days fail the check.
- **Device encryption:** Zorva reads the protection of the system drive. Encryption that has not finished gives Unknown.
- **Windows Update restart:** Zorva reads whether a restart is required. Check Windows Update if the time of the last search is missing.

If Microsoft Defender is in passive mode, another antivirus product may protect the computer.
Zorva does not check that product. Check it in its own console.

The baseline does not change these settings. You change them in Windows Settings or Windows Security.

## If a check shows Unknown

- **Firewall** — In Windows Security, check **Firewall & network protection** for each profile.
- **Defender** — Check **Virus & threat protection**. If another antivirus product is active, check its status.
- **Encryption** — Check **Device encryption** or **Manage BitLocker**. Wait for encryption to finish.
- **Restart** — Check the computer clock and run **Check for updates** in Windows Update.

Read the status after the next check. If it still shows Unknown, contact your administrator.

## Firewall changes

A local administrator can start a trial for one firewall profile.

- Keep the console window open until the change finishes.
- Confirm only if you agree with the change and still have access.
- If remote access stops, wait. Zorva attempts recovery at the deadline.
- If the setting does not return to the previous state, ask your administrator.

## What your administrator can see

A managed computer sends its status and check results to the manager. It also sends its Windows edition, build and architecture.
Zorva does not send your files, your internet activity or a list of your installed programs.

A standalone computer sends nothing.

Read [Windows support status and limits](/zorva/reference/windows-support-matrix/) for the full list of data.

## Remove Zorva

Ask your administrator before you remove Zorva.
Removal keeps the folder `%ProgramData%\Zorva`. That folder holds the device identity, the last policy and reports that have not been sent.
Your administrator decides when to delete that folder.
