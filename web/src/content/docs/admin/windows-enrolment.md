---
title: Enrol a Windows computer
description: Enrol the Windows agent with an enrolment code. Review the manager and policy, confirm them on the console, and recover after a lost answer or an expired certificate.
sidebar:
  order: 5
---

Use this guide to enrol a Windows computer with a manager. The computer must already have the
Zorva Device Agent installed and the `ZorvaAgent` service running. See
[Install, repair and remove the Windows agent](/zorva/admin/windows-installer/).

Enrolment runs through the service's enrolment folder. Only SYSTEM, Administrators and the
`LocalService` account can use that folder. The enrolment code is never placed on the command line.

## Before you start

- Get an enrolment code from the admin console. Ask for a single-use code. For certificate recovery, select **No default pack** in **Fleet Operations**.
- Open Command Prompt or PowerShell **as administrator** on the computer, in its own console window.
  The command asks you to type the manager host and the policy code, so it needs that console.
  It does not work from a script, a remote session without a console, or a standard user account.
- Check that the service runs. `sc.exe query ZorvaAgent` shows `RUNNING`.
- The computer must reach the manager over HTTPS to enrol. For a private HTTPS certificate, see [Trust a private HTTPS certificate for a pilot](/zorva/admin/windows-pilot-ca/).

## Enrol the computer

1. In an administrator Command Prompt, run this command.

   ```
   "%ProgramFiles%\Zorva\zorva-cli.exe" enroll -
   ```

2. Paste the enrolment code and press Enter. Do not add the code to the command line.
3. Read the review that the command prints. Check each item against the admin console.
4. At `Type the manager host to confirm`, type the host that the review shows after `Manager host`.
5. At `Type the policy code to confirm`, type the code that the review shows after `Policy code`.
6. Read the result. `Enrolled with` and the manager host means that the device is enrolled.
   The policy in the review applies after the next sync with the manager.

The command stops with no change if a value does not match. Run the command again to get a new review.
Press Ctrl+C at a prompt to stop. Nothing is enrolled. A review expires after five minutes.

The command refuses a code on the command line, such as `enroll <code>`, and it refuses `--api-url`.
Both are refused because other users can see command-line arguments.

## What the review shows

The review shows what the device will do before you confirm.

- **Manager:** the server address of the manager and its host name. Type the host name to confirm it.
- **CA fingerprint:** the fingerprint of the certificate authority that the manager uses. Compare it with the value in the admin console.
- **Policy keys:** the identifiers of the keys that sign the policy. The device accepts only policy that these keys sign.
- **Default pack:** each check, its mode and its parameters. The server compares the confirmed settings with the assignment when it uses the code. A change requires a new review. A code can have no default pack.
- **Code expiry:** the time when the code expires, and the number of uses left.
- **Policy code:** an 8-character code made from the review. Type it to confirm the policy. It changes when the policy changes.

After enrolment, the computer does these tasks.

- sends its device status and check results to the manager.
- applies the policy, and keeps the local settings that the policy does not set.
- keeps the last policy that it received when the manager cannot be reached.

## Offline and network problems

- Enrolment needs the manager. If the manager cannot be reached, the command reports that
  the device could not confirm enrolment. Check the manager for a device record before you retry.
- After enrolment, the device works without the manager. It keeps the last policy and runs its local checks.
  Check the last sync time before you rely on a result from the server.
- The service saves each verified policy and its revision together before it applies the policy.
  After a restart it checks the signature, device ID, revision and expiry again.
  If a save fails, the previous policy stays active. Check free disk space and the permissions
  on the service data folder. Retry the sync. Do not delete the data folder.
- `zorva-cli status` still shows the device status when the manager is unreachable.
- When a sync cannot reach the manager, the service keeps a compact copy of the device status
  for later delivery. The queue is kept beside the service state file, in `report-queue.json`.
  It holds the device state, the policy fingerprint, the check results without their diagnostic
  details, and the time each was observed. It holds no inventories, files or raw logs. The queue belongs to one device and one
  manager. Reports for another manager are never sent. A device that changes its manager drops the
  older reports and counts them as lost.
- The queue keeps at most 96 reports and 512 KiB. It drops reports older than 7 days. Each delivery
  attempt drops old reports before it sends anything. Retries wait 1 minute, then double up to 1 hour.
  A manager that rejects a batch as invalid causes those reports to be dropped and counted. A
  manager that answers with 401, 403, 404 or a server error keeps the reports for the next attempt.
  An older manager without the report endpoint returns 404, and the reports stay queued until the
  manager is upgraded or the reports expire.
- `zorva-cli status` shows how many reports wait for the manager and how many were lost. The count includes
  failed saves and reports discarded without a recorded acknowledgement. If the acknowledgement
  was lost, the manager can already have the report. Check report history after reconnection.
  Failed saves count in memory until the next successful queue write. A restart before that
  write can reset this part of the count.

## Review reports after a connection failure

Use an administrator session to read `GET /api/v1/devices/{id}/reports`.
The response lists up to 100 reports, newest observation first. Compare the time of observation
with the time of receipt. A late report can appear in history without replacing a newer result.
The server records each report ID only once per device. The `applied` field shows whether
a report changed the device status when it arrived.

## Codes, recovery and re-enrolment

If status shows **access denied, check certificate and enrolment**, the manager refused a sync.
Check the device record on the manager. An expired certificate and a revoked device can both cause
this message. The last sync time is the time of the last successful sync.

- A preview does not use a code. Each successful enrolment uses one of the allowed uses.
- After a timeout, check the device status before you try again.
- For a lost response or expired certificate, ask the same manager for a fresh code **without a default pack**.
  With the original device key, the server can replace the certificate and keep the device record and assigned policy.
- Revocation blocks recovery. A new code cannot restore a revoked identity. Contact your administrator.
- The service refuses a different manager and keeps the current enrolment.

### Move a device to another manager

This release does not provide a local unenrolment command for Windows. A device that is enrolled
with one manager cannot enrol with another manager. The command refuses the other manager and
keeps the current enrolment.

To move the device to another manager, an administrator must delete `%ProgramData%\Zorva` after
the agent is removed. That folder holds the device key and the device identity. The device then
gets a new device record. The old record remains on the first manager.

:::caution
Deleting `%ProgramData%\Zorva` removes the device identity and any reports that have not been sent.
Do this only when you accept that the device gets a new record.
:::

## Messages and what to do

| Message | Meaning and next step |
| --- | --- |
| `Enrolment must be confirmed in an administrator console` | Open an elevated console window and run the command again. |
| `The Zorva service has no enrollment folder` | Start the `ZorvaAgent` service, then run the command again. |
| `The Zorva service did not answer` | Check `sc.exe query ZorvaAgent`. Nothing changed. |
| `The review expired`, `The review does not match`, or `changed after review` | The manager or policy changed. Run the command again to see the new review. |
| `The enrollment CA fingerprint does not match` | The code does not match the manager. Stop and check the code in the admin console. |
| `Could not contact the enrollment server` | Check the network and the manager address. A lost response can leave a registered device on the server. Check the console before you try again. |
| `The server did not accept the enrollment code` | The code was used, has expired or was revoked. Get a new code. |
| `This device is enrolled with another management server` | Switching managers is not available. See [Move a device to another manager](#move-a-device-to-another-manager). |
| `The service did not report the result in time` | Run `zorva-cli status`. The enrolment may have completed. Do not enrol again until you know the state. |

## Protection of the enrolment data

- The enrolment folder is `%ProgramData%\Zorva\enrollment`. Standard users cannot use it.
- The service deletes each request file as soon as it reads the file.
- The service keeps a reviewed code in memory only. It drops the review when you confirm, or when it expires.
- Status output, logs and the status pipe never show the enrolment code.
