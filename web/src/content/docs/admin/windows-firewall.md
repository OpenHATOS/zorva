---
title: Review a Windows Firewall change
description: Review what turning on one Windows Firewall profile would change, confirm it on the console, and read the audit record. Use a separate trial with automatic recovery to enable one profile.
sidebar:
  order: 6
---

Use this guide to review a change to a Windows Firewall profile. The review shows the current
state, the risk for remote access and the approvals that the change needs. Each request covers one profile.

:::caution[Keep local access]
The review command records consent only. The separate trial can disconnect remote sessions.
Use a disposable test computer with local access. Do not upgrade or remove Zorva during a trial.
:::

## Before you start

- The computer must run the Zorva agent service, `ZorvaAgent`.
- Run the command from an elevated Command Prompt or PowerShell window. Only SYSTEM,
  Administrators and the `LocalService` account can use the folder that carries requests, so a
  standard user cannot send one.
- The Windows baseline remains report-only. A separate one-time request is necessary for approval.

## Review a profile

Run the command with the profile name: `domain`, `private` or `public`.

```powershell
& "C:\Program Files\Zorva\zorva-cli.exe" enable-firewall private
```

The review appears on the console. It lists:

- the **active store** and the **persistent store** values for the profile,
- whether **Group Policy** or a domain join controls the profile,
- whether another **management provider** is present,
- whether the profile is the **current** profile, and the local policy state for it,
- the number of **enabled inbound allow rules** that apply to the profile,
- the **remote access risk** in plain words, and
- the **approvals** that the change needs.

A value that Zorva cannot read is shown as `unknown`. Zorva never treats an unknown value as off.

## Confirm the review

To request a one-time approval, run the following command for your profile.

```powershell
& "C:\Program Files\Zorva\zorva-cli.exe" enable-firewall private --request-approval
```

If the change can be confirmed, the review shows a **review code**. Type the profile name and the
review code on the console. Each value must match exactly. Letter case and surrounding spaces do not
matter. The review expires after five minutes.

If the profile name or the code is wrong, Zorva refuses the confirmation. The review is then used
up, so run the command again to get a new review.

## When a change is blocked

Zorva blocks a change, and shows the reason, when:

| Reason | What it means | What to do |
|---|---|---|
| Report mode | The request is a preview or the device identity is pending or revoked. | Check enrolment before you request approval. |
| Unreadable setting | Zorva could not read a value that the decision needs. | Check the profile in Windows Security, then run the review again. |
| Stores disagree | The active and persistent settings are different, so another source sets the profile. | Find the source. Zorva does not guess which value is right. |
| Already on | The profile is already on. | No change is needed. |
| Group Policy or domain join | A Group Policy value or a domain join controls the profile. | Change the profile in that policy, not in Zorva. |
| Other management | Another management provider manages the computer. | Change the profile in that provider. |
| Local policy locked | Local policy does not allow the current profile to change. | Change it in the policy that sets it. |

A blocked review never offers a confirmation code.

## Standalone and enrolled computers

- **A standalone computer** needs your local consent only. The administrator who runs the command
  gives that consent.
- **An enrolled computer** also needs an authorization that the manager signs for the same review.
  A manager authorization for a standalone computer is refused.

For an enrolled computer, complete these steps within the five-minute review window.

1. Copy the review JSON from the CLI.
2. Sign in to the correct manager as an administrator or owner.
3. Open **Windows Fleet**.
4. Select **Approve a local Windows Firewall review**.
5. Paste the review.
6. Compare the device ID, profile and code with the CLI.
7. Check that you have local access if remote access stops.
8. Type the profile and code as shown.
9. Select **Sign approval**.
10. Copy the signed approval into the CLI.
11. Confirm the profile and code locally.

The server records the administrator and decision. The approval expires within five minutes and never after the original review.
Keep the review and response private. A new review needs a new signature.

A confirmation is refused when the firewall state changes after the review, even if the change
would still be allowed. Run the review again after any change to the profile.

## Trial with automatic recovery

Use a trial when you want to turn on one profile and keep it on only after you check it. The trial
is separate from the review and needs its own explicit command. It does not change the
report-only baseline.

```powershell
& "C:\Program Files\Zorva\zorva-cli.exe" firewall-trial enable public
```

Use the installed CLI in an elevated console. This trial requires Windows on drive C and the default MSI paths.
The local service checks the profile and records consent. The trial reads the profile again before the write.
Standalone computers need no network connection.

Before any write, Zorva does the following:

- It saves the previous values of the profile in a journal.
- It schedules two Windows tasks that run recovery. The first runs at every start. The second runs
  at the deadline and repeats each minute for one hour. Both run the installed `zorva-cli.exe` with
  the arguments `firewall-trial recover-due`.

Zorva then turns the profile on in the persistent store and reads the active store to check the
result. The console shows a code and the time left. Type the code before the deadline.
The trial lasts up to five minutes. On an enrolled computer, the original review can expire
earlier. Leave time for the sync and the final check. Keep the client installed until the trial ends.
Zorva checks the deadline immediately before it asks Windows to commit the confirmation.
Windows can finish that operation after the deadline.

If you close the console or it stops, the scheduled task restores the previous value at the
deadline or at the next boot, whichever comes first. If the console stays open and you miss
the deadline, the CLI also starts recovery. It changes only the value that it wrote. If
someone changed the profile after the trial, Zorva keeps that change and writes nothing.

The trial data is in `C:\Program Files\Zorva\firewall-trial`. Only administrators and SYSTEM can
use it. Zorva creates this folder only when it is missing. If the folder already exists, Zorva checks
its owner and access, and it does not change them. A link or a reparse point at any trial path stops
the trial before it writes anything.

An enrolled computer requires the signed approval above. After you type the code, Zorva starts a new
authenticated sync. It sends the profile name and trial state. The same manager must return a newer
signed policy before the deadline. Otherwise Zorva starts recovery. A domain join, Group Policy or
another MDM provider blocks the trial.

If Windows cannot read the profile, the service leaves recovery pending. Check the profile locally.
The scheduled tasks retry every minute for up to one hour. A later boot also triggers recovery.
A write that sets the same value again cannot be distinguished from the original write.

### Recovery by hand

To revert an unconfirmed trial now, run the following command in an elevated console.

```powershell
& "C:\Program Files\Zorva\zorva-cli.exe" firewall-trial recover
```

If verification fails, keep local access and open PowerShell as an administrator.
Read the saved profile and its previous values. Compare them with the current stores.

```powershell
$trial = Get-Content -Raw 'C:\Program Files\Zorva\firewall-trial\journal.json' | ConvertFrom-Json
$trial.profile
$trial.previous
Get-NetFirewallProfile -Name $trial.profile -PolicyStore ActiveStore | Select-Object Name,Enabled
Get-NetFirewallProfile -Name $trial.profile -PolicyStore PersistentStore | Select-Object Name,Enabled
```

If Windows cannot read a store, resolve the access or policy error first.
If another administrator changed the profile, preserve that change.
Contact the policy owner if Group Policy or another manager controls the value.
Run the recovery command again and compare both stores with the saved values.
Keep the journal and the scheduled tasks until recovery finishes.

### Suspension

Two trials that end in recovery suspend new trials. A confirmed trial resets the count. After you
check the computer, clear the suspension.

```powershell
& "C:\Program Files\Zorva\zorva-cli.exe" firewall-trial clear-suspension
```

Each trial writes an event line to `trial.log` in the trial folder. The line never contains the typed
code.

## Audit record

Every confirmation and every refused review is written to the audit log before the answer is
shown:

```text
%ProgramData%\Zorva\firewall\firewall-enable-audit.jsonl
```

Each line is one record. It holds a time, the device, the profile, the outcome, a code for the
reason, the review digest and the kind of approval used. It never holds the typed review code.
Only SYSTEM, Administrators and the `LocalService` account can use this folder. If the service cannot
confirm the audit write, it stops the request. The log can contain an approval if Windows completed
the write before a timeout. Check the log before you start a new review. An audit entry alone
cannot start a change.

## Remove the review

A review is held in the service's memory only. It is removed when you confirm it, when it expires,
or when the service stops. To end an active trial, use the recovery command above.
