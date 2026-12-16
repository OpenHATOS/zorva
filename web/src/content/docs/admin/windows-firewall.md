---
title: Review a Windows Firewall change
description: Review what turning on one Windows Firewall profile would change, confirm it on the console, and read the audit record. This release records consent and does not change the firewall.
sidebar:
  order: 6
---

Use this guide to review a change to a Windows Firewall profile. The review shows the current
state, the risk for remote access and the approvals that the change needs. Each request covers one profile.

:::note[This release does not change the firewall]
In this release, a confirmed review records your local consent in the audit log. It does not
turn on the profile. Zorva changes the firewall only in a later release, after a tested rollback
is available. Until then, every confirmation is a record, not a change.
:::

## Before you start

- The computer must run the Zorva agent service, `ZorvaAgent`.
- Run the command from an elevated Command Prompt or PowerShell window. Only SYSTEM,
  Administrators and the `LocalService` account can use the folder that carries requests, so a
  standard user cannot send one.
- The Windows baseline remains report-only. A separate one-time request is necessary for approval.

## Review a profile

Run the command with the profile name: `domain`, `private` or `public`.

```text
zorva-cli enable-firewall private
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

```text
zorva-cli enable-firewall private --request-approval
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
or when the service stops. Nothing is written to the firewall, so there is nothing to undo in this
release.
