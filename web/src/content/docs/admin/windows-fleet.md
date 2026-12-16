---
title: Windows fleet view and baseline preview
description: Filter Windows computers, preview the Windows baseline for each computer and group, and read sync, policy and evidence times in the console.
sidebar:
  order: 5
---

The **Windows Fleet** page in the administrator console shows the Windows computers in your fleet.
Open it from the **Windows Fleet** button on the Managed Fleet page.

Filters and previews do not change assignments. An owner or administrator can also [sign a local firewall review](/zorva/admin/windows-firewall/) separately.

## Filter by edition and build

Use the **Edition** and **Build** lists to narrow the computer table.
A computer that did not report its edition or build does not match a filter that you set.
Such a computer is still listed when no filter is set.

## Preview the Windows baseline

1. Set the edition and build filters.
2. In **Windows baseline**, keep **Windows baseline · filtered computers** selected.
3. Select **Preview baseline**. An owner or administrator can run this preview.
4. Review the included computers and the number of compatible checks. For excluded computers, review the reasons and next steps.
5. Select a computer name to open **Check Pack Assignment**.
6. Select the Windows baseline, review existing overrides and select **Save Pack Assignment** to apply the pack.

To inspect an existing group, select its name under **Preview scope** and select **Preview saved pack**.
This shows the group's saved pack for all Windows members, regardless of the edition and build filters.
The saved pack can differ from the Windows baseline.

A preview saves nothing. The server signs only the checks that apply to a computer. Each computer
checks the signed policy again before it runs the checks.

The baseline targets Windows Home, Pro and Enterprise. Windows 10 and Enterprise remain unverified in client tests. It applies to Windows 10 22H2 (build 19045) and to Windows 11. For the tested builds, see [Windows support status and limits](/zorva/reference/windows-support-matrix/).
Windows Server, S mode and LTSC editions are excluded.

## Windows 10 support

[Standard support for Windows 10 version 22H2 ended on 14 October 2025](https://learn.microsoft.com/en-us/lifecycle/products/windows-10-home-and-pro). The console shows a warning for each
Windows 10 22H2 computer. The warning explains that security updates need Extended Security Updates (ESU).

The console does not assume [ESU coverage](https://learn.microsoft.com/en-us/windows/whats-new/extended-security-updates). A build number cannot prove that a computer has ESU.
An administrator must verify ESU enrolment for each computer. Until then, the coverage is shown as unknown.

Older Windows 10 builds are shown with a warning to verify their support status. Microsoft's last Windows 10 release is 22H2.

LTSC editions follow their own lifecycle dates. The console shows them separately, with no Windows 10 22H2 date.
Check the lifecycle date of each LTSC release from Microsoft.

## Sync, policy and evidence times

The computer table shows three times. Each one is shown on its own line. Do not treat them as one value.

| Column | What it means | Source |
|---|---|---|
| Last full sync | The last full sync that the server measured. Queued offline reports do not change this time. | The server's last contact time for the computer |
| Policy check | The newest policy evaluation that the computer reported. **Checks only** means the computer reported complete checks and has no separate device or group settings to evaluate. | Policy status evaluation times |
| Evidence age | The age of the oldest check result. If there are no check results, the age of the agent's observation. | Check evaluation times, or the agent observation time |

A time is **Current** when it is less than 24 hours old. It is **Stale** when it is older.
A time that is missing shows **Unknown**. A time more than five minutes ahead of the browser clock shows **Unknown**, because the console cannot judge it.

## Health and next steps

The console gives each computer one health result. It uses the strictest result that applies:

- **Failed** when a check failed or returned an error. The next step names the check.
- **Non-compliant** when the server reports the computer as non-compliant.
- **Stale** when the server reports stale state, or when a sync, policy or evidence time is older than 24 hours.
- **At risk** when the server reports the computer as at risk.
- **Incomplete** when a time is missing or unknown, the results are empty, all results are not applicable or unknown,
  or the server does not confirm that the checks are complete.
- **Healthy** only when each applicable time is current, the checks are complete, at least one check passed,
  and the server reports the computer as compliant.

A computer is never shown as healthy when any of these items is missing.

## Permissions

The preview requests use the administrator session. An owner, administrator or viewer can read the group preview
when the server allows it. If the server refuses a request, the page shows the reason. It does not hide the problem.
Sign in again if the session has ended.

## Layout on small screens

On a narrow screen, each computer appears as a stacked block with the label for each value.
Scroll the page to read all of the values.
