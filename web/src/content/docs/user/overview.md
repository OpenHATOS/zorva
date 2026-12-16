---
title: User guide overview
description: Information for persons who use a device that Zorva manages.
sidebar:
  order: 1
---

:::note
These commands apply to development builds that include the local protection engine.
:::

## Check telemetry on a Linux device

Use `zorva status` to see if the applied policy enables metrics or
logs, whether collection is running, and whether data is waiting to send.
Metrics can include CPU, memory, swap, disk space, load, network byte counts,
and uptime. A managed device can send these metrics to its administrator when
signed policy enables them. Telemetry is off by default. Log collection is not
yet implemented. The complete telemetry service is still under development.
After a new enrolment, metrics collection waits for a successful verified sync.
For local metrics and more detail, see [What Zorva sends to your organization](/zorva/user/telemetry/).

## Check your Windows computer

When you sign in, Zorva shows the manager, policy source, check results and data that the agent shares.
For a step-by-step guide, read [Windows quick start for device users](/zorva/user/windows-quick-start/).
To see the latest results, open PowerShell and run this command.

```powershell
& "$env:ProgramW6432\Zorva\zorva-cli.exe" status
```

This command reads the last results. By default, the service checks the policy every minute.
If the service is unavailable, ask your administrator to check `ZorvaAgent`.
An empty list of checks does not mean that your computer complies with policy.

On a managed Windows computer, the agent can share the Windows edition, build, revision, processor architecture, observation time and supported actions with the manager.

On a standalone computer, the built-in baseline checks the firewall, Microsoft Defender, device encryption
and Windows Update restarts. It names each firewall profile that is off. If Defender is passive, check your
other antivirus app. Zorva cannot confirm that app protects the computer. These checks do not change your settings.

If the device encryption or restart check shows Unknown, the check lacks evidence or encryption is incomplete.
Check **Device encryption** and **Windows Update** in Settings. Unknown is not a pass.
Windows Update can record a future time if the clock was ahead during its last check.
Check the date and time on the computer. Correct them only if necessary.
Check for updates in Windows Update. Wait for the next automatic check, then read the status again.

## Remove Zorva from a Windows computer

Removing the agent does not delete its data. The device identity, the last policy
and any reports that have not been sent stay in `%ProgramData%\Zorva`. An
administrator decides when to delete that folder. Ask your administrator before you
remove the agent. The administrator guide explains the steps:
[Install, repair and remove the Windows agent](/zorva/admin/windows-installer/).

## Check your Fedora device

Run `zorva-cli status` to see enrolment, policy check count, and protection
status. Use `zorva-cli protect status` for protection details and
`zorva-cli inventory packages` for software updates. Existing scripts can
continue to call `mdm`.

The protection status and desktop show the configured USB policy and its
allowlist when the service reports them. USB decisions are logged only; the
current service does not enforce them.
An administrator can change the reporting mode and allowlist in the desktop
app. Saving asks for administrator authentication. The values control reports;
they do not block devices or make storage read-only.

If the package manager cannot report updates or security advisories, or its
advisory response has an unrecognized format, the CLI and desktop show the
affected status as unknown. A successful query reports
the advisories available in the local repository metadata; it does not prove
that the metadata is current.

Run `zorva-cli inventory vulns` to show local package security advisories.
It marks CVEs found in the agent's cached known-exploited catalog and reports
when that catalog is unavailable. This report covers the package manager's
available advisories, not Flatpak or all possible vulnerabilities. To match
installed packages against a separate cached advisory feed, run
`zorva-cli inventory vulns --advisories /etc/zorva/advisories.json`. A saved
OSV export works too with `--osv /etc/zorva/osv.json`, and
`--kev /etc/zorva/known-exploited.json` marks entries whose CVE appears in a
known-exploited list, including the CISA KEV catalog. Use `--osv-url` and
`--kev-url` with HTTPS URLs to fetch those documents instead of reading local
files. Matching includes installed
Flatpak applications and runtimes when Flatpak reports a version and the feed
lists them. Runtimes without a reported version are not checked. The
agent sees system Flatpak installations and reports sent by user-session
collectors. It may not see a user's installation if that collector has not
reported. The command compares versions offline and lists a fixed version and
an upgrade command when available. It marks advisories with known exploitation.
When several versions of a package are installed, it checks each distinct
version.
For OSV records, it checks each affected range from its introduced version up
to, but not including, its fixed version. It includes `last_affected` versions
and open-ended ranges where no fix is reported. It uses SemVer ordering for
`SEMVER` ranges and RPM ordering for Fedora `ECOSYSTEM` ranges. It matches `Fedora`
advisories only to Fedora RPMs and `Fedora:<release>` advisories only when the
release is known and matches. It matches `Flatpak` advisories only to Flatpak
applications and runtimes. It skips other named ecosystems. Advisories without
an ecosystem can still match, but the CLI and desktop warn that those matches
are uncertain. Select a feed whose package names and version rules match the
device. The matcher also checks explicitly listed OSV versions for exact
matches. Supported `limit` events bound the range without identifying a fix.
It cannot order Git commit ranges or unsupported ecosystem ranges. Invalid
SemVer versions cannot be matched as ranges. The results are
not a complete list of vulnerabilities. The matcher excludes records whose
withdrawal time has passed.

[OSV.dev's published data-source list](https://google.github.io/osv.dev/data/)
does not currently list Fedora as an ecosystem. A Fedora-compatible OSV feed
must come from a source that supplies Fedora package names and versions.

An administrator can refresh an OSV cache for offline use with
`sudo zorva-cli inventory refresh-vulns --osv-url https://example.org/osv.json --output /var/lib/zorva/osv.json`.
Replace the example URL with an OSV JSON export for the packages on the device.
The command validates the download before it replaces the cache. If the
download fails, the previous cache remains available. Read it with
`sudo zorva-cli inventory vulns --osv /var/lib/zorva/osv.json`.
Add `--kev-url` to the refresh command to cache a known-exploited catalog in
the same directory as `kev.json`. Add `--kev /var/lib/zorva/kev.json` when
you run the inventory command to mark those matches.

Open **Zorva** from your Fedora application menu to see enrolment status,
cached device health checks, local protection status, and vulnerability
matches in one window. The vulnerability section shows the cache update time
and remediation hints. It also shows CVE identifiers supplied with each OSV
advisory. The package advisory section separately shows available
Fedora security advisories and their CVE identifiers, even without an OSV cache.
Generated update commands are shown only when the package source is known and
the package name can be used as a simple command argument. For other packages,
review the advisory and use the package manager for that device. Custom
remediation guidance supplied by an advisory feed is shown as provided.
Both sections identify CVEs in the cached known-exploited catalog. Older
agents may only flag the advisory without identifying the matching CVE.
The app reports when the advisory cache or package inventory
is unavailable, when Flatpak runtime collection fails, or when a runtime has no
reported version. Use **Refresh** to
read the latest local cache and inventory.
The app and the status commands work without a server. The local check list
marks active exceptions and excludes those checks from the local score. The
observed result remains visible. An exception does not disable the check's
configured enforcement. Older agents may not report exception information; the
interface shows when it is unavailable. Before the current policy has been evaluated, the local
check state is shown as stale and the score is unavailable. In JSON output, a
stale state with no results has a placeholder score; it is not a passing score.

When an administrator configures download directories,
the agent scans files as their downloads complete and quarantines files
that match a blocking rule. A detection event records the file path, SHA-256
hash, and matching rule even if quarantine fails. If protection event sync is enabled, the event
can also be sent to the management server.

## Enrol your device

If your administrator gives you an enrolment code, open **Zorva**. Paste
the code into **Enrolment code** and select **Enrol with code**. Follow the
desktop authorization prompt if it appears. The app shows when enrolment
is complete.

## Scan a file

Run `sudo zorva-cli protect scan /path/to/file` to scan a file. Read the result in
the terminal.

The packaged agent scans from its own systemd filesystem namespace. By default,
home directories are hidden and its `/tmp` and `/var/tmp` are private, so paths
in those locations on the host are not available to the agent. Use a path that
the agent can access, or ask an administrator to review the service sandbox.

To quarantine the file if the scan finds a threat, add `--quarantine`.
Quarantine also requires the agent to have write access to the original file's
directory.
When an on-demand scan detects a malicious file, the agent records a protection
event with the file path, SHA-256 hash, and matching rule. If protection event sync is enabled,
the event can also be sent to the management server.
The file hash appears in the local recent-events view and event command output.
When DNS filtering blocks a query, the protection event records the source IP
address seen by the local DNS listener. If protection event sync is enabled,
the address is also sent to the management server. A local DNS proxy can be
the source, so the address does not always identify the original application.
The address appears in recent events and in the protection event command output.

## View protection details

Open **Zorva** and select **Recent events**, **Quarantine**, or
**Custom rules**. Close the view when you finish.

On an active desktop session, the local agent can request administrator
authentication when the app or a command lists protection events, quarantined files,
or custom rules. These details are available through the local Unix socket.

## Desktop notifications

On Fedora desktops that support session autostart, the Zorva RPM starts
a notifier when you sign in. It tells you when Zorva isolates the device
or quarantines a file. On desktops with a compatible tray, the Zorva
indicator shows protection status. Select the indicator to open Zorva.
The legacy EEP notifier identifies execution-policy audit, block and
unconfirmed-response events separately. Notifications are rate limited, so a
burst of events can suppress later notifications.

## Local agent connection errors

An IPC connection failure means the app or command could not connect to
the local agent. Check whether `zorvad.service` is running and whether its
socket is accessible. An IPC timeout means the local request exceeded its
deadline. Check the agent journal if the timeout repeats.
