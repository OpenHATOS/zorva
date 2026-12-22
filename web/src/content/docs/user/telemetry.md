---
title: What Zorva sends to your organization
description: Inspect device telemetry settings and local health metrics.
sidebar:
  order: 2
---

Telemetry is off by default. An administrator can configure host metrics and
system logs for a managed Linux or Windows device through signed policy. Metrics can describe CPU, memory,
swap, disk space, load, network byte counts and uptime. They do not include the
contents of your files or your messages.
The metrics also include the device name, operating system and agent version.

Use `zorva telemetry` to see the policy settings and the collector state.
When the agent has this data, the output shows the last upload, queue size and
queue limit. The Zorva desktop status page shows the same telemetry settings,
last upload and queue data.
Add `--json` for machine-readable output. The local agent must be active.

Use `zorva telemetry metrics` to get your device's current metrics.
This command works without enrolment or a management server. It does not send
the sample to the server. Add `--json` for machine-readable output.

If the administrator enables system logs, the agent reads new system logs
from the systemd journal on Linux or the `System` and `Application` Event Log
channels on Windows. System logs can contain user names and file names. By
default, the agent excludes user session logs. The administrator can enable
them and can exclude specified system units or Windows event providers. The
agent does not send its own service logs.
When user session logs are off, the agent omits records from user sessions,
even if the process has a system user ID. It also omits records without a
user ID unless they come from the kernel.
The agent truncates each log message to 8 KiB. It drops an entry if its JSON
representation is more than 1 MiB.

A log policy does not show that the collector is active. Check the reported
collector status. Older agents possibly do not collect logs. An administrator
can search these logs in the console.

The `zorva-cli` command also accepts the same telemetry and status commands.

## Files that Zorva sends for analysis

Your administrator can turn on deep scan. Then Zorva can send a suspicious file
from your Linux device to an isolated analysis system of your organization.
Deep scan is off by default.

Run `zorva-cli status` to see what applies to your device. The Zorva desktop
status page shows the same lines:

```text
Deep scan:        on (uploads: quarantined files, after admin request)
Files waiting:    1
Last upload:      2026-12-17 14:02  /home/sam/Downloads/tool.bin  sha256 9f2c...
```

- **Deep scan** shows which files Zorva can send. `quarantined files, after
  admin request` means that Zorva sends the path, the size and the hash of the
  file first. It sends the file only if an administrator requests it. `unknown
  programs` are programs that no software package on your device owns.
- **Files waiting** shows how many files wait for an upload or for a decision
  of an administrator.
- **Last upload** shows the last file that Zorva sent. This line stays when your
  administrator turns deep scan off.

The desktop also shows a notification for each upload: "Zorva sent a file for
analysis: tool.bin. Your administrator gets the result." Zorva records each
upload in the local event log before it starts the upload.

Zorva encrypts the file on your device. Only the analysis system of your
organization can read it.

Your administrator can also turn on public hash sources. Then the hash of the
file goes to CIRCL hashlookup or MalwareBazaar, also when your device does not
send the file. The file, its path and the name of your device do not go there.

Your administrator can also get an opinion from AI. Then a part of the analysis
report goes to an outside service. The file itself does not go there. The part
has, for example, the programs that started and the servers that they contacted.
Refer to [Get an opinion from AI](/zorva/admin/deep-scan-analyzer/#get-an-opinion-from-ai).
