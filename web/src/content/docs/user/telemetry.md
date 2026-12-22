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
