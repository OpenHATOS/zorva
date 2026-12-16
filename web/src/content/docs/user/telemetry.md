---
title: What Zorva sends to your organization
description: Inspect device telemetry settings and local health metrics.
sidebar:
  order: 2
---

Telemetry is off by default. An administrator can configure host metrics for a
managed Linux device through signed policy. Metrics can describe CPU, memory,
swap, disk space, load, network byte counts and uptime. They do not include the
contents of your files or your messages.
The metrics also include the device name, operating system and agent version.

Use `zorva telemetry` to see the policy settings and the collector state.
When the agent has this data, the output shows the last upload, queue size and
queue limit.
Add `--json` for machine-readable output. The local agent must be active.

Use `zorva telemetry metrics` to get your device's current metrics.
This command works without enrolment or a management server. It does not send
the sample to the server. Add `--json` for machine-readable output.

The complete telemetry service is under development. System log collection is
not yet implemented. A configured log policy does not mean logs are running;
check the reported runtime state.

The `zorva-cli` command also accepts the same telemetry and status commands.
