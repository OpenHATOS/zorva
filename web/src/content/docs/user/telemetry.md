---
title: What Zorva sends to your organization
description: Inspect device telemetry settings and local health metrics.
---

Telemetry is off by default. An administrator can configure host metrics for a
managed Linux device through signed policy. Metrics can describe CPU, memory,
swap, disk space, load, network byte counts and uptime. They do not include the
contents of your files or your messages.

Run `zorva-cli telemetry` to see the configured settings, whether collection is
running, the last successful upload and data waiting to send. Add `--json` for
machine-readable output. The local agent must be running.

Run `zorva-cli telemetry metrics` to sample your device's current metrics.
This command works without enrolment or a management server. It does not send
the sample to the server. Add `--json` for machine-readable output.

The complete telemetry service is under development. System log collection is
not yet implemented. A configured log policy does not mean logs are running;
check the reported runtime state.
