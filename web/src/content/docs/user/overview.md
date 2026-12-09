---
title: User guide overview
description: Information for persons who use a device that Zorva manages.
sidebar:
  order: 1
---

:::note
These commands apply to development builds that include the local protection engine.
:::

## Check your device

1. Run `mdm status` to see the enrolment status.
2. Run `mdm protect status` to see the protection status.

These commands work without a server. The desktop window also shows the
protection status. When an administrator configures download directories,
the agent scans files as their downloads complete and quarantines files
that match a blocking rule.

## Scan a file

Run `sudo mdm protect scan /path/to/file` to scan a file. Read the result in
the terminal.

To quarantine the file if the scan finds a threat, add `--quarantine`.
