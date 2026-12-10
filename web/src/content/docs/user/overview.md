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

Open **Zorva** from your Fedora application menu to see enrolment status,
cached device health checks, and local protection status in one window.
The app and the status commands work without a server.

When an administrator configures download directories,
the agent scans files as their downloads complete and quarantines files
that match a blocking rule.

## Enrol your device

If your administrator gives you an enrolment code, open **Zorva**. Paste
the code into **Enrolment code** and select **Enrol with code**. Follow the
desktop authorization prompt if it appears. The app shows when enrolment
is complete.

## Scan a file

Run `sudo mdm protect scan /path/to/file` to scan a file. Read the result in
the terminal.

To quarantine the file if the scan finds a threat, add `--quarantine`.
