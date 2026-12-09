---
title: Administrator guide overview
description: Information for persons who install Zorva and manage devices.
sidebar:
  order: 1
---

:::note
This page is a placeholder. Write the administrator guide when the server is available.
:::

This guide is for persons who install Zorva and manage devices. It will tell you how to:

- Install the server on your own computer, or use a hosted server.
- Enrol devices.
- Select a security baseline and set policy.
- Monitor the compliance of your devices.


## Local protection in development builds

The agent exposes management and protection on one Unix socket. The systemd
unit sets `ZORVA_PROTECTION_DATA_DIR` to store the protection database and
quarantine files. The agent restricts access to that directory.

Device users can see the protection status. Only root can request file scans
or read detailed protection events on the shared socket.

## Standalone device policy

Set `ZORVA_LOCAL_POLICY_PATH` to the path of a JSON policy file. Use the
device spec format for the file. Restart the agent to load the policy.

For example, this policy adds a report-only check for security updates.

```json
{
  "checks": [
    {"check_id": "updates.security_pending", "mode": "report"}
  ]
}
```

Run `mdm status --json` to see the policy in `device.spec`.
