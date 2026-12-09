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


## Build and install the Fedora agent RPM

Build on Fedora with the project's Rust toolchain, `jq`, `rpm-build`,
and `systemd-rpm-macros`. Run these commands from the repository root.

```sh
cargo build --manifest-path client/Cargo.toml --release --locked \
  --target-dir target -p mdm-service -p mdm-cli
bash scripts/package-agent-rpm.sh target/release target/rpm
```

Install the resulting `zorva-agent` RPM on a Fedora device with
`sudo dnf install /path/to/zorva-agent.rpm`. Start the agent with
`sudo systemctl enable --now mdm-serviced`. Run `mdm status` to check
that the agent responds.

To remove the package, run `sudo dnf remove zorva-agent`. Removal stops the
service and retains device state in `/var/lib/mdm-service`.

## Local protection in development builds

The agent exposes management and protection on one Unix socket. The systemd
unit sets `ZORVA_PROTECTION_DATA_DIR` to store the protection database and
quarantine files. The agent restricts access to that directory.

Device users can see the protection status. Only root can request file scans
or read detailed protection events on the shared socket.

### Watch download directories

Set `ZORVA_PROTECTION_WATCH_DIRS` in the agent's systemd drop-in to enable
automatic scanning and quarantine in existing download directories. Use
absolute paths separated by colons on Linux. For example,
`ZORVA_PROTECTION_WATCH_DIRS=/var/lib/mdm-service/downloads` watches one
directory. The watcher works without enrolment.

The agent needs read and write access to these directories. For paths
outside the service's writable directories, adjust the systemd sandbox
to allow access to each selected directory. The supplied unit hides home
directories with `ProtectHome=yes`. Restart the agent after changes and
run `sudo mdm protect status --json` to see the configured watch paths.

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

## HTTPS for device sync

Set `ZORVA_TLS_CERT_PATH` and `ZORVA_TLS_KEY_PATH` on the server to use its
HTTPS certificate and private key. Set `MDM_CA_KEY` to the device certificate
authority key. Keep that key across server restarts.

Enrol devices with the server's HTTPS URL. For a server certificate from a
private CA, set `ZORVA_TLS_CA_PATH` to its CA certificate on the device.

The HTTPS listener verifies a device certificate on sync and renewal requests.
Device enrolment and the administrator console use the same HTTPS address.

## Protection event reports

Set `ZORVA_SYNC_PROTECTION_EVENTS=true` on a managed device to send local
protection events over authenticated HTTPS sync. Reports include event
descriptions, rule names, and targets such as file paths. Process command
lines and lineage stay on the device.

The agent keeps queued events when the connection fails. The server
acknowledges each stored batch. Administrators can read the recent reports
from `GET /api/v1/devices/{id}/protection/events`.
