---
title: Telemetry store
description: Configure the private OpenObserve store for device telemetry.
sidebar:
  order: 2
---

## Set up the telemetry store

The Compose and Quadlet files start OpenObserve on the private container
network. They do not publish its port on the host. The server can start when
the store is unavailable. An authenticated administrator can check
`GET /api/v1/telemetry/status`. This endpoint reports the configured retention
period and the result of the store's HTTP health check.

The server accepts device metrics and logs over the management connection.
Supported Fedora, HatOS and Windows agents can collect metrics and system logs.
Older agents possibly do not collect logs.

The ingest endpoints require a current device certificate and an effective
policy that enables the signal. The server replaces device identity fields
with the authenticated device ID and hostname before it forwards a batch.
Each device can send at most 120 requests in a rolling minute. A batch can
contain at most 4 MiB compressed and 16 MiB after decompression. If the store
is unavailable, the server returns HTTP 503 for telemetry requests. Other
server functions stay available.

### Set device telemetry policy

1. Open a device in the console.
2. Open **Telemetry settings**.
3. Select **Use device settings**.
4. Select **Send health metrics** if metrics are necessary.
5. Set the metrics interval from 15 to 3600 seconds.
6. Select **Send system logs** if logs are necessary.
7. Set the minimum log priority.
8. Select **Include user session logs** only if those logs are necessary.
9. Type each system unit to exclude on a separate line.
10. Save the settings.

The device receives the signed policy at its next sync. To change multiple
devices, select them on **Managed Fleet** and apply telemetry settings. The
console reports each save that it could not confirm. Check those devices before
you retry.

Select **Use group settings** to remove a device override. A group policy can
then enable telemetry. To turn telemetry off for a device, use device settings
and clear both signals. An Owner or Admin can change these settings. A Viewer
can read them but cannot save changes.

System logs can contain user names and file names. The policy can exclude
system units and user session logs. Device users can inspect the settings.
When user session logs are off, the agent omits records from user sessions,
even if the process has a system user ID. It also omits unattributed records
unless they come from the kernel.
The agent omits its own service logs. On first start, it reads new records only.
It can continue from its saved journal cursor after a restart. A policy change
can discard queued logs from the previous policy. The agent reports the number
of dropped records in `zorva telemetry`.
The agent truncates each log message to 8 KiB. It drops and counts a journal
entry if its JSON representation is more than 1 MiB.

The agent must have permission to read system logs. On Fedora with
SELinux, install the matching `zorva-agent-selinux` policy package. On Windows,
the agent reads the `System` and `Application` Event Log channels and omits
the `Security` channel. Check the collector status and errors with
`zorva telemetry`. A log policy alone does not show that the collector is
active.

### Read device metrics

Open a device and find **Health** to see its latest CPU, memory, swap, root
disk, load and uptime values. Swap shows a percentage when used and free
values are available for the latest chart interval. Otherwise it shows used
space in GiB. Memory and disk
values at or above 85% have a warning. Select **1h**, **24h** or **7d** to
change the CPU, memory and disk charts. **No data yet** means that the server
has not received telemetry for the device. A separate message shows when the
server cannot read the telemetry store.

The **Managed Fleet** device list shows a warning link when a device reports
disk or memory use at 85% or more. It also shows **Telemetry waiting: N MiB**
when the device has more than 16 MiB in its spool. The warning links to the
device Health section.

An Owner, Admin or Viewer can use the authenticated device metrics API.
`GET /api/v1/devices/{id}/telemetry/summary` returns the latest values and
the server's last receipt time. The summary uses the used memory and swap
values and the root filesystem. The response does not include metrics with no
data.

Use `GET /api/v1/devices/{id}/telemetry/metrics` for a time series. Set
`metric` to a supported name, such as `system.cpu.utilization`, and set `range`
to `1h`, `24h` or `7d`. The result groups points by their labels. Each point
has a Unix timestamp in milliseconds and a value. The steps are 60 seconds,
5 minutes and 1 hour. An unknown metric or range returns 400.
If the store is unavailable, the API returns 503. It also returns 503 when a
result has more than 10,000 rows. Select a shorter range if this occurs.

### RPM server installations

The `zorva-server` RPM does not install OpenObserve. Start OpenObserve as a
container on the private network. Set `ZORVA_O2_URL`, `ZORVA_O2_USER` and
`ZORVA_O2_PASSWORD` in `/etc/zorva/server.env`. Use
`sudo systemctl restart mdm-api` after you change `/etc/zorva/server.env`.

### Keep a copy of the telemetry data

The `zorva-server backup` command keeps the PostgreSQL database and the server
keys. It does not include OpenObserve data. Use a different procedure for the
OpenObserve data volume or storage volume. Stop the telemetry services before
you make a copy of the volume.

### Compose

Add `ZORVA_O2_PASSWORD` to `zorva-compose.env`. Use a unique password with
at least eight characters, including uppercase and lowercase letters, a digit
and a special character. Keep the file at mode `0600`. The server and store
use the same password. Do not expose the store to devices or administrators.

Set `ZORVA_TELEMETRY_RETENTION_DAYS` to change the retention period. The
default is 14 days. OpenObserve accepts zero for no time limit or a value of
at least three days. Its data remains in the `openobserve-data` volume when
the containers stop.

### Rootless Podman Quadlet

Create `~/.config/zorva/telemetry.env` with mode `0600`. Set both
`ZORVA_O2_PASSWORD` and `ZO_ROOT_USER_PASSWORD` to the same unique password.
The Quadlet files set the OpenObserve user and private network address.
The default retention period is 14 days.

To change retention, create
`~/.config/containers/systemd/zorva-openobserve.container.d/retention.conf`
with a `[Container]` section and an `Environment=ZO_COMPACT_DATA_RETENTION_DAYS=...`
line. Set `ZORVA_TELEMETRY_RETENTION_DAYS` to the same value in `telemetry.env`
so the server reports the configured period. Reload the user systemd units and
restart both services. The `systemd-zorva-openobserve` volume retains the data.

The telemetry image adds a small health probe and a BusyBox shell to the pinned
OpenObserve image. Podman Compose can use the shell to start the probe. The probe
checks the store's local `/healthz` endpoint. The server status endpoint also
reports if the store is reachable from the server. BusyBox is a different
GPL-2.0 program. Its [source is available from BusyBox](https://busybox.net/source.html).

### Browser telemetry

Browser telemetry for the administrator console is off by default. An Owner
or Admin can turn it on in **Settings**. The server keeps the setting.
The console then sends uncaught exceptions, unhandled rejections, console
errors, failed API requests, asset load failures, and basic RUM timings to
the Zorva server. The server puts them in the private OpenObserve store.
This feature is self-hosted only. It does not use a third-party RUM or SaaS
service.

The console removes sensitive data from the payload before it sends it. It
does not send cookies, CSRF tokens, passwords, passkeys, enrolment codes or
form values. It also omits search text, response bodies, DOM text, query
strings, URL path IDs and source file contents.
Stack traces contain sanitized file, function and line frames only. The server
also checks the payload and enforces event, stack, body size and rate limits.

Only Owner and Admin users can see the setting controls, change the setting or
view recent console errors in **Settings**. A Viewer can read the setting
through the authenticated API but cannot change it or view browser telemetry
events. If the telemetry store is unavailable, the console keeps working.

### Search device logs

Open a device and find **Logs**. Only Owner and Admin users can see this section.
The server records each log search in the audit log.

Set the search text, priority, system unit and time range. Select **Search**.
The time range can be at most 7 days. A result page has at most 500 records.
Select **Load more** to get the next page. New or late records can change
the later pages.
The server rejects a Viewer or an unauthenticated request. If the telemetry
store is unavailable, the console shows an error and other console functions
stay available.
