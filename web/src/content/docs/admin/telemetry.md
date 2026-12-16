---
title: Telemetry store
description: Configure the private OpenObserve store for device telemetry.
---

## Set up the telemetry store

The Compose and Quadlet files start OpenObserve on the private container
network. They do not publish its port on the host. The server can start when
the store is unavailable. An authenticated administrator can check
`GET /api/v1/telemetry/status`. This endpoint reports the configured retention
period and the result of the store's HTTP health check.

The server accepts device metrics and logs over the management connection.
Agent collection and the telemetry views are still under development. Leave
device telemetry policy off until those components are complete.

The ingest endpoints require a current device certificate and an effective
policy that enables the signal. The server replaces device identity fields
with the authenticated device ID and hostname before it forwards a batch.
Each device can send at most 120 requests in a rolling minute. A batch can
contain at most 4 MiB compressed and 16 MiB after decompression. If the store
is unavailable, the server returns HTTP 503 for telemetry requests; other
server functions remain available.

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
reports whether the store is reachable from the server. BusyBox is a separate
GPL-2.0 program; its [source is available from BusyBox](https://busybox.net/source.html).
