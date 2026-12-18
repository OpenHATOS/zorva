---
title: Search device logs through the API
---

An Owner or Admin can search the system logs of one managed device with
`POST /api/v1/devices/{id}/logs/search`. Send the administrator session cookie
and its `X-CSRF-Token` header. A Viewer cannot use this endpoint. The server
records each accepted search in the administrator audit log, including the
actor, device, search text, unit and time range.

Send a JSON object with any of these fields:

- `text`: literal text to find in the message, up to 200 characters. Control
  characters are not allowed.
- `from` and `to`: timestamps with a time zone. The range can cover at most
  seven days. By default it ends at the current time and covers 24 hours.
- `min_priority`: `emerg`, `alert`, `crit`, `err`, `warning`, `notice`, `info`
  or `debug`.
- `unit`: a systemd unit name, up to 256 characters. Letters, digits and
  `@._:-` are allowed.
- `limit`: the number of records per page, from 1 to 500. The default is 100.
- `cursor`: the `next_cursor` from a previous response. Keep the device and
  search filters the same when requesting another page.

The response contains `records` and `next_cursor`. Each record has a time,
priority, unit, identifier, process ID and message when available. A null
cursor means there are no more records in that page. Logs can arrive late or
change while pages are read, so repeat a search when a complete view matters.
The endpoint returns 503 if the telemetry store is unavailable or returns an
incomplete response. A device that has not sent logs returns an empty page.

Log collection is off by default. See [Telemetry](/zorva/admin/telemetry/) for
policy settings, privacy details, and storage configuration.
