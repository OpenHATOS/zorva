---
title: Hash lists
description: Block or permit files by their SHA-256 hash, on one Linux device or with a signed list from the server.
sidebar:
  order: 5
---

A hash list tells a Linux device which files it must block and which files it
can permit. The agent identifies a file by its SHA-256 hash. The name and the
location of the file have no effect.

A device uses entries from two sources:

- **Local files** in `/etc/zorva/hash-lists.d/`. They also work on a device
  that is not enrolled and has no network connection.
- **The signed list of the server.** The agent gets it when it syncs. The agent
  keeps the last valid list and uses it when it is offline. When you unenrol
  the device, the agent deletes this list.

:::caution
The server does not send hash lists yet. Use local files until a later version
adds this function.
:::

## Where the agent blocks files

The agent applies the lists at these times:

| Time | Result for a file on a `deny` list | Condition |
|---|---|---|
| A download completes | The file goes into quarantine. | `ZORVA_PROTECTION_WATCH_DIRS` contains the folder. |
| A program starts | The program does not start, and the file goes into quarantine. | On-access scans are on, and a watched folder contains the program. |
| You run `zorva-cli protect scan` | The scan reports a threat. | None |

:::caution
A `deny` entry does not stop a program outside the watched folders. If on-access
scans are off, a `deny` entry does not stop any program. See
[Agent overview](/zorva/admin/overview/) to turn on-access scans on.
:::

If on-access scans only record events (audit mode), the agent does not stop the
program and does not move the file.

## Make a local list

Make a file with the extension `.toml` in `/etc/zorva/hash-lists.d/`:

```toml
[[entry]]
sha256 = "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"
kind = "deny"
note = "Old remote access tool"

[[entry]]
sha256 = "fcde2b2edba56bf408601fb721fe9b5c338d10ee429ea04fae5511b68fbf8fb9"
kind = "allow"
expires_at = "2027-01-31T00:00:00Z"
```

- `kind` is `deny` or `allow`.
- `expires_at` is optional. The entry has no effect after this time.
- `note` is optional.

Write the hash in lowercase. To get the hash of a file, run `sha256sum FILE`.

The agent reads the folder again each minute. A restart is not necessary. If a
file has an error, the agent ignores all entries of that file and writes a
warning to its log. The other files stay in effect.

## Which entry applies

If a file has more than one entry, the first match in this order applies:

1. Local `deny`
2. Administrator `deny` from the server
3. Local `allow`
4. Administrator `allow` from the server
5. `deny` from an analysis
6. `allow` from an analysis

A local rule that blocks a hash comes before an `allow` entry of the server. A
`deny` entry of a local file or of an administrator comes before a local rule
that allows the hash.

A local `allow` entry and an administrator `allow` entry also turn off the other
detections for that file. An `allow` entry from an analysis does not.

## Files of the operating system

An analysis can give a wrong verdict. If an installed RPM package owns the file
and its content did not change, a `deny` entry from an analysis does not block
the file. The agent records an event with the rule
`DeepScan.HashList.PackageFile`. Examine these events.

This exception does not apply to local entries or to entries of an
administrator. Do not add the hash of a system program to these lists.
