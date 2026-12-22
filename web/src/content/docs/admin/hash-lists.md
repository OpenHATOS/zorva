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

## Where the agent blocks files

The agent applies the lists at these times:

| Time | Result for a file on a `deny` list | Condition |
|---|---|---|
| A download completes | The file goes into quarantine. | `ZORVA_PROTECTION_WATCH_DIRS` contains the folder. |
| A program starts | The program does not start, and the file goes into quarantine. | On-access scans are on, and a watched folder contains the program. |
| You run `zorva-cli protect scan` | The scan reports a threat. | None |
| You run `zorva-cli run-script` | The script does not start. | None |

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

## Use the list of the server

The server has one list for each organization. All enrolled Linux devices of the
organization get it at the next sync. An agent that does not know hash lists
does not get it.

These sources add entries:

- **An analysis.** A `malicious` verdict adds a `deny` entry. A `clean` verdict
  adds an `allow` entry that expires after 7 days. A `suspicious` or `unknown` verdict adds
  no entry. See [Deep scan](/zorva/admin/deep-scan/).
- **An administrator.** An Owner or an Admin can add and remove entries.
- **A public hash source.** This is off by default. The entry ends after 30 days.
  See [Ask public hash sources](/zorva/admin/deep-scan/#ask-public-hash-sources).

In the console, open **Deep scan** and then **Hash lists**. You can also use these
API requests:

- `GET /api/v1/admin/deep-scan/lists` shows the version and all entries.
- `PUT /api/v1/admin/deep-scan/lists/{sha256}` adds or replaces the entry of the
  administrator. Send `kind` (`deny` or `allow`). `expires_at` and `note` are
  optional.
- `DELETE /api/v1/admin/deep-scan/lists/{sha256}` removes all entries for the
  hash, also the entries of an analysis and of a public hash source.

:::caution
A `deny` entry of an administrator applies to all Linux devices of the
organization. Do not add the hash of a system program.
:::

A list has a maximum of 50,000 entries. If the list is full, the server refuses a new entry
with the answer 409. A device that is offline keeps its last valid list and uses it after a
restart.

## Which entry applies

If a file has more than one entry, the first match in this order applies:

1. Local `deny`
2. Administrator `deny` from the server
3. Local `allow`
4. Administrator `allow` from the server
5. `deny` from an analysis or a public hash source
6. `allow` from an analysis or a public hash source

A local rule that blocks a hash comes before an `allow` entry of the server. A
`deny` entry of a local file or of an administrator comes before a local rule
that allows the hash.

A local `allow` entry and an administrator `allow` entry also turn off the other
detections for that file. An `allow` entry from an analysis or a public
hash source does not.

## Files of the operating system

An analysis or a public hash source can give a wrong verdict. If an installed RPM package owns the file
and its content did not change, a `deny` entry of such a source does not block
the file. The agent records an event with the rule
`DeepScan.HashList.PackageFile`. Examine these events.

This exception does not apply to local entries or to entries of an
administrator. Do not add the hash of a system program to these lists.
