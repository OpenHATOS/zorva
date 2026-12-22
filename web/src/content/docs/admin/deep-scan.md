---
title: Deep scan
description: Set up the object store, the one-time codes and the job view for deep scan sample analysis.
sidebar:
  order: 3
---

Deep scan is for files that the local engines cannot classify. A device or an
administrator sends the file for analysis in an isolated virtual machine. The
result is a verdict and a report.

:::caution
A job stays queued until an analysis service leases it. Without an analysis
service, there are no results.
:::

The server keeps the job queue. The
[analysis service](/zorva/admin/deep-scan-analyzer/) examines the samples on a
different host.

## How a sample moves

1. The submitter encrypts the file with the age public key of the analysis
   service.
2. The submitter sends the hash and the size of the file to the server. The
   server does not receive the file.
3. The server signs an upload URL for the encrypted file in your object store.
   The URL is valid for 15 minutes. It accepts only the size and the SHA-256
   checksum that the submitter declared.
4. The submitter uploads the file to the store and tells the server that the
   upload is complete. The server puts one job in the queue.
5. An analysis service leases the job. It downloads the file with a signed URL
   and sends back a verdict and a report.

If a report exists for a hash, the server returns that verdict at once. No
second upload is necessary. The server can also
[ask public hash sources](#ask-public-hash-sources) first. Only one upload for a hash is open at a time.

Each organization on the server has its own samples, jobs, reports and hash
lists. An organization cannot see that another organization has the same file.
If two organizations submit the same file, the server analyses it two times.

The object names in the store are `samples/ORGANIZATION/SHA256.age` and
`artifacts/ORGANIZATION/SHA256/JOB/NAME`. `ORGANIZATION` is the identifier of
the organization.

If an uploaded file does not agree with its declared hash, the analysis
service rejects it. The server deletes the file and permits a new upload for
the same hash.

## Prepare the object store

Deep scan stores encrypted samples in an S3-compatible bucket. You can use
Cloudflare R2, Garage, MinIO or a similar store.

1. Make a bucket that is only for deep scan.
2. Make an access key that has read, write and delete access to that bucket
   only. Do not use a key with access to other buckets.
3. Set a lifecycle rule. Delete objects with the prefix `samples/` after 30
   days. Delete objects with the prefix `artifacts/` after 90 days.
4. If administrators upload from the console, set a CORS rule that allows the
   `PUT` method from the origin of your console.

On a store that has the S3 API for lifecycle and CORS rules, you can use these
rule files with `aws s3api`:

```json
{
  "Rules": [
    { "ID": "samples-30-days", "Status": "Enabled",
      "Filter": { "Prefix": "samples/" }, "Expiration": { "Days": 30 } },
    { "ID": "artifacts-90-days", "Status": "Enabled",
      "Filter": { "Prefix": "artifacts/" }, "Expiration": { "Days": 90 } }
  ]
}
```

```json
{
  "CORSRules": [
    { "AllowedOrigins": ["https://zorva.example.org"],
      "AllowedMethods": ["PUT"], "AllowedHeaders": ["*"], "MaxAgeSeconds": 3600 }
  ]
}
```

On R2, the bucket access key cannot change these rules through the S3 API. Set
the lifecycle rule and the CORS rule in the Cloudflare dashboard or with the
Cloudflare API.

## Configure the server

Deep scan is off until you give the server the values of the object store. You
can use one of these methods:

- **Settings in the console or the API.** Only an Owner of the default
  organization can see and change them, because the store is common to all
  organizations of the server. A restart is not necessary.
- **Environment variables.** They come before the settings. If you use them,
  the settings are read-only.

### Settings

In the console, open **Settings** and go to **Deep scan**. You can also send
`PUT /api/v1/admin/deep-scan/settings`. Use these values:

| Value | Meaning | Default |
|---|---|---|
| `endpoint` | Origin of the object store. It must use `https://`. `http://` is possible only for the server computer, for example `http://127.0.0.1:3900`. | Required |
| `region` | Signing region of the store. | `auto` |
| `bucket` | Name of the bucket. | Required |
| `addressing` | `path` or `virtual-host`. | `path` |
| `access_key_id` | Access key identifier. | Required |
| `secret_access_key` | Secret access key. If you do not send it, the stored secret stays. | Required the first time |
| `max_upload_mib` | Largest encrypted upload in MiB. | `200` |
| `sample_retention_days` | Days for the lifecycle rule of `samples/`. | `30` |
| `artifact_retention_days` | Days for the lifecycle rule of `artifacts/`. | `90` |

- `GET /api/v1/admin/deep-scan/settings` shows the values. It never shows the
  secret. The server encrypts the secret before it stores it.
- `DELETE /api/v1/admin/deep-scan/settings` removes the values and turns deep
  scan off.
- `GET /api/v1/admin/deep-scan/settings/bucket-rules?origin=https://zorva.example.org`
  returns the lifecycle rule and the CORS rule for your values. The server does
  not change the bucket. Set the rules in the store.

### Environment variables

If you set the endpoint and a required value is missing, the server does not start. It names
the missing variable.

| Variable | Meaning | Default |
|---|---|---|
| `ZORVA_DEEP_SCAN_S3_ENDPOINT` | Origin of the object store, for example `https://s3.example.org`. It must not contain a path. | Deep scan is off |
| `ZORVA_DEEP_SCAN_S3_REGION` | Signing region of the store. | `auto` |
| `ZORVA_DEEP_SCAN_S3_BUCKET` | Name of the bucket. | Required |
| `ZORVA_DEEP_SCAN_S3_ACCESS_KEY_ID` | Access key identifier. | Required |
| `ZORVA_DEEP_SCAN_S3_SECRET_ACCESS_KEY_FILE` | Path of a file that contains the secret access key. The variable holds the path, not the secret. | Required |
| `ZORVA_DEEP_SCAN_S3_ADDRESSING` | `path` or `virtual-host`. | `path` |
| `ZORVA_DEEP_SCAN_MAX_UPLOAD_MIB` | Largest encrypted upload in MiB. | `200` |

Use `ZORVA_DEEP_SCAN_S3_REGION=garage` for a default Garage setup. Use `auto`
for R2.

If deep scan is off, a submission of an administrator gets the answer `rejected`
with the reason `deep scan is not configured on this server`. A device gets
`503`. It keeps its files in the queue and sends them after you turn on deep scan. A submission that is larger than
the limit also gets `rejected`, with the size in the reason.

## Enrol an analysis service

An analysis service has its own client certificate. A device certificate does
not work for an analysis service. A service certificate does not work for a
device.

Only an Owner of the default organization can enrol or revoke a service. A
service gets the samples of all organizations on the server.

1. In the console, open **Settings**, go to **Deep scan** and click **Create an
   enrolment code**. You can also send
   `POST /api/v1/admin/deep-scan/services/codes` with an Owner session. The answer contains a one-time code. The code is valid for one hour. The
   server stores only a hash of the code.
2. On the analysis host, run `zorva-analyzer enroll --code CODE`. The service
   sends `POST /api/v1/analysis/enroll` with the code, a name, an Ed25519 public
   key and its age public key.
3. The server returns the service certificate. The certificate is valid for 365
   days.

Each code works one time. If the request has an error, the server does not use
the code. Correct the request and send it again.

Send `GET /api/v1/admin/deep-scan/services` to see the services, their last
contact and their last status. To stop a service, send
`POST /api/v1/admin/deep-scan/services/{id}/revoke`. The certificate stops
working at once, and the age key of the service is no longer in the recipient
list.

Devices and the console get the recipient keys from
`GET /api/v1/deep-scan/recipients` (device) and
`GET /api/v1/admin/deep-scan/recipients` (administrator).

## Submit a file from the console

An Owner, an Admin, an Incident Responder or a Reverse Engineer can submit a
file.

1. In the console, open **Deep scan**.
2. Select a file, and click **Submit file**.

The browser calculates the hash. If the hash has a verdict, the console shows it
and sends nothing. If not, the browser encrypts the file and uploads it directly
to the object store. The Zorva server does not receive the file. The console then
shows a link to the job.

If the console tells you that the browser could not send the file to the object
store, examine the CORS rule of the bucket.

## What a device sends

A Linux device sends files only when it is enrolled, endpoint protection is on
and the signed policy permits it. The policy has these values:

| Setting | Effect | Default |
|---|---|---|
| `upload_quarantined` | `off`: the device sends nothing. `ask_admin`: the device sends the hash, the size and the path of a quarantined file. It sends the file after an administrator requests it. `auto`: the device sends each quarantined file. | `off` |
| `upload_unknown_executables` | `true`: the device sends a program that starts in a watched folder, if no RPM package owns it and it is on no hash list. This needs on-access scans. | `false` |
| `upload_scripts` | `true`: the device sends a script that a user starts with `zorva-cli run-script`, if it is on no hash list. | `false` |
| `unknown_script` | What `zorva-cli run-script` does with a script that is on no list and has no verdict. `allow`: start it. `ask_user`: ask the user. `block`: do not start it. | `ask_user` |
| `script_verdict_wait_secs` | Longest time that `zorva-cli run-script` waits for a verdict, from 1 to 3600 seconds. | `300` |
| `max_upload_mib` | Largest file that the device sends. | `200` |

To change these values for a device, open the device in the console and go to
**Deep scan**. You can also send `PUT /api/v1/devices/{id}/deep-scan-policy`
with the values, or with `null` to turn deep scan off. The device gets the
signed policy at the next sync.

These rules always apply:

- The device encrypts the file before the upload. Only an enrolled analysis
  service can read it.
- The device records the event `sample_uploaded` in its local event log before
  the upload starts. If it cannot record the event, it does not send the file.
- The device examines the policy again immediately before the upload.
- The device sends no more than 20 files or hashes in one hour. A file that an
  administrator requested does not count. Scripts have their own limit of 20 in
  one hour.
- If the server is not available, the files wait. If an upload fails, the device
  tries again after 1, 5 and 30 minutes, and then stops.
- If you turn a setting on, the device does not send files from before the
  change. In quarantine, an administrator can still request them.

## Ask public hash sources

This function is optional, and it is off by default. When you turn it on, the
server asks public sources about the hash of a file when a device reports the
file. If a source knows the file, the device frequently does not send it. The
server also asks when the policy is `ask_admin`, before you request the file.

| Source | Effect of a hit | Key |
|---|---|---|
| [CIRCL hashlookup](https://hashlookup.circl.lu/) | `allow` entry, if CIRCL knows the file from more than one source and does not mark it as malicious | Not necessary |
| [MalwareBazaar](https://bazaar.abuse.ch/) | `deny` entry | Free key from [abuse.ch](https://auth.abuse.ch/). Commercial use can need a subscription. |

:::caution
The hashes of the files leave your organization. A source can learn from a hash
that somebody on your server has a known file. The setting applies to all
organizations on the server.
:::

The server sends only the SHA-256 hash, and the key for MalwareBazaar. It does
not send the file, the path, the device or the name of an organization.

An Owner of the default organization can change the setting:

1. In the console, open **Settings** and find **Deep scan**.
2. Under **Public hash sources**, select the sources.
3. For MalwareBazaar, write the key. The server encrypts it and never shows it.
4. Select **Save hash sources**.

You can also use `GET` and `PUT /api/v1/admin/deep-scan/settings/lookups` with
the fields `circl`, `malware_bazaar` and `malware_bazaar_key`.

These rules apply:

- An entry from a public source ends after 30 days. The
  [hash lists](/zorva/admin/hash-lists/) show it as `Public hash source`.
- An entry of an administrator comes first. The server then does not ask the
  sources. A result of your analysis service replaces the entry.
- If you remove an entry, the next report of the file can add it again. To
  decide for a file, add your own entry.
- For a file in quarantine, the server ignores an `allow` from a public source.
  A local scan found something in this file.
- For a script of `zorva-cli run-script`, the server asks only MalwareBazaar. An
  `allow` entry from a public source is not a clean verdict for a script.
- If the policy is `ask_admin`, the file stays in the list of waiting files, also
  when MalwareBazaar knows it.
- The server does not ask the sources when an administrator submits a file or
  requests a file from a device. The analysis then always occurs.
- The server waits no more than 5 seconds. If a source that is on does not
  answer, the server makes no `allow` entry, and the device sends the file. The
  server log shows the reason.
- The server asks about no more than 60 hashes in one hour for each device. An
  organization has no more than 10,000 entries from public sources. Above these
  limits, the device sends the file for an analysis.
- If you turn a source off, its entries stay until they end. You can remove them
  from the hash lists. If you turn MalwareBazaar off, the server also removes the
  key.

A public source can be wrong. An `allow` entry says only that the file is
common. Attackers also use common programs.

## Check install scripts

Many installers tell the user to start a script with `curl … | sh`. Tell your
users to use `zorva-cli run-script <address>` as an alternative. The command
downloads the script one time, checks it and starts the same bytes. See
[Check an install script](/zorva/user/run-script/) for the steps of the user.

- To get a verdict for each unknown script, set `upload_scripts` to `true`. The
  analysis downloads the files that the script asks for, and shows them to the
  user.
- To permit only known scripts, also set `unknown_script` to `block`. A script
  then starts only if it is on an `allow` list or has the verdict `clean`.
- With `unknown_script` set to `allow`, the command still asks the user when the
  verdict is `suspicious`.
- The verdict is for the interpreter in the first line of the script, or for
  `sh`. If a user selects a different one with `--shell`, a good result does not
  apply.
- To permit or block one script on all devices, add its SHA-256 hash to the
  [hash list](/zorva/admin/hash-lists/).

:::caution
The policy applies to `zorva-cli run-script` only. It does not stop a user who
starts a script with `sh` or `curl … | sh`.
:::

The server stores the address of the script without its user name, password,
query and fragment, because these parts can contain secrets.

## Request a file from a device

With `ask_admin`, a device sends only the hash, the size and the path of a file.
An administrator then decides if the device sends the file.

1. In the console, open **Deep scan**. **Files that wait for a request** shows the
   files. All administrator roles can read this list.
2. Click **Request sample**. An Owner, an Admin or an Incident Responder can do
   this.

The API requests are `GET /api/v1/admin/deep-scan/submissions?approval=pending`
and `POST /api/v1/admin/deep-scan/requests` with the `submission_id`.

The server puts a signed command into the queue of the device. The device can
use the command for 7 days. The command cannot change the policy: if the policy
of the device is `off`, the device refuses the command. The device user sees
each upload.

The table shows the result of each request until the server has the file. If the
device cannot send the file, you see its reason. After a failed or an expired
request, you can click **Request again**.

If the agent on the device is too old to send files, the server answers 409.
Update the agent, and send the request again.

## Change a verdict

An analysis can be wrong. An Owner or an Admin can change the verdict of a hash:

1. In the console, open **Deep scan** and open the job.
2. Below **Change verdict**, select the verdict and write the reason. Click
   **Change verdict**.

The API request is `PUT /api/v1/admin/deep-scan/verdicts/{sha256}` with a
`verdict` (`clean`, `suspicious`, `malicious` or `unknown`) and a `reason`.

The server changes the [hash list](/zorva/admin/hash-lists/) of your
organization. `malicious` blocks the file, unless it belongs to an installed
package. `clean` removes the block of the analysis. `suspicious` and `unknown`
remove the entry of the analysis.

`clean` does not turn off the local scans of a device. To permit a file that a
local scan detects, click **Allow in policy** in the job.

The report of the analysis does not change. The job list and the job detail show
your verdict. The job detail also shows your reason. A later analysis does not replace your verdict.

## See the jobs

In the console, open **Deep scan** to see the jobs, and click a job to see its
report. Any administrator role can read them. The report shows text from the
file. Do not open the addresses in it.

The API requests are:

- `GET /api/v1/admin/deep-scan/jobs?limit=50` lists jobs, newest first. The
  largest limit is 200.
- `GET /api/v1/admin/deep-scan/jobs/{id}` shows the submissions, the number of
  attempts, the last error and the report.

The job states are `queued`, `leased`, `done` and `failed`. A job that fails
three times gets the verdict `unknown`. A lease lasts 10 minutes. If the
service does not finish in that time, the job returns to the queue.

The job view never shows an upload or download URL.

## Audit events

The server records these events in the administrator audit log:

- `deep_scan.submission.create` for each administrator submission.
- `deep_scan.sample.request` for each request to a device.
- `deep_scan.list.put`, `deep_scan.list.delete` and `deep_scan.verdict.change`
  for changes of the hash lists. The events contain the old value and the new
  value.
- `deep_scan.policy.update` for the deep scan policy of a device.
- `deep_scan.settings.change` and `deep_scan.settings.delete` for the settings.
  The events do not contain the secret.
- `deep_scan.lookups.change` for the public hash sources. The event does not
  contain the key.
- `deep_scan.service.code_create`, `deep_scan.service.enroll` and
  `deep_scan.service.revoke` for service management.
