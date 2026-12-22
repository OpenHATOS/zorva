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
Devices do not send files automatically yet. A job stays queued until an analysis service leases it.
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
second upload is necessary. Only one upload for a hash is open at a time.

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

Deep scan is off until you set `ZORVA_DEEP_SCAN_S3_ENDPOINT`. If you set the
endpoint and a required value is missing, the server does not start. It names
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

If deep scan is off, a submission gets the answer `rejected` with the reason
`deep scan is not configured on this server`. A submission that is larger than
the limit also gets `rejected`, with the size in the reason.

## Enrol an analysis service

An analysis service has its own client certificate. A device certificate does
not work for an analysis service. A service certificate does not work for a
device.

Only an Owner can enrol or revoke a service.

1. Send `POST /api/v1/admin/deep-scan/services/codes` with an Owner session.
   The answer contains a one-time code. The code is valid for one hour. The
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

## What a device sends

A Linux device sends files only when it is enrolled, endpoint protection is on
and the signed policy permits it. The policy has these values:

| Setting | Effect | Default |
|---|---|---|
| `upload_quarantined` | `off`: the device sends nothing. `ask_admin`: the device sends the hash, the size and the path of a quarantined file. It sends the file after an administrator requests it. `auto`: the device sends each quarantined file. | `off` |
| `upload_unknown_executables` | `true`: the device sends a program that starts in a watched folder, if no RPM package owns it and it is on no hash list. This needs on-access scans. | `false` |
| `max_upload_mib` | Largest file that the device sends. | `200` |

These rules always apply:

- The device encrypts the file before the upload. Only an enrolled analysis
  service can read it.
- The device records the event `sample_uploaded` in its local event log before
  the upload starts. If it cannot record the event, it does not send the file.
- The device examines the policy again immediately before the upload.
- The device sends no more than 20 files or hashes in one hour. A file that an
  administrator requested does not count.
- If the server is not available, the files wait. If an upload fails, the device
  tries again after 1, 5 and 30 minutes, and then stops.
- If you turn a setting on, the device does not send files from before the
  change. In quarantine, an administrator can still request them.

## See the jobs

Any administrator role can read the job list and the job detail:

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
- `deep_scan.service.code_create`, `deep_scan.service.enroll` and
  `deep_scan.service.revoke` for service management.
