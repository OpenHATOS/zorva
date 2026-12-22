---
title: Deep scan analysis service
description: Install, configure and operate the zorva-analyzer service that examines deep scan samples in virtual machines.
sidebar:
  order: 4
---

The analysis service `zorva-analyzer` examines the samples from
[deep scan](/zorva/admin/deep-scan/). It gets jobs from the Zorva server,
starts one virtual machine (VM) for each sample, and sends back a verdict and a
report.

:::caution
This version does a static analysis only. It examines the file but does not
start it. Malware that hides its function can get the verdict `clean` or
`unknown`. Do not use the verdict as the only protection.
:::

## Protect the host

The service handles malware. Obey these rules:

- Use a host that does no other work. Do not install the service on the Zorva
  server.
- Give only administrators access to the host. The state directory contains
  the age key, which can decrypt all samples for this service. During a run,
  it also contains the plaintext sample.
- Encrypt the disk of the host.
- Let the host connect only to the Zorva server, the object store and the
  sources of the signatures. The VMs have no network.

The service does not parse a sample on the host. It decrypts the sample,
calculates its hash and gives it to the VM as a read-only disk. When the run
ends, the service deletes the VM and all its files.

## Requirements

| Item | Requirement |
|---|---|
| Computer | Linux on x86_64 with access to `/dev/kvm` |
| Control groups | Version 2, mounted at `/sys/fs/cgroup` |
| Firecracker | `firecracker` and `jailer` with the same version. The guest images are made for version 1.19.0 |
| Programs | `freshclam` from ClamAV, and `mkfs.ext4` from e2fsprogs |
| Memory | 2 GiB (the value of `vm_memory_mib`) for each parallel run, and 1 GiB for the host |
| Disk | 10 GiB for images and signatures, and 4 GiB for each parallel run |

Install `firecracker` and `jailer` from the
[Firecracker releases](https://github.com/firecracker-microvm/firecracker/releases).
Check the SHA-256 of the archive before you install it. Keep `firecracker` in
the name of the program file.

## Install the service

There is no package for the service in this version. Build it from the source
code.

1. Build the program:

   ```sh
   cd server
   cargo build --release --locked -p zorva-analyzer
   sudo install -m 0755 target/release/zorva-analyzer /usr/local/bin/
   ```

2. Install the systemd unit:

   ```sh
   sudo install -m 0644 deploy/systemd/zorva-analyzer.service /etc/systemd/system/
   sudo systemctl daemon-reload
   ```

3. Make the directory `/etc/zorva-analyzer`.
4. Write the configuration file `/etc/zorva-analyzer/config.toml`.

The unit runs the service as root. The `jailer` program needs root to give
each VM its own user ID, root directory and control group. The VM monitor
itself runs without root.

## Configure the service

```toml
[server]
url = "https://zorva.example.org"

[sandbox]
max_parallel_runs = 2

[images]
public_key_file = "/etc/zorva-analyzer/image.pub"
```

The service refuses a configuration file with an unknown key.

| Key | Meaning | Default |
|---|---|---|
| `server.url` | Address of the Zorva server. It must use HTTPS, except for a server on the same host. | Required |
| `server.ca_file` | CA certificate in PEM format for the server and the object store. | System certificates |
| `server.state_dir` | Directory for keys, images, signatures and runs. | `/var/lib/zorva-analyzer` |
| `sandbox.backend` | `auto` or `firecracker`. | `auto` |
| `sandbox.max_parallel_runs` | Number of VMs that run at the same time. | `2` |
| `sandbox.vm_memory_mib` | Memory of each VM in MiB. | `2048` |
| `sandbox.vm_vcpus` | Number of virtual CPUs of each VM. | `2` |
| `sandbox.run_time_limit_secs` | Time limit of a run in seconds. | `180` |
| `sandbox.cpus` | Host CPUs for the VMs, for example `36-39`. | All CPUs |
| `sandbox.uid_base` | First user ID and group ID for the VMs. Each parallel run uses one ID. No other user can have these IDs. | `90000` |
| `sandbox.firecracker_path`, `sandbox.jailer_path` | Paths of the programs. | Search in `PATH` |
| `images.dir` | Directory of the guest image. | `images` in the state directory |
| `images.public_key_file` | Public key of the person who signed the image. | Required |
| `images.release_tag` | Release from which the service downloads the image. | No download |
| `signatures.dir` | Directory of the signature files. | `signatures` in the state directory |
| `signatures.update_hours` | Time between two signature updates. | `24` |
| `signatures.yara_urls` | Addresses of YARA rule files. | None |

## Make the guest image

The service starts only images with a valid signature. This version has no
release image, so you make and sign your own image.

1. Build the guest agent:

   ```sh
   cd server
   rustup target add x86_64-unknown-linux-musl
   cargo build --release --locked -p zorva-analyzer-guest \
     --target x86_64-unknown-linux-musl
   ```

2. Make a signing key. Keep it on a different computer than the analysis host:

   ```sh
   openssl genpkey -algorithm ed25519 -out image-key.pem
   openssl pkey -in image-key.pem -pubout -outform DER | tail -c 32 | base64 > image.pub
   ```

3. Build the image. Podman and network access are necessary. The kernel build
   can take one hour:

   ```sh
   zorva-analyzer images build --name static --output out \
     --signing-key image-key.pem --recipes deploy/analyzer-images
   ```

4. Copy `vmlinux`, `static-rootfs.ext4`, `static.manifest.json` and
   `static.manifest.json.sig` to `/var/lib/zorva-analyzer/images`.
5. Copy `image.pub` to `/etc/zorva-analyzer/image.pub`.

The service checks the signature and the SHA-256 of each file before each run.
If a file has changed, the service does not start the VM.

## Enrol the service

1. As an Owner, make a one-time code. Refer to
   [Enrol an analysis service](/zorva/admin/deep-scan/#enrol-an-analysis-service).
2. Enrol the service on the analysis host:

   ```sh
   sudo zorva-analyzer enroll --code CODE
   ```

3. Start the service:

   ```sh
   sudo systemctl enable --now zorva-analyzer
   ```

The certificate is valid for 365 days.

## Keep the signatures current

The service updates the signatures at its start and then at the interval in
`signatures.update_hours`. It gets no jobs until it has a ClamAV database. To update them now, use this command:

```sh
sudo zorva-analyzer signatures update
```

If an update fails, the service continues with the last good files. It tries
again after one hour.

The directory `signatures` has these parts:

| Directory | Contents |
|---|---|
| `clamav` | ClamAV databases. `freshclam` updates them. |
| `yara` | One subdirectory for each source of YARA rules. You can add your own subdirectory with rule files. |
| `trusted-keys` | Public keys of software publishers that you trust. Use `.asc` files for RPM keys and `.gpg` keyrings for other signatures. |

The service puts your own files in the VM at the next signature update.

An address in `signatures.yara_urls` must point to one YARA rule file in text
format. An archive does not work. To pin the contents, put the SHA-256 at the
end of the address: `https://rules.example.org/set.yar#sha256=HASH`. This part
is mandatory for an HTTP address.

A YARA rule changes the verdict only if it has the tag `malicious` or
`suspicious`. The report shows the other matches for information.

:::note
If a rule file has an error, or if the service could never download a file from
`signatures.yara_urls`, the samples cannot get the verdict `clean`. Look at `tool_errors` in the report.
:::

## Understand the verdict

| Verdict | Cause |
|---|---|
| `malicious` | ClamAV found malware, or a rule with the tag `malicious` matched. |
| `suspicious` | A weaker rule matched. Examples are a packed Linux program, a script that downloads and starts a file, and an archive that is too large to examine fully. |
| `clean` | All necessary scans finished and no rule matched. |
| `unknown` | A necessary scan did not finish, or there is no analysis for the file type. Examples are an encrypted or damaged archive, and a tool that reached its time limit. |

ClamAV and YARA also scan each file in an archive. The type of such a file does
not change the verdict. Thus, an archive with a PDF file can be `clean`, but a
PDF file alone is `unknown`.

A valid signature with a key from `trusted-keys` removes the effect of the
`suspicious` rules, if all scans finished. It does not change the verdict
`malicious`.

The list `reasons` in the report names each rule that decided the verdict, for
example `clamav.Eicar-Test-Signature` or `script.download_execute`.

If the hash of a sample does not agree with the submission, the service
rejects the sample and deletes it from the object store. It does the same when
it cannot decrypt the sample, or when the object store does not have it. The
submitter can then upload the file again.

## See the status

The service sends its status to the server each 30 seconds. Send
`GET /api/v1/admin/deep-scan/services` to see it.

| Field | Meaning |
|---|---|
| `backend`, `backend_version` | VM monitor and its version. If `backend` is `unavailable`, the service cannot run jobs, and `backend_version` shows the reason. |
| `capacity`, `running` | Maximum and current number of runs. |
| `cpu_set` | Value of `sandbox.cpus`. |
| `cpu_set_isolated` | `true` when no other process can use a core of the VMs. |
| `smt_exposure` | CPU weaknesses that the kernel reports for this host. |
| `dynamic_runs_enabled` | Always `false` in this version. |

A service that cannot run jobs tries again after one minute. The delay doubles
after each failure, to a maximum of one hour. To try immediately, restart the
service.

The service writes its log to the systemd journal:

```sh
journalctl -u zorva-analyzer
```

## Correct problems

| Message | Correction |
|---|---|
| `there is no ClamAV database` | Make sure that the host can connect to `database.clamav.net`. Then restart the service. |
| `cannot open /dev/kvm` | Turn on virtualization in the firmware, and load the KVM module. |
| `must have the same version` | Install `firecracker` and `jailer` from the same release. |
| `the state directory path is too long` | Use a shorter `server.state_dir`. |
| `another process uses the state directory` | Stop the other `zorva-analyzer run` process. Only one service can use a state directory. |
| `Read-only file system` for your own `server.state_dir` | The systemd unit permits write access only to `/var/lib/zorva-analyzer`. Enter `sudo systemctl edit zorva-analyzer`, and add the lines `[Service]` and `ReadWritePaths=/your/directory`. |
| `signatures.missing` in the report | Run `zorva-analyzer signatures update` and correct the error that it shows. |
| `the run did not finish in ... seconds` | Increase `sandbox.run_time_limit_secs`. |
| `the VM stopped without a result` | Increase `sandbox.vm_memory_mib`. |
