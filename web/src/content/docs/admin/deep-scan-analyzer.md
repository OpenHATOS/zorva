---
title: Deep scan analysis service
description: Install, configure and operate the zorva-analyzer service that examines deep scan samples in virtual machines.
sidebar:
  order: 4
---

The analysis service `zorva-analyzer` examines the samples from
[deep scan](/zorva/admin/deep-scan/). It gets jobs from the Zorva server,
examines each sample in virtual machines (VMs), and sends back a verdict and a
report.

Each sample has two runs:

1. The static run examines the file and does not start it.
2. The dynamic run starts the sample in a second VM and records what it does.

:::caution
Malware can find out that it is in a VM, or wait until the run ends. Then it can
get the verdict `clean` or `unknown`. Do not use the verdict as the only
protection.
:::

## Protect the host

The service handles malware. Obey these rules:

- Use a host that does no other work. Do not install the service on the Zorva
  server.
- Give only administrators access to the host. The state directory contains
  the age key, which can decrypt all samples for this service. During a run,
  it also contains the plaintext sample.
- Encrypt the disk of the host.
- Put the host in a network segment of its own. A job with the network profile
  `proxied` downloads files from public addresses for the sample. Refer to
  [Network of a dynamic run](#network-of-a-dynamic-run).

The service does not parse a sample on the host. It decrypts the sample,
calculates its hash and gives it to the VM as a read-only disk. When the run
ends, the service deletes the VM and all its files.

## Requirements

| Item | Requirement |
|---|---|
| Computer | Linux on x86_64 with access to `/dev/kvm` |
| Control groups | Version 2, mounted at `/sys/fs/cgroup` |
| VM monitor | `firecracker` and `jailer` with the same version. The guest images are made for version 1.19.0. As an alternative, [use QEMU](#use-qemu) |
| Programs | `freshclam` from ClamAV, `mkfs.ext4` from e2fsprogs, `ip` from iproute2, and `unshare` from util-linux |
| Memory | 2 GiB (the value of `vm_memory_mib`) for each parallel run, and 1 GiB for the host |
| Disk | 15 GiB for images and signatures, and 6 GiB for each parallel run |

Install `firecracker` and `jailer` from the
[Firecracker releases](https://github.com/firecracker-microvm/firecracker/releases).
Check the SHA-256 of the archive before you install it. Keep `firecracker` in
the name of the program file.

### Use QEMU

If you cannot install Firecracker, the service can run the VMs with QEMU. Install
`qemu-system-x86_64` version 8.2 or later from your distribution. In Debian and
Ubuntu, the package is `qemu-system-x86`. In Fedora, it is `qemu-system-x86-core`.
The program must have the machine type `microvm`. To see it, use
`qemu-system-x86_64 -machine help`.

The service selects the VM monitor when it starts:

| `sandbox.backend` | VM monitor |
|---|---|
| `auto` | Firecracker. If there is no program `firecracker` or `jailer`, then QEMU. |
| `firecracker` | Only Firecracker. |
| `qemu` | Only QEMU. |

If the installation of Firecracker has an error, `auto` does not change to QEMU.
This includes an installation with only one of the two programs. The service
finds a program in `PATH` only by its exact name, `firecracker` or `jailer`. For
a different name, set `sandbox.firecracker_path` and `sandbox.jailer_path`.
The service then runs no jobs, and the [status](#see-the-status) has the reason.

The two VM monitors use the same guest images and give the same verdicts. They
have these differences:

| Item | Firecracker | QEMU |
|---|---|---|
| Code that a sample can attack | Small. Its only purpose is such VMs. | Larger. The service uses only the disks, the network, a serial console and a serial port. |
| Protection of the host | `jailer` | An empty root directory, a user ID for each run, a control group, and a filter for system calls |
| Connection to the guest agent | vsock | Virtio serial port |
| Updates | You install new versions yourself | Your distribution gives security updates |

Use Firecracker if you can. If you use QEMU, install its security updates
immediately. The two VM monitors need `/dev/kvm`. The service does not use QEMU
without KVM, because the QEMU project does not see that mode as a protection
against malware.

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

The unit runs the service as root. The service and the `jailer` program need
root to give each VM its own user ID, root directory and control group. The VM monitor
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
| `sandbox.backend` | `auto`, `firecracker` or `qemu`. Refer to [Use QEMU](#use-qemu). | `auto` |
| `sandbox.max_parallel_runs` | Number of VMs that run at the same time. | `2` |
| `sandbox.vm_memory_mib` | Memory of each VM in MiB. | `2048` |
| `sandbox.vm_vcpus` | Number of virtual CPUs of each VM. | `2` |
| `sandbox.run_time_limit_secs` | Time limit of a run in seconds. | `180` |
| `sandbox.cpus` | Host CPUs for the VMs, for example `36-39`. | All CPUs |
| `sandbox.accept_smt_risk` | `true` starts samples also on a host that does not isolate the CPUs of the VMs. Refer to [Isolate the CPUs](#isolate-the-cpus). | `false` |
| `sandbox.uid_base` | First user ID and group ID for the VMs and their network programs. Each parallel run uses two IDs. No other user can have these IDs. | `90000` |
| `sandbox.firecracker_path`, `sandbox.jailer_path`, `sandbox.qemu_path` | Paths of the programs. | Search in `PATH` |
| `images.dir` | Directory of the guest images. | `images` in the state directory |
| `images.public_key_file` | Public key of the person who signed the images. | Required |
| `images.release_tag` | Release from which the service downloads the images. | No download |
| `signatures.dir` | Directory of the signature files. | `signatures` in the state directory |
| `signatures.update_hours` | Time between two signature updates. | `24` |
| `signatures.yara_urls` | Addresses of YARA rule files. | None |
| `ai` | Optional section. Refer to [Get an opinion from AI](#get-an-opinion-from-ai). | AI is off |

## Isolate the CPUs

On many computers, two threads share one CPU core. A sample could then read
data of a different program on the same core. The kernel reports this weakness
in `smt_exposure`.

If the host has this weakness, the service does only static runs until you do
one of these steps:

- Set `sandbox.cpus` to full cores for the VMs, for example `36-39`. The service
  isolates these CPUs when it starts. No other program can then use them. To
  find the threads of one core, use `lscpu --extended`.
- Turn off simultaneous multithreading in the firmware.
- On a host that has no other work and no other data, set
  `sandbox.accept_smt_risk = true`.

Make sure that `dynamic_runs_enabled` is `true` in the
[status](#see-the-status).

## Make the guest images

The service starts only images with a valid signature. This version has no
release images, so you make and sign your own images. The static image is
necessary. Without the dynamic image, the service does not start samples, and a
program cannot get the verdict `clean`.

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

3. Build the two images. Podman and network access are necessary. The kernel
   build can take one hour:

   ```sh
   for name in static dynamic; do
     zorva-analyzer images build --name "$name" --output out \
       --signing-key image-key.pem --recipes deploy/analyzer-images
   done
   ```

4. Copy these files from `out` to `/var/lib/zorva-analyzer/images`:
   - `vmlinux`, `static-rootfs.ext4`, `static.manifest.json` and
     `static.manifest.json.sig`
   - `dynamic-vmlinux`, `dynamic-rootfs.ext4`, `dynamic.manifest.json` and
     `dynamic.manifest.json.sig`

5. Copy `image.pub` to `/etc/zorva-analyzer/image.pub`.

Make new images each time you update the service. An old image can have a guest
agent that does not agree with the service, and the jobs then fail.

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

## Dynamic runs

The service starts these samples: Linux programs, AppImage files, RPM and Debian
packages, and shell, Python and Perl scripts. For all other types, the static run
decides the verdict. If the static run gives `malicious`, there is no dynamic
run.

The sample runs as a user who can use `sudo` without a password. This root user
cannot change the clock, mount a disk or load a kernel module, because a sample
could then hide its behavior. A package is installed with its scripts. The home directory has a set of documents, so the
service can find a program that encrypts files.

The report has these parts:

- the programs that the sample started, with their arguments
- each new or changed file, with its SHA-256 hash
- new cron jobs, systemd units, autostart entries, SSH keys and changes to
  shell profiles
- the connections, the DNS names and the web requests

### Network of a dynamic run

The server selects the network profile of each job: `proxied` for an install
script, and `simulated` for all other samples.

| Profile | Function |
|---|---|
| `none` | The VM has no network device. |
| `simulated` | Programs on the host act as DNS, web and mail servers for each name and each address. No data leaves the host. |
| `proxied` | The sample can download files through a proxy that records each request. |

The `proxied` profile has these limits:

- Only downloads (`GET` and `HEAD`) are possible, on the ports 80, 443, 8080 and
  8443. The proxy refuses an upload.
- The proxy refuses private addresses and the addresses of the host.
- One run can make 200 requests. One file can have 512 MiB, and all files of a
  run 1 GiB.

:::caution
With `proxied`, the operator of a website can see the address of your analysis
host, and can find out that you examine a file.
:::

The service encrypts the network capture and the downloaded files, and uploads
them with the report. At most 10 downloaded files of 64 MiB each are in the
upload. The report has the hashes of all of them.

## Understand the verdict

| Verdict | Cause |
|---|---|
| `malicious` | ClamAV found malware, or a rule with the tag `malicious` matched. Or the sample encrypted the documents of the user or changed `/etc/ld.so.preload`. |
| `suspicious` | A weaker rule matched. Examples are a packed Linux program, a script that downloads and starts a file, and an archive that is too large to examine fully. In the dynamic run: a new cron job, systemd unit, autostart entry or SSH key, a connection to an address from the code of the sample, or a sample that stopped its VM. |
| `clean` | All necessary scans and the dynamic run finished, and no rule matched. |
| `unknown` | A necessary scan did not finish, or there is no analysis for the file type. Examples are an encrypted or damaged archive, and a tool that reached its time limit. A sample that still runs at the time limit, or that the service could not start, is also `unknown`. |

ClamAV and YARA also scan each file in an archive. The type of such a file does
not change the verdict. Thus, an archive with a PDF file can be `clean`, but a
PDF file alone is `unknown`.

A valid signature with a key from `trusted-keys` removes the effect of the
`suspicious` rules, if all scans finished. It does not change the verdict
`malicious`.

The list `reasons` in the report names each rule that decided the verdict, for
example `clamav.Eicar-Test-Signature` or `script.download_execute`. The rules of
the dynamic run are:

| Rule | Cause |
|---|---|
| `dynamic.encrypts_files` | At least 10 of the prepared documents have encrypted data. |
| `dynamic.preload` | The sample changed the list of libraries that each program loads. |
| `dynamic.persistence` | A program starts again later. A systemd unit, a cron job or an autostart entry that is in the file list of a package does not count. |
| `dynamic.known_address` | The sample connected to an address that is in its code. |
| `dynamic.stopped_early` | A signal stopped the sample, or the VM stopped. |
| `dynamic.not_run` | The service could not start the sample or install the package. The message has the reason. |
| `dynamic.incomplete` | The record of the run is not complete, or the sample still ran at the time limit. Programs that stay in the background for more than 30 seconds have the same effect. |

If the hash of a sample does not agree with the submission, the service
rejects the sample and deletes it from the object store. It does the same when
it cannot decrypt the sample, or when the object store does not have it. The
submitter can then upload the file again.

## Get an opinion from AI

This function is optional, and it is off by default. The analysis operates
fully without it.

If you turn it on, the service sends a part of each report to
[OpenRouter](https://openrouter.ai/), a commercial service. One model gives a
verdict, and a second model writes a short explanation. OpenRouter charges your
account for each report.

:::caution
Data about each sample leaves your organization. Do not turn this function on
if your rules do not permit it.
:::

The service sends:

- the verdict of the rules, and the names of the rules and signatures that
  matched, without their messages
- the file type, the capabilities, the hosts in a script, if the file has a
  valid or trusted signature, and the number of unpacked files
- the behavior in the VM: programs with their process and user IDs and their
  options, changed files with their sizes and hashes, connections, DNS names,
  and the end of the run
- for each web request, only the scheme, host and port of the address, with the
  method, the status, and the size and hash of the answer
- the limits that the analysis reached

The service does not send the sample, the strings in it, the text of a script,
the output of the tools, or the names of files in an archive. It also does not
send the device, the path and the user of the submission.

The service replaces arguments and names that can be a password or a key. This
is not perfect. A private name or a secret in the path of a program, in the path
of a changed file or in a DNS name can leave your organization.

1. Make an API key at OpenRouter. Set a credit limit for the key.
2. Write the key into a file that only `root` can read:

   ```sh
   sudo install -m 600 /dev/null /etc/zorva-analyzer/openrouter.key
   sudoedit /etc/zorva-analyzer/openrouter.key
   ```

3. Add this section to `/etc/zorva-analyzer/config.toml`:

   ```toml
   [ai]
   openrouter_api_key_file = "/etc/zorva-analyzer/openrouter.key"
   ```

4. Restart the service: `sudo systemctl restart zorva-analyzer`.
5. In the console, make sure that the settings of deep scan show `AI: on` for the
   service.

To turn the function off, remove the section and restart the service.

| Key | Meaning | Default |
|---|---|---|
| `ai.openrouter_api_key_file` | File with the API key. Other accounts must not have access to it. | Required |
| `ai.classifier_model` | Model for the verdict. It must operate with the OpenRouter Decisions API. | `typesafe/jev-1.13` |
| `ai.explainer_model` | Model for the explanation. It must support structured output. | `deepseek/deepseek-v4.1-flash` |
| `ai.deny_provider_data_collection` | `true` uses only providers that do not collect the data. | `true` |
| `ai.base_url` | Address of the API. It must use HTTPS, except for a service on the same host. | `https://openrouter.ai/api/v1` |

The verdict of the rules has priority. AI can only change `clean` to
`suspicious`, and only with a confidence of 70 percent or more. It does not do
this for a sample with a trusted signature. The report shows both verdicts and
the rule `ai.verdict`.

A file can contain text that tries to change the opinion. Do not use the opinion
as the only reason to permit a file.

If OpenRouter does not answer in 60 seconds or refuses a request, the job
finishes without the opinion, and the report shows the reason.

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
| `ai_models` | AI models that get a part of each report. The list is empty when AI is off. |
| `dynamic_runs_enabled` | `true` when the service can start samples. If it is `false`, install the dynamic image or [isolate the CPUs](#isolate-the-cpus). |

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
| `firecracker is not installed` | Install Firecracker, or [use QEMU](#use-qemu). |
| `make new images` | The guest agent did not start. [Make the guest images](#make-the-guest-images) again. |
| `the state directory path is too long` | Use a shorter `server.state_dir`. |
| `another process uses the state directory` | Stop the other `zorva-analyzer run` process. Only one service can use a state directory. |
| `Read-only file system` for your own `server.state_dir` | The systemd unit permits write access only to `/var/lib/zorva-analyzer`. Enter `sudo systemctl edit zorva-analyzer`, and add the lines `[Service]` and `ReadWritePaths=/your/directory`. |
| `signatures.missing` in the report | Run `zorva-analyzer signatures update` and correct the error that it shows. |
| `the run did not finish in ... seconds` | Increase `sandbox.run_time_limit_secs`. |
| `isolate the VM CPU set or accept the risk` | Refer to [Isolate the CPUs](#isolate-the-cpus). |
| `the dynamic image is not usable` | Install the dynamic image, and make sure that its signature agrees with `images.public_key_file`. |
| `the VM stopped without a result` | Increase `sandbox.vm_memory_mib`. |
