# Deep scan analyzer guest images

This directory builds the static and the dynamic guest image for `zorva-analyzer`.

## Files

- `Containerfile.kernel` builds the Linux 6.18 LTS guest kernel with BTF,
  kprobes, uprobes, BPF events, vsock and overlay.
- `Containerfile.rootfs` builds the Fedora 45 minimal root file system with
  the static analysis tools and the guest agent.
- `Containerfile.dynamic` builds the Fedora 45 root file system in which the
  guest agent starts a sample. It has common programs of a Linux desktop, the
  user `sample` with `sudo`, and the tracers `bpftrace` and `strace`.
- `kernel-zorva.fragment` holds the Zorva kernel configuration additions.
- `requirements-unblob.txt` locks `unblob` and all its Python packages with
  SHA-256 values. The build accepts only these wheels.
- `versions.lock.json` records the kernel checksum, the Firecracker v1.19.0
  guest configuration URLs and checksums, the Fedora package list and the
  pinned external tool archives with their SHA-256 values.
- `build.sh` downloads and verifies the external archives, builds the images
  with rootless `podman`, writes the manifest and signs it when a key is
  given. The manifest `tools` map comes from the rootfs RPM database plus the
  pinned external tool versions.
- The repository does not ship a release public key. Set
  `images.public_key_file` to the Ed25519 public key of the image signer.
  Without it, `ImageStore::new` returns `NoReleasePublicKey` and no image is
  trusted.

## Requirements

- Rootless podman on Linux x86_64.
- Network access to `cdn.kernel.org`, GitHub and PyPI for the kernel,
  Firecracker configuration files and pinned external archives.
- A built static `zorva-analyzer-guest` binary, for example at
  `server/target/x86_64-unknown-linux-musl/release/zorva-analyzer-guest`.
- `python3`, `openssl`, `curl`, `tar` and `sha256sum` on the host.
- At least 6 GiB of free disk space for the kernel build.

## Build

```sh
cd server/deploy/analyzer-images
./build.sh --name static --output out --signing-key /path/to/image-signing-key.pem
./build.sh --name dynamic --output out --signing-key /path/to/image-signing-key.pem
```

The Firecracker guest configuration files come from Firecracker v1.19.0. The
host Firecracker and jailer must support the 6.18 guest; the analyzer status
reports the host version.

The signing key is an Ed25519 private key in PEM format. OpenSSL signs the
exact manifest bytes with `openssl pkeyutl -sign -rawin`. If there is no
signing key, `build.sh` writes an unsigned manifest. Use `--skip-sign` to
suppress the warning.

The two images can be in the same directory. The files of the dynamic image
start with `dynamic`, and its kernel is `dynamic-vmlinux`. The analyzer works
without the dynamic image, but then it does not start samples.

For the static image, the output directory contains:

- `vmlinux`: the stripped kernel with the `.BTF` section.
- `static-rootfs.ext4`: the Fedora 45 root file system.
- `static.manifest.json`: the image manifest with schema version 1.
- `static.manifest.json.sig`: 64 raw Ed25519 signature bytes, when signed.
- `zorva-analyzer-static-<version>.tar.gz`: the release archive. The archive
  holds the files above at its root.

## External tools

`versions.lock.json` pins these archives with version, URL and SHA-256:

| Tool | Version | Archive |
|------|---------|---------|
| capa | 10.0.0 | `capa-v10.0.0-linux.zip` |
| floss | 3.2.0 | `floss-v3.2.0-linux.zip` |
| unblob | 26.11.26 | `unblob-26.11.26-*.whl` |
| yara-x | 1.25.0 | `yara-x-v1.25.0-x86_64-unknown-linux-gnu.tar.gz` |

`build.sh` downloads each file, writes `checksums.txt`, and
`Containerfile.rootfs` checks it with `sha256sum -c` before it installs the
files. `pip` installs `unblob` from `requirements-unblob.txt`. The other three are
self-contained binaries. Fedora 45 packages are installed with `dnf`; the
build stage records their versions from the RPM database.

## Manifest

```json
{
  "schema_version": 1,
  "name": "static",
  "version": "2026-12-18",
  "kernel": "vmlinux",
  "kernel_sha256": "<64 lowercase hex>",
  "rootfs": "static-rootfs.ext4",
  "rootfs_sha256": "<64 lowercase hex>",
  "guest_agent_sha256": "<64 lowercase hex>",
  "tools": { "capa": "10.0.0", "file": "<RPM version>" }
}
```

`kernel` and `rootfs` must be plain file names without a path. The manifest
has no URL field. The analyzer accepts image bytes only from the local
`images.dir` setting or the fixed release URL built from
`images.release_tag`:

```text
https://github.com/OpenHATOS/zorva/releases/download/<tag>/zorva-analyzer-static-<tag>.tar.gz
```

The download follows redirects only to HTTPS hosts in the fixed allow list
(`github.com`, `objects.githubusercontent.com` and
`release-assets.githubusercontent.com`). The analyzer verifies the manifest
signature and every listed SHA-256 in a temporary directory before it moves
files into `images.dir`.

## Public key format

A public key file holds 32 raw Ed25519 public key bytes, or their standard
Base64 form with optional whitespace and comment lines. The verifier sets
verified manifest, signature, kernel and rootfs files to mode `0444`.

## Local verification check

Set `ZORVA_TEST_IMAGE_BUILD=1`, set `ZORVA_TEST_GUEST_AGENT_BIN` to the path of
the built guest agent binary, and run the ignored test
`static_image_build_script_builds_and_verifies` in `zorva-analyzer`. The check
needs podman and network access.
