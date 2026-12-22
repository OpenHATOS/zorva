---
title: Administrator guide overview
description: Information for persons who install Zorva and manage devices.
sidebar:
  order: 1
---

The agent applies local policy and provides endpoint protection on Fedora. Install
the server to enrol devices and view their status in the administrator console.

:::note[Windows builds]
The agent reads the Windows computer name from `COMPUTERNAME`.
It uses `zorva-device` if the name is absent or invalid.
Without a local policy or manager, the Windows agent runs four report-only checks.
Windows builds do not scan files or detect malware,
and they have no USB policy preview. See [Windows support status and limits](/zorva/reference/windows-support-matrix/).
An empty list of checks gives no evidence that the computer complies with policy.
:::

## Run the Windows development build as a service

This section describes a development build. For a pilot, install the MSI described in
[Install, repair and remove the Windows agent](/zorva/admin/windows-installer/).

1. Put `zorvad.exe` in an administrator-controlled folder such as `C:\Program Files\Zorva`.
2. Open Command Prompt as an administrator.
3. Go to the folder that contains `zorvad.exe`.
4. Run `zorvad.exe --install-service` to register the service.
5. Save your [local policy](#standalone-device-policy) in `%PROGRAMDATA%\Zorva\agent-policy.json`.
6. Run `sc.exe start ZorvaAgent`.
7. Run `sc.exe query ZorvaAgent` to check the service status.

To preview baseline assignments, see [Windows fleet](/zorva/admin/windows-fleet/).
To enrol a Windows computer with a manager, see [Enrol a Windows computer](/zorva/admin/windows-enrolment/).
To review a change to a Windows Firewall profile, see [Review a Windows Firewall change](/zorva/admin/windows-firewall/).

Windows starts the service at boot under the built-in `LocalService` account.
The agent uses Windows DPAPI to protect the device key and enrolment token for that account.
The service can load local policy without a server or a network connection.

The service keeps its state in this folder. It rejects `MDM_STATE_PATH` values outside `%PROGRAMDATA%\Zorva`.
The agent checks access to `%PROGRAMDATA%\Zorva`. Only SYSTEM, Administrators and LocalService need access.
If the folder contains a junction, symbolic link or unexpected access grant, inspect the folder before you retry.
If the agent cannot read the state or device key, it stops. Restore the affected file from a trusted backup.

To stop the service, run `sc.exe stop ZorvaAgent`.
To remove the service registration, run `zorvad.exe --uninstall-service`.
This also removes the sign-in status entry described below.
The data folder and device key stay on the computer.

## See the device status on Windows

The Windows service publishes status through a local, read-only named pipe
(`\\.\pipe\ZorvaAgentStatus`). The service rejects remote connections.
Local users cannot change policy through this pipe.

Run `zorva-cli status` to see the same information that appears at sign-in.
Add `--json` for structured output.
The `--install-service` command registers `ZorvaDeviceStatus` under
`HKLM\Software\Microsoft\Windows\CurrentVersion\Run`.

The status view includes these details.

- The manager host name, enrolment state and last sync time
- The policy source and names of the active settings
- The check results and IDs of failed checks
- The categories of data that the agent shares with the manager

The view shows the values of `patches.auto_apply` and `patches.offline_update`
when they have a known Boolean value. It hides other values and private keys.
Long lists show the number of omitted items.
An independent device has no manager and shares no data.

If the service stops, the CLI and sign-in view show that status.
An administrator can start the service with `sc.exe start ZorvaAgent`.
The pipe serves up to eight readers at a time. If a request times out, try again.

## Install release RPMs

Download the Fedora 45 x86-64 RPMs, `SOURCE_COMMIT`, and `SHA256SUMS` from
[GitHub Releases](https://github.com/OpenHATOS/zorva/releases/latest).
In the download directory, run `sha256sum -c SHA256SUMS`.
For version 0.1.0, install the agent with
`sudo dnf install ./zorva-agent-0.1.0-1.fc45.x86_64.rpm`.
Install the server with `sudo dnf install ./zorva-server-0.1.0-1.fc45.x86_64.rpm`.
Follow the server configuration steps below before you start it.

## Build and install the Fedora agent RPM

Build on Fedora with the project's Rust toolchain, `jq`, `rpm-build`,
and `systemd-rpm-macros`. Run these commands from the repository root.

```sh
cargo build --manifest-path client/Cargo.toml --release --locked \
  --target-dir target -p zorva-agent -p zorva-cli -p zorva
bash scripts/package-fedora-rpm.sh agent target/release target/rpm
```

Install the resulting `zorva-agent` RPM on a Fedora device with
`sudo dnf install /path/to/zorva-agent.rpm`. Start the agent with
`sudo systemctl enable --now zorvad`. Run `zorva-cli status` to check
that the agent responds. An upgrade from RPM release `0.1.0-1` keeps the
device identity, stored policy, and existing `mdm-serviced.service.d`
drop-ins. Use `zorvad.service` for new service settings. The same RPM adds
**Zorva** to the application menu on a Fedora desktop. Run `zorva` to
open the app from a terminal. The agent listens on `/run/zorva/zorva.sock`.
For the default socket configuration, tools can still connect through
`/run/mdm-serviced/ipc.sock`.

The packaged agent stores DNF query metadata and logs in
`/var/lib/zorva/dnf-query`. It reads the configured Fedora repositories
and installed RPM database for inventory and security update reports.

On Fedora with the targeted SELinux policy, you can install the matching
`zorva-agent-selinux` RPM to confine the agent. If you previously installed
the `mdm_serviced` module by hand, remove that copy before installing the
RPM so the packaged module takes effect. The package loads the module
and applies the file labels on installation and upgrade. Removing the
package removes its module and restores the default file labels.

The [Fedora 45 pre-release candidate](https://github.com/OpenHATOS/zorva/releases/tag/v0.1.0-fedora.1)
contains the tested agent and optional policy RPMs, along with the server RPM
and checksums. These RPMs are unsigned and come from an older commit; the
checksums detect corruption but do not authenticate the publisher. Use the
agent and policy RPMs from the same candidate together.

The packaged agent uses the `org.openhatos.zorva.*` Polkit action names.
Update custom Polkit rules for enrolment, sync, unenrolment, and check
actions to match the new prefix before upgrading. During a rolling
upgrade, rules can match both prefixes for the same action.

To remove the package, run `sudo dnf remove zorva-agent`. Removal stops the
service and retains device state in `/var/lib/zorva` and configuration in
`/etc/zorva`. On upgrade, the service
moves data from `/var/lib/mdm-service` before it opens its databases. The
legacy path remains an alias for existing configuration and quarantine files.
The agent imports an existing `state.json` into the local protection database
and uses the database for subsequent state updates.
If both directories contain data, the service reports a conflict in the
journal and stops before it opens either copy.

## Build and install the Fedora server RPM

Use the same build tools as for the agent, plus Node.js 24 and npm. Build the server from the
repository root.

```sh
cargo build --manifest-path server/Cargo.toml --release --locked \
  --target-dir target -p zorva-server -p zorva-relay
bash scripts/package-fedora-rpm.sh server target/release target/rpm
```

Install the resulting `zorva-server` RPM on the server with
`sudo dnf install /path/to/zorva-server.rpm`. Provision a PostgreSQL database
and a role that can run migrations for it. In the root-owned
`/etc/zorva/server.env` file, set the following values.

| Setting | Value |
| --- | --- |
| `DATABASE_URL` | Connection URL for the Zorva database |
| `MDM_CA_KEY` | Base64 seed for the device CA, generated with `openssl rand -base64 32` |
| `MDM_POLICY_SIGNING_KEY` | Signing key identifier, a colon, and a separate base64 seed generated with `openssl rand -base64 32` |
| `MDM_API_BIND` | Address and port on which the server accepts device connections. The default is `127.0.0.1:8080`. |

Set the environment file mode to `0600`. Keep the device CA and signing
seeds stable across restarts. Use a browser-trusted RSA server certificate.
Install its TLS certificate chain at
`/etc/zorva/tls-cert.pem` and its private key at `/etc/zorva/tls-key.pem`.
Keep the private key readable only by root. Systemd passes the credential
files to the API process.

The RPM installs `zorva-server` and `zorva-relay`. The old executable names
stay available for existing scripts. The RPM does not install or start
OpenObserve. See [RPM server installations](../telemetry/#rpm-server-installations)
for the telemetry settings.
Use `sudo systemctl enable --now mdm-api`
to start the server. Verify that
the HTTPS `/readyz` endpoint returns `ready`. Removing the RPM stops the
API and retains its configuration and PostgreSQL database.

## Run the server with Compose or Quadlet

Build the management server and telemetry store images from the repository root.

```sh
podman build -f server/Containerfile -t localhost/zorva-server:local .
podman build -f server/deploy/Containerfile.openobserve -t localhost/zorva-openobserve:v1.2.0 .
```

Both deployments keep PostgreSQL and OpenObserve on a private container network. The API
serves the console over the same HTTPS endpoint as device sync.

### Compose

Set these values in a file named `zorva-compose.env` with mode `0600`.

| Setting | Value |
| --- | --- |
| `POSTGRES_PASSWORD` | A password generated with `openssl rand -hex 32` |
| `MDM_CA_KEY` | A seed generated with `openssl rand -base64 32` |
| `MDM_POLICY_SIGNING_KEY` | A key identifier, a colon, and a separate seed generated with `openssl rand -base64 32` |
| `MDM_ESCROW_MASTER_KEY` | A separate key generated with `openssl rand -hex 32` |
| `ZORVA_TLS_DIR` | Absolute path to a dedicated directory with `tls-cert.pem` and `tls-key.pem` |
| `ZORVA_O2_PASSWORD` | A private password with uppercase and lowercase letters, a digit and a special character |
| `ZORVA_TELEMETRY_RETENTION_DAYS` | Telemetry retention in days. The default is 14. |
| `ZORVA_LISTEN_ADDR` | Host address reachable by enrolled devices. The default is `127.0.0.1`. |
| `ZORVA_HOST_PORT` | Host HTTPS port. The default is `8080`. |

Use a certificate chain trusted by the devices and the administrator's
browser. The API runs as container user `65532:65532`. Give that user access
to the TLS directory and keep the private key readable only by that user.
For rootless Podman, give the dedicated directory and its TLS files the
mapped owner with `podman unshare chown -R 65532:65532 /absolute/tls-directory`.

```sh
podman-compose --env-file zorva-compose.env -f server/deploy/compose/compose.yaml up -d
```

Open the HTTPS address in a browser. Verify that `/readyz` returns `ready`.
The named PostgreSQL volume retains device data across container restarts.

### Rootless Podman Quadlet

Copy the files from `server/deploy/quadlet/` to
`~/.config/containers/systemd/`. Create the following paths under
`~/.config/zorva/`.

- `postgres.env` with `POSTGRES_PASSWORD`.
- `server.env` with the three `MDM_*` keys from the Compose table and
  `DATABASE_URL=postgres://mdm:PASSWORD@postgres:5432/mdm`.
- `tls/` with the same TLS files and permissions as above.

Create `telemetry.env` as described in [Set up the telemetry store](../telemetry/).
Restrict all environment files to mode `0600`. For access from other
devices, set `PublishPort` in `zorva-server.container` to a reachable host
address. Then reload the user systemd units and start the server.

```sh
systemctl --user daemon-reload
systemctl --user start zorva-server.service
```

Keep the environment files and TLS credentials across upgrades. The
container stores its database in the `systemd-zorva-postgres` volume.

### Update a running server image

Build the image in the user Podman store, copy it into the root store that the
system Quadlet uses, retag, and restart:

```bash
podman build -f server/Containerfile -t localhost/zorva-server:new .
podman save -o /tmp/zorva-server.tar localhost/zorva-server:new
sudo podman load -i /tmp/zorva-server.tar
sudo podman tag localhost/zorva-server:local localhost/zorva-server:previous
sudo podman tag localhost/zorva-server:new localhost/zorva-server:local
sudo systemctl restart zorva-server
curl -fsSk https://127.0.0.1:8080/readyz
```

A root `podman build` can fail with `EAI_AGAIN` because the build network
cannot resolve `registry.npmjs.org`. Keep the previous tag to roll back. Check
that `sudo podman inspect systemd-zorva-server --format '{{.Image}}'` matches
the new image ID.

## Run the server on Kubernetes with Helm

Build the Zorva server image from `server/Containerfile` and push it to a
registry that your Kubernetes cluster can access. Use an existing PostgreSQL
database and create these Secrets in the release namespace.

- **`zorva-server-config`** holds `DATABASE_URL` and the three persistent keys
  described under Compose. Use a database connection string that the server
  pods can reach. Keep the keys across upgrades.
- **`zorva-tls`** is a Kubernetes TLS Secret with `tls.crt` and `tls.key`.
  Use a certificate for the management hostname that devices and browsers trust.
- **`zorva-telemetry`** holds `ZORVA_O2_PASSWORD`, a strong password for the
  private OpenObserve service. Use 8 to 128 characters with uppercase and
  lowercase letters, a number and a special character. Keep it across upgrades.

From the repository root, set `ZORVA_IMAGE` to your image reference and install
the chart into an existing namespace.

```sh
helm upgrade --install zorva server/deploy/helm/zorva \
  --namespace zorva --wait \
  --set-string image="$ZORVA_IMAGE" \
  --set-string serverSecret=zorva-server-config \
  --set-string tlsSecret=zorva-tls \
  --set-string telemetry.existingSecret=zorva-telemetry
```

The chart deploys OpenObserve with a private ClusterIP Service, a NetworkPolicy
and a 10 GiB persistent volume claim. The cluster network plugin must enforce
NetworkPolicy. Set `telemetry.enabled=false` to omit the telemetry store. Set
`telemetry.storage.size` and `telemetry.retentionDays` to change its storage
request and retention period. Retention must be at least 3 days. The PVC is
kept when the chart is removed. To increase its size, the storage class must
support volume expansion. Kubernetes does not support shrinking an existing
volume. Deleting the namespace can also delete the PVC. Keep the release name,
namespace and telemetry Secret for a reinstall, and back up OpenObserve data
separately from the server backup.

OpenObserve saves its root credentials on first startup. Changing the Secret
alone does not change the saved password. To rotate it, follow the
[OpenObserve password update procedure](https://openobserve.ai/docs/user-guide/account-administration/identity-and-access-management/update-password/),
update `ZORVA_O2_PASSWORD` in the Secret to match, and restart the server
Deployment. Check the telemetry status after the change.

The default Service is private. To accept connections from devices outside
the cluster, use TCP forwarding to the Service on port 443. On a cluster
with TCP load balancer support, set `service.type=LoadBalancer`. Keep TLS
termination at the Zorva server so it can verify device certificates. Use
the management HTTPS URL for both the console and device enrolment.

To deploy the relay, create a separate Secret with `ZORVA_RELAY_TICKET_KEY`
set to a random 32-byte Base64 key. Set `relay.enabled=true` and
`relay.ticketSecret` to the Secret name. Route the relay's HTTPS hostname
through a TLS proxy to the private relay Service on TCP port 3478. Configure
the agents with this HTTPS URL in `ZORVA_MESH_RELAY_URL`. After you replace
server Secrets, restart the server Deployment to load the new values.
If you change the relay ticket key, restart both Deployments.

## Open the administrator console

The Fedora server RPM and the server container image include the console. Open the same HTTPS URL that
you use for the API. To create the first Owner account, go to `/setup`.
Open **Where do I find my setup code?** for instructions to find the code in
the server startup log. Enter the code, your name, and your email address.
Zorva saves a sign-in key in your browser.
After the first administrator is created, all other setup codes are rejected.
Every administrator, including a Viewer, can sign out of their own session.
The authenticated sign-in key registration API also permits Viewers to register a key for their own account.
Successful sign-in key registration creates an administrator audit record. On
PostgreSQL, the key and record commit together. If the audit write fails, start
registration again to obtain a new challenge.
If the server cannot end the session, sign-out fails and can be retried.
If PostgreSQL cannot renew a session, the request fails instead of reporting an
extended session. Check the database connection and retry the request.
The server rejects a sign-in key registration if its credential ID is already registered.
On PostgreSQL, a failed account or sign-in key write leaves the setup code
available for retry until it expires.
For passkey and OIDC sign-ins, PostgreSQL stores the session and success audit
record together. If the audit write fails, sign-in fails and requires a new
challenge or OIDC sign-in attempt.
The Owner account, sign-in key, setup-code use, and success audit record commit
together. If the audit record cannot be stored, setup can be retried.

For future visits, select **Sign in with this browser**. Use the same browser
profile and HTTPS address. If you clear its site data, you lose the browser
key. If you already have a managed Ed25519 sign-in key, select
**Use an existing sign-in key** during setup.
On a device page, **Protection events** shows reports already received by
the server. **Refresh events** fetches the latest reports. **Security checks**
shows each reported check, its status, and available fix steps.

With PostgreSQL, browser sign-in challenges and OIDC login state are stored
in the database and expire. Each challenge or state can be used once. A
nonzero sign-in counter must advance; a zero counter does not erase an earlier
nonzero value. Database migration 29 adds the temporary authentication tables.
The OIDC authorization endpoint can include its own query parameters. The
server encodes the client ID and callback URL when it constructs the sign-in
URL. An invalid authorization endpoint produces a configuration error.
Complete the initial Owner setup before using OIDC. A new OIDC account starts
with the Viewer role; an Owner can change its role.
The server rejects a role change that would demote the last Owner.
With PostgreSQL, a role change and its success audit record commit together;
if the audit record cannot be stored, the role change fails.
OIDC sign-in requires HTTPS and a browser that accepts the short-lived secure
state cookie. The callback must return to the same browser that started sign-in.
Starting another OIDC sign-in in that browser replaces the pending state cookie.
After a successful browser callback, the server redirects to the console.
The provider must support PKCE with the `S256` challenge method. The verifier
is stored with the single-use login state, which expires after ten minutes.
Expired records are removed when the next sign-in starts.
Database migration 32 adds the verifier field; sign-ins started before the
upgrade must start again.
The provider's user-info response must succeed and include a non-empty email
with `email_verified: true`; otherwise sign-in fails. Configure the provider
to supply that claim before upgrading. Accounts are currently matched by email,
and the server does not validate an OIDC ID token or bind accounts to an issuer
and subject. Use a trusted provider and restrict its account provisioning.
The server does not follow redirects from the token or user-info endpoints.
Each request has a 10-second timeout, and each response is limited to 1 MiB.
Configure the final provider endpoint URLs directly.
Authorization, token, user-info, and callback URLs require HTTPS. HTTP is
accepted only for a literal loopback IP address in local tests. URLs with
embedded credentials or fragments are rejected.

For a source deployment, build the console with Node.js 24 and set
`ZORVA_CONSOLE_DIR` to the absolute path to the generated directory.

```sh
npm --prefix server/console ci
npm --prefix server/console run generate
```

The generated directory is `server/console/.output/public`. The API serves
the console and device enrollment on the same HTTPS origin.

## Back up and restore the server

On the Fedora server, install the PostgreSQL client tools for the database
version in use. Run the backup command with the server environment loaded,
including `DATABASE_URL` and `MDM_ESCROW_MASTER_KEY`. Set the master key to
32 bytes in hexadecimal, for example the output of `openssl rand -hex 32`.
Keep the same key across restarts and store a copy separately from the
encrypted backup.

When an administrator reveals an escrowed recovery key, the audit event records
the authenticated administrator's email and the supplied reason. The legacy
`actor` field in the reveal request is ignored for attribution.

```sh
zorva-server backup --output /secure/path/zorva.enc
```

To restore, first create an empty destination database owned by the restore
role. Set `DATABASE_URL` to the destination and load the original master key.
The SQL in a backup can replace objects in the destination database.

```sh
zorva-server restore --input /secure/path/zorva.enc
zorva-server restore --input /secure/path/zorva.enc --keys-output /secure/path/zorva-keys.json
```

The second command extracts server keys to a separate private file. Use
those values to configure the recovered server. Keep the TLS certificate,
its private key, and the rest of the server configuration in a separate
backup. Keep the recovered key file private.

The `zorva-server backup` command saves PostgreSQL and the server keys. It does
not include OpenObserve telemetry data. Use a different procedure for the
OpenObserve data volume.

## Verify a Fedora release candidate

On an x86-64 Fedora build host with QEMU, KVM, and the RPM build tools,
run `just fedora-release-candidate`. The test boots two Fedora guests
and installs, exercises, and removes both packages. It verifies private
HTTPS through the packaged relay with direct WireGuard UDP blocked.
On success it saves the tested RPMs, `SOURCE_COMMIT`, and `SHA256SUMS`
to `target/fedora-release-candidate`. The build and test inputs must match
the source commit. Verify a candidate before publication with
`bash scripts/verify-fedora-release-candidate.sh DIRECTORY EXPECTED_COMMIT`.

To include the optional SELinux policy RPM, install the Fedora
`selinux-policy-devel` build tools and run
`just fedora-enforcing-release-candidate`. This runs the VM suite with
the packaged agent domain enforcing. The output in
`target/fedora-enforcing-release-candidate` contains all three RPMs.
Add `--with-selinux` to the verification command for this package set.
Pass a new output directory as the recipe argument for another build.

To retest an existing pair of RPMs, run
`ZORVA_TEST_RELAY=1 ZORVA_TEST_RPM_DIR=/path/to/rpms just vm-mdm`.

To test an upgrade, set `ZORVA_TEST_PREVIOUS_AGENT_RPM` to the path of a
verified previous Fedora agent RPM. The test enrols the mesh peer with that
RPM, upgrades the agent, and checks its service settings and device identity.
The directory must contain
one agent RPM and one server RPM. The harness copies the inputs before
boot and installs those copies in the guests.

## Local protection in development builds

The agent exposes management and protection on one Unix socket. The systemd
unit sets `ZORVA_PROTECTION_DATA_DIR` to store the protection database and
quarantine files. The agent restricts access to that directory.

Device users can see the protection status. Only root can request file scans
or read detailed protection events on the shared socket.

### Watch download directories

Set `ZORVA_PROTECTION_WATCH_DIRS` in the agent's systemd drop-in to enable
automatic scanning and quarantine in existing download directories. Use
absolute paths separated by colons on Linux. For example,
`ZORVA_PROTECTION_WATCH_DIRS=/var/lib/zorva/downloads` watches one
directory. The watcher works without enrolment.

The agent needs read and write access to these directories. For paths
outside the service's writable directories, adjust the systemd sandbox
to allow access to each selected directory. The supplied unit hides home
directories with `ProtectHome=yes` and uses private `/tmp` and `/var/tmp`
directories. Host paths in those locations are not visible to the service by
default. The same restrictions apply to on-demand file scans. Restart the agent after changes and
run `sudo zorva-cli protect status --json` to see the configured watch paths.

### Manage local protection rules

Use `sudo zorva-cli protect rules list` to see the rules and their IDs.
Use `sudo zorva-cli protect rules block fqdn example.org` to block a domain.
Use `sudo zorva-cli protect rules allow fqdn example.org` to add an allowlist entry.
Use `sudo zorva-cli protect rules remove <id>` to remove a rule. The block and allow
commands accept `ip`, `fqdn`, `url`, or `sha256` as the indicator kind.
Add `--reason` to record why a rule exists or `--json` for structured output.

### Enforce local IP rules

Install `nftables` and set `ZORVA_PROTECTION_IP_FILTER=true` in the
agent's systemd drop-in. The agent enforces IP and CIDR block rules for
outbound connections in the agent’s `inet zorva` table. This table also holds
the mesh access rules when the mesh is active. The agent can apply these
rules before enrolment. Check `engine_health.nftables_active` in
`zorva-cli protect status --json` after restarting the agent.

The agent replaces its table when the rules change and removes it at
shutdown. Other nftables tables are preserved.

### Isolate a device locally

Enable `ZORVA_PROTECTION_IP_FILTER=true` first. Use
`sudo zorva-cli isolate` to isolate the device. Use
`sudo zorva-cli unisolate` to release isolation. Use a local console for these
operations because isolation can disconnect SSH. The desktop app and
`zorva-cli protect status` show when the host is isolated. The agent keeps loopback,
the mesh interface, and its current management IP and TCP port available.
The agent resolves the management hostname before isolation and uses those
addresses until release. HTTPS continues to verify the original hostname.
Release isolation before changing the management endpoint or if the server
has moved to new addresses.

### Isolate or release an enrolled device remotely

Use an administrator session to send `POST /api/v1/devices/{id}/commands`
with `{"kind":"isolate_host"}` to isolate a device, or
`{"kind":"release_isolation"}` to release it. Check the result with
`GET /api/v1/devices/{id}/commands`.
The list returns 404 if the device does not exist and an empty array if it
exists but has no commands.

The agent maintains a persistent mTLS Server-Sent Events connection to
`GET /api/v1/devices/{id}/commands/stream` for low-latency delivery, and also
receives pending commands during periodic HTTPS sync. Commands queued while a
device is offline stay persisted with their TTL and replay on reconnect unless
they expire first. After verifying the Ed25519 signature and TTL, the agent
acknowledges acceptance with `POST /api/v1/devices/{id}/commands/{cmd_id}/ack`
and reports the final outcome to
`POST /api/v1/devices/{id}/commands/{cmd_id}/result`. Each command record keeps
`delivered_at`, `accepted_at`, and `executed_at` audit timestamps. If the agent
cannot report a saved result and receives the command again, it retries the
report. A local root operator can also release isolation with the command above
if the management server is unreachable.

### Agent capabilities and command refusals

Each authenticated sync can include an `agent` object in the device status. It
reports the operating system edition, build, revision and architecture, the
observation time, the sync protocol revision, and two lists of capability
tokens: `report_capabilities` for checks and `enforcement_capabilities` for
remote actions. The server stores the latest object for each device. A sync
without the object removes the earlier claims, so a device that downgrades
loses them.

The server checks the capability before it queues a remote command. If the
device does not declare it, the server returns `422 Unprocessable Entity` and
does not queue the command. The rules are:

- A Windows device never receives remote enforcement. Lock, reboot, console
  lockdown, disk wipe and host isolation are Linux-only actions. A Windows
  device that claims them is still refused.
- A device that reports a protocol revision this server does not know gets no
  capabilities. Its commands are refused, even when it claims the tokens.
- A device that omits the `agent` object is a legacy peer. A legacy Windows
  peer can receive check re-evaluation only. Legacy Linux and other peers keep
  the remote actions that earlier releases allowed.
- The server checks queued commands again at each sync. If a device narrows
  or withdraws a claim, the queued command is not included in the sync
  response until the claim is restored.

The `agent` object is required to include `protocol_version` and
`observed_at`. A sync that omits either field, or that has a malformed label or
capability token, is rejected with `422` and the stored status is not changed.

The separate `/api/v1/devices/{id}/isolate` and `/isolate/release` endpoints
also require host isolation support. An administrator can still clear an
existing isolation setting after a device loses that capability. These endpoints
save a desired state in the device specification. The current agent does not
apply that field. A successful response from those endpoints does not mean the
device is isolated or released. Use the signed commands above for remote action.

The agent checks its own capabilities before it acts on a signed host isolation command. A
Windows agent refuses the command and returns a failed result. A Linux agent keeps the
enforcement that earlier releases allowed. The server records an enqueue refusal in the administrator
audit log as `remote_command_denied`. For an agent refusal, see the failed result in the device command list.

### Multi-tenant isolation

Single-organization self-hosted servers run inside a seeded `default` tenant
(`00000000-0000-0000-0000-000000000001`). Existing devices, packs, and
administrator accounts stay in that tenant after upgrade with their original
IDs intact.

When you host multiple organizations on one server:

- Create an organization with `POST /api/v1/tenants` and assign members with
  `POST /api/v1/tenants/{id}/members`.
- Switch an operator session with `POST /api/v1/tenants/select` (or pick the
  organization from the console top bar, which appears only when an operator
  belongs to more than one tenant).
- Devices enrolled through an enrollment code belong to the code's tenant. All
  device sync, mesh map, command, alert, and webhook traffic uses the tenant
  derived from the authenticated device identity.
- Cross-tenant API reads and mutations return RFC 9457 `403 Forbidden`, and
  PostgreSQL composite foreign keys reject cross-tenant links in storage.
- Local client enforcement remains unchanged when a device is offline.

### Operator roles and tamper-evident audit logs

Administrator API routes enforce a fail-closed role permission matrix:

| Role | Permitted actions |
| --- | --- |
| `read_only` | Read device inventory, check status, packs, groups, exceptions, mesh inventory, and compliance reports. |
| `triage_analyst` | `read_only` access plus protection events, tamper events, command history, deep-scan status, and log search. |
| `reverse_engineer` | `triage_analyst` access plus deep-scan sample submissions and analysis uploads. |
| `incident_responder` | `reverse_engineer` access plus host isolation changes and containment commands (`lock`, `isolate_host`, `release_isolation`, `rerun_checks`). |
| `global_admin` | Full tenant administration, destructive commands (`reboot`, `vt_lockdown`, `cryptographic_wipe`), recovery keys, policy management, user roles, enrollment codes, and audit verification. |

Existing accounts keep their access after upgrade: `owner` and `admin` map to
`global_admin`, and `viewer` keeps read-only triage access without write
permissions. Unmapped routes and unrecognized role names fail closed with RFC
9457 `403 Forbidden`.

The server seals administrator audit records per tenant in a contiguous
HMAC-SHA256 hash chain. Set `ZORVA_AUDIT_INTEGRITY_KEY` to provide a dedicated
audit HMAC secret (if unset, the server derives a separate domain-separated key
from `MDM_ESCROW_MASTER_KEY`). Call `GET /api/v1/admin/audit/verify` as a
`global_admin` or `owner` to verify the active tenant's audit chain and detect
modified, deleted, or reordered records.

### OIDC ID-token verification and account linking

When OIDC sign-in is enabled (`MDM_OIDC_CLIENT_ID`, `MDM_OIDC_CLIENT_SECRET`,
`MDM_OIDC_AUTH_URL`, `MDM_OIDC_TOKEN_URL`, `MDM_OIDC_USERINFO_URL`, and
`MDM_OIDC_REDIRECT_URI`), configure `MDM_OIDC_ISSUER` to match the provider's
exact `iss` claim and optionally set `MDM_OIDC_JWKS_URL` (otherwise the server
discovers `jwks_uri` from `{issuer}/.well-known/openid-configuration`).

On every callback, the server verifies the ID-token signature (`RS256`, `ES256`,
`ES384`, or `EdDSA` against the provider JWKS, refreshing on key rotation),
exact `iss`, `aud`, `azp`, `exp`, bounded `iat` (10-minute maximum age),
single-use `nonce`, and that the UserInfo `sub` matches the ID-token `sub`.

Existing administrator accounts are never auto-linked by email address. To link
an existing account across the `SameSite=Strict` admin session cookie boundary:

1. Start linking from an authenticated session with `POST /api/v1/auth/oidc/link/start`
   (with `X-CSRF-Token`) and complete the provider redirect.
2. The callback records a short-lived pending link without saving the binding or
   issuing a new session.
3. On the same-origin console session, inspect `GET /api/v1/auth/oidc/link/pending`,
   request a link-bound sign-in-key challenge with `POST /api/v1/auth/oidc/link/challenge`,
   and confirm with `POST /api/v1/auth/oidc/link/confirm` using the fresh sign-in-key
   assertion.
4. Manage linked identities with `GET` and `DELETE /api/v1/auth/oidc/identities`.
   Removing a binding requires at least one registered sign-in key so account
   recovery stays available.

Before upgrading a server that already has OIDC-only accounts without sign-in
keys, identify those accounts in PostgreSQL:

```sql
SELECT u.id, u.email, u.role
FROM admin_users u
LEFT JOIN admin_passkeys p ON p.user_id = u.id
WHERE p.credential_id IS NULL;
```

Ask each listed operator to register a sign-in key before upgrading, or after
upgrade have a `global_admin` or `owner` explicitly bind their verified
`(issuer, subject)` with `POST /api/v1/admin/users/{id}/oidc-identities`.

### Register a mesh node

To enable the agent’s mesh, set `ZORVA_MESH_ENDPOINT` in the systemd
service environment to the device’s reachable UDP address and port,
such as `192.0.2.20:51820`. Restart the service. On a successful HTTPS
sync, the agent registers its public key, verifies the signed map, and
configures `wg-mdm0`. The private key remains in the agent’s state directory.
Use `zorva-cli net status` to see the local mesh address, configured peers,
grant rules, and private management path status (`active`, `degraded`, or
`not configured`). Add `--json` for structured output. The status reports applied
configuration. Test a private service to verify its connectivity.

When the protection DNS filter is enabled, it answers `mesh.internal`
names from the applied mesh map at the same local DNS address. The
filter applies DNS block rules before it checks mesh records. With
systemd-resolved integration enabled, applications can use mesh names
through the system resolver. After a grant is revoked and the device
syncs, the filter stops publishing the names removed from its map.


The mesh registration API requires a client certificate from the enrolled
device. Use `POST /api/v1/mesh/register` to submit its WireGuard public
key, endpoints, and optional DNS label. Encode the 32-byte public key in
Base64. For each endpoint, specify an address or DNS name and a port.
Use CIDR notation for advertised subnets and subnet resources. The
server assigns overlay addresses and keeps them when the device registers again. Each mesh DNS label must be
unique. Administrators can list registered nodes with `GET /api/v1/mesh/nodes`.
The agent gives each local `ip`, `wg`, and `nft` command 15 seconds and
limits each captured output stream to 4 MiB. If a command exceeds its time
limit, the agent requests termination and reports an error in mesh status.
New address assignments can include an IPv4 address that ends in `.0`. These
are host addresses in the `100.64.0.0/10` overlay. Existing registered nodes
keep their assigned addresses.
Subnet route approval currently works only with in-memory storage; a server
using PostgreSQL returns 404 for the approval endpoint. A subnet resource
alone does not select a router in a device's network map, so subnet routing
is not yet supported end to end.

Name a private node in `/api/v1/mesh/resources` and grant access to it in
`/api/v1/mesh/grants`. The self-hosted server stores these settings in
PostgreSQL. An enrolled device can fetch its signed map from
`GET /api/v1/mesh/map/{id}`. When a required check fails, the next map
omits the peer and rules that depended on that check.
For grants that require a compliance state, the server recalculates that state
when it builds the map. Expired exceptions and persistent unavailable checks
can therefore change access without another device sync.
A mesh node can request a short-lived TLS certificate for its own
`mesh.internal` hostname. Supply the Base64 encoding of the 32-byte
Ed25519 service public key. Keep the service private key on the node.

```sh
sudo zorva-cli cert issue node.mesh.internal --public-key-b64 "$SERVICE_PUBLIC_KEY_B64" --json
```

The local agent authenticates the request with its enrolled device identity.
Use `zorva-cli cert status` to see the local device certificate serial and expiry.
The JSON output contains `cert_pem`, `ca_pem`, and `expires_at`. Without
`--json`, the command writes the service certificate in PEM format. Use
`--ttl-hours` to request a validity period from 1 to 168 hours. The default
is 24 hours. Administrators can list issued certificates with `GET /api/v1/mesh/certs`.

The destination node receives the peer and input rules for that grant.
It can reply to an allowed connection. A separate grant is required for
the destination to start a connection to the source.

### Collect a local triage archive

Run `sudo zorva-cli triage --output /secure/path/triage.tar.gz` to collect
a point-in-time archive. The command does not overwrite an existing file.
It includes process command lines, network sockets, kernel modules, persistence
entries, nftables rules, recent protection events, quarantine metadata, and
recent agent journal entries. It also includes a `SHA256SUMS` manifest.

The archive can contain sensitive device and user data. The command creates it
with access for the current user only. Store and share it through a secure
channel. The command does not upload the archive. If a system command cannot
collect data, `collection-errors.txt` identifies the missing information.

The command needs the running local agent and the `tar` command. Run it as root
to give it access to the agent, journal, and firewall data.
The standalone EEP compatibility build also supports
`sudo eep-cli triage --output /secure/path/triage.tar.gz`. It reads the
`eep-service` journal and uses the standalone EEP socket.

### View local protection events

Use `sudo zorva-cli protect events` to view recent events on the device. The
text output and the desktop notification for an event include its MITRE ATT&CK
technique IDs. Add `--format ocsf` to write newline-delimited OCSF JSON for a
SIEM or SOAR pipeline. Use
`--limit` to set the number of events and `--json` for structured output. Each
event also carries a `mitre_techniques` list, which older stored events and
older sync payloads default to empty. The JSON and OCSF forms otherwise keep
their existing fields. This command works before
enrolment and when the device is offline.

The OCSF output uses the `Detection Finding` (2004), `Network Activity`
(4001), `DNS Activity` (4003), `File System Activity` (1001), `Process
Activity` (1007), and `API Activity` (6003) classes. Each line has a
`severity_id` from 2 (low) to 5 (critical) and a millisecond `time`. The
standalone `sudo eep-cli events --format ocsf` command writes the same format.

Add `--output PATH` with `--format ocsf` to append the events to a file. The
command creates the file with mode `0600` and rotates it to `PATH.1` when it
reaches 8 MiB. It keeps one previous file.

### Inspect and restore quarantined files

Run `sudo zorva-cli protect quarantine list` to see quarantined files and their
IDs. Use `sudo zorva-cli protect quarantine restore ID` to return a file to its
original path. Add `--allowlist-hash` only after confirming the file is safe.
This option allows that exact file hash so the download watcher does not
quarantine it again. Both commands support `--json`.

### Block DNS bypass

With the protection firewall enabled, use `sudo zorva-cli protect dns-bypass enable`
to block direct DNS and known encrypted DNS resolvers. Use
`sudo zorva-cli protect dns-bypass disable` to turn off that restriction.
The command changes the running agent. The agent uses its configuration
again after a restart.

With the protection firewall and local DNS filter enabled, set
`ZORVA_PROTECTION_BLOCK_DNS_BYPASS=true` in the systemd service
environment and restart the agent. The firewall rejects direct DNS and
DNS over TLS from non-root processes. It also blocks connections to
known DNS-over-HTTPS endpoints. Applications can still use the local
resolver.

A root process can change the setting for the current service run
with `POST /v1/protect/network/dns-bypass` and a JSON `enabled` value
on the agent’s Unix socket.

### Per-process network attribution and per-application egress rules

Set `ZORVA_PROTECTION_NETWORK_ATTRIBUTION=true` (or
`EEP_ENABLE_NETWORK_ATTRIBUTION=true` for the standalone service) and restart
the agent to enable local socket-to-process attribution. Status exposes the
active and degraded state to the device user without collecting packet payloads
or message content.

When a local process sends a direct UDP query to the DNS filter on loopback,
the collector verifies socket ownership through `/proc/net/{tcp,tcp6,udp,udp6}`,
`/proc/<pid>/fd`, and `/proc/<pid>/stat` start time (preventing PID-reuse
misattribution) and attaches the initiating PID, UID, and executable path to
blocked DNS events. If a query arrives via a local forwarder such as
`systemd-resolved`, if a socket is shared across multiple processes, or if
kernel evidence is incomplete, the event leaves process attribution unknown
instead of guessing. Collector errors mark status degraded.

Administrators can add local per-application rules that work offline without a
management server:

```sh
sudo zorva-cli protect rules block executable /usr/bin/curl --reason "Block curl egress"
sudo zorva-cli protect rules allow executable /usr/bin/curl --reason "Override allow"
```

Use `POST /api/v1/rules/preview` (requires `ManagePolicy` authorization) to
preview a rule's scope and matching active processes before applying it. Run
`scripts/test-fedora45-network-attribution-vm.sh` against a local Fedora 45 VM
image to verify attributed block events end to end.

### Enable local process monitoring

Set `ZORVA_PROTECTION_PROCESS_MONITOR=true` in the agent’s systemd service
environment. Mount Linux tracefs at `/sys/kernel/tracing`, and add
`ReadWritePaths=/sys/kernel/tracing` to the service drop-in before restarting.

The monitor uses kernel execution events to identify suspicious process
chains. Root can read recent events and tracked processes through
`/v1/protect/events` and `/v1/protect/processes` on the agent’s Unix socket.
The engine health status marks the process monitor inactive if its trace reader stops.
The monitor attempts to disable its tracepoints when setup fails or the reader stops.
During shutdown, the service waits up to two seconds for the reader and logs a
warning if it has not stopped.
When protection event sync is enabled, the management server receives the
suspicious process alert. Process arguments and lineage stay local.
Executable digests are collected from the running process when available. The
monitor leaves the digest unknown if it cannot inspect the executable, if it
exceeds 32 MiB, or if the monitor detects a change during the read.
If a tracked parent exits and its process ID is reused or evicted from the
cache, the monitor stops the lineage at that point and marks it incomplete.

When the monitor inspects an execution, it reports an executable with no
remaining filesystem links as a high-severity observation. This depends on
access to `/proc/<pid>/exe` while the process is present. The monitor does not
periodically recheck running executables, so deleting a file after its execution
event can go undetected. An unlinked executable is not proof of malicious
activity. The process record includes `executable_unlinked` when known.
The monitor also reports executions with a `memfd:` or `/memfd:` executable
path as critical unless it can confirm the executable still has filesystem links.
This path-based signal is not proof that an execution is malicious.
The monitor also enables kernel syscall tracepoints for `memfd_create`,
`execveat`, `ptrace`, and `process_vm_writev` when the running kernel exposes
them in `tracefs`. Correlated `memfd_create` followed by `execveat`
(`AT_EMPTY_PATH` or open file descriptor) raises a critical
`fileless_memfd_execveat` alert with parent process lineage. Unauthorized
cross-process `ptrace` attachment or memory writes (`PTRACE_ATTACH`,
`PTRACE_SEIZE`, `PTRACE_POKETEXT`, `PTRACE_POKEDATA`, `PTRACE_SETREGS`,
`PTRACE_SETREGSET`) and `process_vm_writev` calls raise high or critical
injection alerts (`ptrace_process_injection` and
`process_vm_writev_injection`). Standard Linux debuggers (`gdb`, `gdbserver`,
`lldb`, `lldb-server`, `strace`, `ltrace`, `valgrind`, `perf`, `rr`, `delve`,
`dlv`, `rust-gdb`, `systemd-coredump`) are allowlisted by default so debugging
does not cause false alerts. Add extra debugger or JIT runtime names or
absolute paths with `ZORVA_PROTECTION_INJECTION_ALLOWLIST` (comma-separated, or
`EEP_INJECTION_ALLOWLIST` for the standalone service). If a kernel build does
not expose one of the syscall tracepoints, the monitor logs a warning and keeps
scheduler tracepoint coverage active. Run
`scripts/test-fedora45-fileless-vm.sh` against a local Fedora 45 VM image to
verify `memfd_create` + `execveat` alerting and debugger allowlisting end to
end.

### Enable Btrfs rollback

Set `ZORVA_PROTECTION_SNAPSHOT_SOURCE` to the absolute path of the
subvolume to protect. Set `ZORVA_PROTECTION_SNAPSHOT_DIRECTORY` to an
absolute directory on the same Btrfs filesystem, outside that subvolume.
Install `btrfs-progs` and restart the agent. If either path is outside
the agent’s writable state directory, add the necessary systemd path
access before restarting.

If you use Zorva's optional SELinux policy module, apply its file label to
the Fedora Btrfs helper with `sudo restorecon -v /usr/bin/btrfs`.

Create a snapshot with `sudo zorva-cli protect rollback create --reason "Before updates"`.
Use `sudo zorva-cli protect rollback list` to find the snapshot ID.
Restore a file with `sudo zorva-cli protect rollback restore SNAPSHOT_ID /absolute/path/to/file`.
Use a file path within the source subvolume. The restore replaces the file at
that path. These commands also work on standalone devices.

### Configure relay ticket authentication

The Fedora `zorva-server` RPM includes the optional `mdm-relay.service`.
Set `ZORVA_RELAY_TICKET_KEY` to the same 32-byte Base64 secret in the
management API’s `/etc/zorva/server.env` and the relay’s
`/etc/zorva/relay.env`. Set both files to mode `0600`. Restart
`mdm-api`, then run `sudo systemctl enable --now mdm-relay`.
The relay listens on `127.0.0.1:3478` by default. Use a TLS reverse proxy for remote relay
clients. Enrolled devices can request a short-lived ticket for their
registered WireGuard key with `POST /api/v1/mesh/relay-ticket/{id}`.
The relay checks the ticket on registration, send, and receive.

For peers that cannot exchange UDP directly, set
`ZORVA_MESH_RELAY_URL` to the relay’s HTTPS base URL on both devices,
then restart the agents. This setting routes their mesh traffic
through the relay. The agents renew their own tickets through the
management API. The relay forwards WireGuard ciphertext, and traffic
still follows the signed mesh grants.

### Enable automatic isolation with ransomware canaries

Set `ZORVA_PROTECTION_CANARY_DIRS` to existing, writable directories that
the service can access. Use absolute paths separated by colons on Linux.
The agent places hidden decoy files there and watches for changes. It
requests host isolation if a decoy changes or the guard detects a burst
of suspicious file activity. This requires `ZORVA_PROTECTION_IP_FILTER=true`.

The protection status shows when the guard is active and when the device
is isolated. A local root operator can release isolation with the command
above. On enrolled devices, automatic isolation uses the same management
address exception as manual isolation. If the management name cannot
resolve, the agent can use the last address from a successful authenticated
HTTPS sync with the same server. This address survives an agent restart.
If neither DNS nor a saved address is available, the agent records the
detection and logs the isolation error.

### Filter DNS queries

Set `ZORVA_PROTECTION_DNS_UPSTREAM` to the address and UDP port of your
resolver, for example `192.0.2.53:53`. Restart the agent. It listens on
`127.0.0.55:53`, forwards permitted queries to that resolver, and returns
`NXDOMAIN` for names matched by local rules or threat feeds. This works
without enrolment. Check `engine_health.dns_filter_active` in
`zorva-cli protect status --json`.

Configure applications to send their DNS queries to `127.0.0.55`, or set
`ZORVA_PROTECTION_MANAGE_RESOLVED=true` on a packaged Fedora agent. This
option routes default systemd-resolved queries through the filter. The
agent reloads systemd-resolved when it starts and removes its runtime
settings when it stops. If the first resolver restart fails during shutdown,
the packaged service queues another restart after the agent stops. Check the
system journal and resolver status if DNS does not recover. Existing link-specific routing domains still
apply. Use an upstream resolver that sends neither direct nor indirect
queries back to the Zorva filter.

### Enable execution blocking and startup configuration auditing

Set `ZORVA_PROTECTION_EXEC_TIMEOUT_MS=2000` to enable the Linux execution
guard in the configured download directories. The guard blocks files
that match a blocking rule. It allows execution if a scan times out or
fails. The timeout includes waiting for threat rules and a scan worker.
It needs a Linux kernel with fanotify permission events and the
permission to use them.

Set `ZORVA_PROTECTION_AUDIT_ONLY=true` to record blocked verdicts without
denying execution. This is the audit mode for a trial: the agent writes the
same `execution_blocked` event with an `audit` marker and permits the run.
The event summary distinguishes an audit observation from a confirmed block.
If the guard cannot send a response to the kernel, the summary says the outcome
is unconfirmed. A policy block does not by itself mean a file is malicious.
New execution-policy events include an `execution_outcome` value: `blocked`,
`audited` or `unconfirmed`. Older events may omit it. In the OCSF export, a
confirmed block uses the security-control action `Denied` and disposition
`Blocked`. Audit observations use action `Observed`. An unconfirmed or absent
outcome does not claim an action or disposition. Finding `status_id` is not
used for the control outcome. Update consumers that used `status_id` to detect
execution blocks.

For a blocked or audited execution, the local event records up to 64 observed
ancestors in root-first order. `process.lineage_complete` is `true` when the
walk reached a process with no parent and `false` when a parent was unavailable,
a cycle was detected, or the limit was reached. It may be absent from older
events and events from other monitors. The text event list marks incomplete or
unknown lineage. Ancestor command lines are not collected;
the triggering process command line is limited to 4 KiB. Process details remain
on the device and are removed from synchronized events.

Set `ZORVA_PROTECTION_ALLOWLIST_REQUIRED=true` with
`ZORVA_PROTECTION_EXEC_TIMEOUT_MS` to allow execution in the watched
directories only when the file SHA-256 is allowlisted. Add such a rule with
`sudo zorva-cli protect rules allow sha256 <digest>`. A clean file without a
rule is blocked and reported with the `Fanotify.Allowlist` rule name. The
agent reads the watch list from `ZORVA_PROTECTION_WATCH_DIRS`. The packaged
unit sets `PrivateTmp=yes`, so `/tmp` inside the agent is a private directory
and does not contain the files that users drop in the system `/tmp`. To cover
dropped binaries, watch a shared directory. To watch a user's `Downloads`
directory, adjust the unit's `ProtectHome=yes` setting and grant the access
described in [Watch download directories](#watch-download-directories). To
watch the system `/tmp`, add a unit drop-in with `PrivateTmp=no`. Confirm the
agent can see each selected directory after a restart. The standalone protection service uses
`EEP_FANOTIFY_ALLOWLIST_REQUIRED` and `EEP_WATCH_DIRS` instead.

The standalone service can set `EEP_FANOTIFY_FAIL_CLOSED=true` to deny an
execution request when it cannot inspect the file or a scan fails or times
out. If the guard cannot resolve the event path, it records `<unresolved>` as
the target. Audit mode still permits the request and records the verdict.

An active fanotify status means the guard started; it does not prove that
every configured directory and subdirectory is covered. The guard skips
inaccessible paths and paths that traverse symbolic links. Check the agent
journal with `sudo journalctl -u zorvad` for skipped watch directories or
subdirectories, and correct the sandbox or filesystem permissions.
The local status reports a degraded execution guard when it detects a coverage
gap. A restart resets the warning and checks the configured directories again.
No reported gap is not a guarantee of complete coverage. Older agents report
coverage as unknown.

The guard watches each configured directory and its subdirectories.
After a directory is created or moved into a watched tree, the guard
starts blocking executions there when it receives the directory change
notification. An execution before that notification can go unchecked.

Set `ZORVA_PROTECTION_PERSISTENCE_INTERVAL_SECS=60` to audit changes to
startup and scheduled configuration. The first successful scan records the
baseline. Reports from later scans describe added or modified configuration
files. The packaged unit hides home directories with `ProtectHome=yes`, so
the auditor checks system-wide files with the default unit.

Both features work before enrolment. Restart the agent after configuration
and use `zorva-cli protect status --json` to check which engines are active.
Read local event details as root through `GET /v1/protect/events` on the
agent socket. When reporting is enabled, the server receives the affected
path and a general description of a startup configuration change. The
audited file content stays on the device.

Run `zorva-cli protect sigma` to list the bundled Sigma behavioural rules and
their MITRE ATT&CK techniques. The evaluator supports equality, `contains`,
`startswith` and `endswith` selection modifiers and conditions that combine
selections with `and`, `or` and parentheses. Rules can match the
`execution_outcome` field when an event includes it. The bundled blocked
execution rule matches only a confirmed `blocked` outcome; audit events and
older events without an outcome do not match that rule.

Use `sudo zorva-cli protect processes --limit 25` to list recently observed
processes and their parent IDs. Add `--json` for machine-readable output.

Use `sudo zorva-cli protect persistence` to list the startup and scheduled
configuration entries that the auditor has recorded. Add `--json` to
include the time the auditor recorded each entry.

### File integrity monitoring

Set `ZORVA_PROTECTION_FIM_PATHS` to a comma-separated list of absolute
directories or files. The existing colon separator also works. Paths in this
setting cannot contain commas or colons. The agent records file SHA-256 and the
mode, owner and group of files and directories in its SQLite store. It rescans
every `ZORVA_PROTECTION_FIM_INTERVAL_SECS`
seconds (default 60, minimum 1) and also scans after relevant file-system
notifications.
If the watcher reports lost notifications, the agent rebuilds its watches and
scans the configured paths again. Periodic scans continue if watching fails.
When a scan detects a difference from the previous baseline,
it reports an `integrity_changed` event with rule name `fim`; the summary names
the change as `Added`, `Modified` or
`Removed`, and a mode, owner or group change without a hash change is marked as
a permission change. Events for a current hashed file include its SHA-256 in
`file_sha256`; removed files, directories, and files above the hash limit do
not have a current digest. Files larger than 8 MiB are recorded without a digest, and
symbolic links are skipped. If a configured path has a symbolic link in a
parent directory, the agent does not watch that path, and the scan fails and
keeps the previous baseline. Use a path without symbolic links and check the
agent log for the error. On Linux, scans use open file descriptors and require
`/proc/self/fd` to be available. Paths containing non-UTF-8 bytes appear in event
targets as `nonutf8-hex:` followed by the hex-encoded absolute path bytes.
Existing such files appear as added on the first scan after this upgrade.

Package installations and updates can change monitored files. When a local RPM
evidence producer writes signed-off per-file before-and-after records into the
restricted `<data_dir>/fim-rpm-evidence` spool for a completed transaction, the
monitor matches each changed file against exact path, action, digest, mode, and
ownership evidence. Matched changes are recorded as low-severity
`fim.rpm_evidence` audit events and stored in the local `fim_accepted_changes`
table, and each evidence record is consumed once in the same SQLite transaction
as the baseline update. The monitor never suppresses alerts for the whole device
or for an entire transaction: files without matching evidence, changes from
failed or incomplete transactions, and changes when the evidence spool is
unavailable still raise high-severity `fim` alerts. After it records the events,
the agent replaces the baseline with the new snapshot; it does not wait for
approval. The monitor compares snapshots, so a change that is reversed before a
scan can be missed. It is not a complete record of every file operation.

The standalone service uses `EEP_FIM_PATHS` and
`EEP_FIM_INTERVAL_SECS`.

For files above the hash limit, the agent also records size and modification
and change timestamps. It reports changes to those values as unverified; they
do not prove that file content changed, and unchanged metadata does not prove
that content is intact. Existing baselines acquire these values on the next
successful scan without a one-time change alert.

Alerts identify content changes and changes to mode, user ID, or group ID.
If a file crosses the hash size limit, the alert reports that its digest
availability changed without claiming that its content changed.

If the agent detects a file change during capture, it discards that scan and
retries later. File reads are bounded to the 8 MiB hash limit plus one byte.

An empty monitored directory is recorded with its permissions. A missing root
is recorded as an empty baseline. If a root is removed, the next scan reports
its monitored entries as removed. A later scan reports entries created under
that root as added. After upgrading from a file-only baseline, the first scan
reports the directories as added. The scan includes files up to four levels
below each root and directories up to three levels below it.

On Linux, file notifications trigger scans between scheduled intervals. The
agent coalesces notifications to limit scan frequency. If a watch cannot be
established, scheduled scans continue and the agent logs a warning. If a watch
reports an error, the agent logs it and attempts to establish the watch again.
The monitor compares snapshots, so a change that is reversed before a scan may
not produce an event.
The agent stores each scan's alerts and its new baseline together. If storage
fails, the agent retains the previous baseline and retries on a later scan.

### USB device monitoring

Set `ZORVA_PROTECTION_USB_MODE` to `off`, `audit`, `allowlist` or `read_only` and
`ZORVA_PROTECTION_USB_ALLOWLIST` to the permitted `VID:PID` values, separated by
commas. When reporting is enabled, Linux USB hotplug notifications prompt the
agent to scan `/sys/bus/usb/devices`. The agent also polls that directory every
`ZORVA_PROTECTION_USB_INTERVAL_SECS` seconds (default 5), including when the
hotplug subscription is unavailable. It writes a
`usb_device_attached` event for each new device with its serial, device class
and decision (`observe`, `allow`, `block`, `read_only` or `unknown`). Event text
escapes special and non-ASCII characters in device serials. Events identify the
USB port and report interface classes. Devices with the same `VID:PID` on
different ports are reported separately. The agent reports a reconnection when
it observes the device absent during an earlier scan; a disconnect and reconnect
between scans can be missed. The read-only decision includes mass storage
identified by an interface class. In read-only mode, when no observed class
identifies mass storage, the decision is `unknown` if the device class is missing
or invalid, or if not every interface in the active configuration has a readable
and valid class. An empty interface-class list is also `unknown`. The event records
whether interface class information is complete. The agent records another event if device or
interface class information changes after the first scan. The standalone
service uses `EEP_USB_MODE`, `EEP_USB_ALLOWLIST` and `EEP_USB_INTERVAL_SECS`.

These USB decisions are recorded, not enforced: nothing is ejected, unmounted
or remounted read-only. Use the events to review devices and to build an
allowlist before you rely on the policy.

The separate `usb.mass_storage_blocked` check reports an inactive USBGuard
service as a failure. For the `block-mass-storage` preset, it checks the active
USBGuard insertion policy and currently allowed devices. It recognizes a
limited set of unconditional blocking rules; other policies or unrecognized
device output produce an error rather than a pass. Device output may include
USBGuard's optional connection-type field. The result is a point-in-time
observation. The check does not change USBGuard configuration automatically.
An administrator must review the active policy and connected devices. Existing
USBGuard configuration and service state remain in place. [USBGuard evaluates rules in
order](https://usbguard.github.io/documentation/rule-language), so a rule's
presence in a file does not by itself prove that storage is blocked.

To preview proposed reporting decisions for connected USB devices, run as root:

```sh
sudo zorva-cli protect usb --mode allowlist --allow 1234:5678 --preview
```

The Zorva agent requires permission both to change USB policy and to read
protection events, because the preview can include device serials. Non-root
users may be prompted to authenticate for each permission. The preview does not
save a policy or enforce device access. Its snapshot ID
identifies the observed proposal and device data; it is not an authorization
token or a guarantee that connected devices remain unchanged. Add `--json`
for structured output. The standalone `eep-cli usb` command also accepts
`--preview`. In the Zorva desktop or `eep-gui`, enter the proposed mode and
allowlist and select **Preview USB reporting policy**. The preview reflects a
point-in-time device scan and does not save the form.
If a detected USB device has an unreadable or invalid vendor or product ID,
the preview returns an error. Retry after the device has settled.
The monitor retains its previous device snapshot and retries a failed scan.

To change the local reporting policy without restarting, run as root:

```sh
sudo zorva-cli protect usb --mode allowlist --allow 1234:5678 --allow abcd:0001
```

Repeat `--allow` for each permitted `VID:PID`. Omitting it clears the list.
Use `--mode off` to stop USB reporting.
The agent validates and saves the policy locally, then reevaluates connected
devices. The saved policy takes precedence over the service environment on
later starts. Without `--enforce`, the command changes reporting decisions only
and does not enforce access to USB devices. Existing saved report-only policies
stay report-only after an upgrade.

To opt in to local USBGuard allowlist enforcement on Fedora, first preview the
proposed policy with `--enforce` to inspect any connected devices that would be
blocked and to obtain the snapshot digest:

```sh
sudo zorva-cli protect usb --mode allowlist --allow 1234:5678 --enforce --preview
```

Then confirm enforcement with the returned snapshot digest and declare a local
recovery method (such as `ssh`, `serial`, or `local-console`) when connected
devices would be blocked:

```sh
sudo zorva-cli protect usb --mode allowlist --allow 1234:5678 --enforce \
  --confirm-snapshot <SNAPSHOT_ID> --recovery ssh
```

Zorva verifies the live device snapshot again before applying rules, records an
ownership intent journal before writing `/etc/usbguard/rules.conf`, reloads
`usbguard.service`, and verifies live `usbguard list-rules` output before
reporting `USB enforcement: active`. If USBGuard is unavailable, status reports
`degraded`. If non-Zorva USBGuard rules already exist or another administrator
modifies the rules externally, Zorva reports `conflict` and leaves those rules
untouched. To restore Zorva's recorded prior USBGuard state safely without
removing foreign rules, run:

```sh
sudo zorva-cli protect usb --recover
```

For the standalone protection service, use the equivalent `eep-cli usb`
command with the same options, or use the USB policy controls in `eep-gui`.

To opt in to verified read-only write protection for removable USB mass-storage
block devices on Fedora, preview and then confirm `read_only` mode with
`--enforce`:

```sh
sudo zorva-cli protect usb --mode read_only --enforce --preview
sudo zorva-cli protect usb --mode read_only --enforce \
  --confirm-snapshot <SNAPSHOT_ID> --recovery ssh
```

Because USBGuard has no read-only target, Zorva writes a Zorva-owned pre-mount
`udev` rule at `/etc/udev/rules.d/75-zorva-usb-readonly.rules` (ordered before
`80-udisks2.rules`), runs `blockdev --setro` on attached USB whole disks and
partitions, and verifies kernel `ro=1` status plus `/proc/self/mounts`.
Supported paths are standard USB mass-storage class (`08`) kernel block devices
and their partitions. Unsupported paths, including MTP/PTP imaging devices
(class `06`), unclassified USB interfaces, SCSI generic pass-through (`sg*`)
nodes, and devices already mounted read-write, are never reported as protected;
status reports `degraded` with the uncovered path. Running
`sudo zorva-cli protect usb --recover` removes only the Zorva-owned udev rule
whose digest matches Zorva's journal and leaves administrator rules untouched.
To run the bounded Fedora 45 QEMU virtual USB mass-storage write-verification
test, use `scripts/test-fedora45-usb-readonly-vm.sh` with a local Fedora 45
guest image.

## Apply a signed threat feed

Set `ZORVA_PROTECTION_FEED_PUBLIC_KEY` in the agent's systemd service drop-in
to the 64-character hexadecimal Ed25519 public key of your feed signer.
Restart `zorvad` to load the key.

Apply the signed bundle on the device:

```sh
sudo zorva-cli protect feeds apply signed-feed.json
```

Use `sudo zorva-cli protect feeds update` to refresh the configured local threat
indicators. Add `--json` to either command to see the indicator counts.

The bundle file contains `payload`, the feed JSON as a string, and `signature`,
the hexadecimal Ed25519 signature of the exact UTF-8 payload bytes. The
agent verifies the signature before applying the feed and checks it again
when loading the saved feed after a restart.

## Set endpoint protection policy

Add a `protection` object to the local policy file or the device spec
sent to `PUT /api/v1/devices/{id}/spec`. For example:

```json
{
  "protection": {
    "dns_bypass": true,
    "report_events": false
  }
}
```

Keep the rest of the device spec when you update it. The agent applies
these settings from local policy before enrolment and from signed policy
after enrolment. It retains its last verified policy while offline.

- `dns_bypass` sets DNS bypass protection when the unified IP filter is
  enabled. When policy sets this value, local CLI requests to change it
  return an error. Omit the setting to restore local control.
- `report_events: false` pauses protection event uploads. The agent keeps
  recording events locally. Set it to `true` or omit it to allow uploads
  when `ZORVA_SYNC_PROTECTION_EVENTS=true` is configured on the device.

## Standalone device policy

The device spec accepts an optional `telemetry` section. Signed policy can
enable host metrics on an enrolled Linux device. Log collection and telemetry
views are still under development. Leave the section absent until the complete
service is available. Invalid settings are rejected when policy is saved.

The Linux agent limits its compressed queue to 64 MiB by default. It stores
the queue under `telemetry/spool/` in the agent state directory. Set
`ZORVA_TELEMETRY_SPOOL_MAX_BYTES` to a positive number of bytes to change the
limit. When the queue is full, the agent removes the oldest batches and counts
their records as dropped. Batches and retry deadlines survive a restart.

The server can check a private OpenObserve store when `ZORVA_O2_URL`,
`ZORVA_O2_USER` and `ZORVA_O2_PASSWORD` are set. Keep these credentials
private. If `ZORVA_O2_URL` is absent, the store is not configured. The
authenticated `GET /api/v1/telemetry/status` endpoint reports whether the
store is configured and reachable, and the configured retention period from
`ZORVA_TELEMETRY_RETENTION_DAYS` (14 days by default). Store availability does
not affect server readiness. The server accepts telemetry from authenticated
devices only when the effective policy enables the signal.

Save the device spec as JSON. Use the default path for your system.

- On Fedora, use `/etc/zorva/agent-policy.json`.
- On Windows, use `%PROGRAMDATA%\Zorva\agent-policy.json`.
  If `PROGRAMDATA` is absent or empty, the agent uses `C:\ProgramData\Zorva\agent-policy.json`.
  The folder gives access only to SYSTEM, Administrators and the agent service account.
  Users do not read the policy file. They see the applied policy through the local status interface.

If you keep the policy elsewhere, set `ZORVA_LOCAL_POLICY_PATH` to its path.
Without this override, the agent starts without local policy if the default file is absent.

On Fedora, the packaged service reads optional settings from `/etc/zorva/agent.env`.
Give only root access to these files on Fedora.
Restart `zorvad` to load the policy.

For example, this policy adds a report-only check for security updates.

```json
{
  "checks": [
    {"check_id": "updates.security_pending", "mode": "report"}
  ]
}
```

Run `zorva-cli status --json` to see the policy in `device.spec`.

Use `zorva-cli checks list --json` to see the enforcement state of each check.
The device compliance flag follows the state derived from check results.
Policy drift and inventory do not change that flag unless a check reports them.
If there are no active checks, the evaluated device state is compliant.
Before the first evaluation, the state is stale.
The packaged agent keeps its last check results in SQLite and can show them
after an offline restart when the check configuration still matches.
The agent reports results to the server after a fresh evaluation. The agent
suspends automatic remediation for a check after three consecutive failures
under the same settings. A confirmed policy with the same settings keeps
that check suspended. A change to effective check parameters starts a new
preview when the policy requires confirmation. Opt-in remediation requires
opt-in for the current settings.

On a managed device, assign a built-in pack through
`PUT /api/v1/devices/{id}/assignment` with an administrator session.
Use `essentials`, `recommended`, or `strict` as the `pack_id`. The console
shows the device's current maintenance window. Clear that field and save the
assignment to remove the window from the device policy on its next sync. The
assignment form loads the current pack and overrides before it enables saving.
When editing the same pack, it preserves parameter and severity overrides that
are not shown in the form. The `default` mode uses the value in the Pack Default
column. Changing packs starts with the new pack's defaults.
Saving an assignment retains a check's confirmation and opt-in when its pack
version, mode and parameters are unchanged. For checks that require
confirmation, changed settings need a new confirmation. The current assignment is also available at
`GET /api/v1/devices/{id}/assignment`;
the response is `null` if the device has no assignment.

Create a custom pack with `POST /api/v1/packs`. Send the pack metadata and
either the check entries or `copy_from` with the ID of a source pack.
Edit a custom pack with `PUT /api/v1/packs/{id}`. Reassign the pack to a
device to apply the new version. Built-in packs are read-only.

The agent sends its check catalog on sync. The server uses that catalog to
validate the parameters of pack assignments for that device.
The open-ports check reports `not_applicable` while firewalld is inactive.
The firewall-enabled check still reports that firewalld needs attention.
Use `GET /api/v1/checks` to see the check definitions reported by the fleet.
After the device syncs, review the enforcement preview.
Confirm a check with `POST /api/v1/devices/{id}/checks/{check}/confirm-enforcement`.

Use `GET /api/v1/fleet/compliance` for the fleet score, device counts by
compliance state, and the five checks that fail on the most devices. Active
check exceptions are excluded from scoring and failure counts until they expire.
The response sets `fleet_score_current` to false when the fleet is empty or any
device has a stale check snapshot. In that case, `fleet_score` is a last-reported
average, and the dashboard shows the score as unavailable. Stale results are not
included in the current failure counts.
The signed policy includes each applicable exception's expiry, including for
devices without a group. Exceptions do not turn off local checks or their
configured enforcement mode. Local check reports mark active exceptions and
exclude them from the local score until they expire.

With an administrator session, use `GET /api/v1/reports/compliance?format=csv`
to download device checks, assigned pack versions, and active exception reasons.
Use `format=pdf` for a one-page fleet summary. The insurance questionnaire at
`GET /api/v1/reports/questionnaire` uses reported check passes to answer its
questions. A device with a stale snapshot or without conclusive mapped results
is listed in `unknown_hostnames`, and the answer is `unknown`. A current
snapshot with a confirmed mapped failure counts as failing even if another
mapped check is inconclusive. An empty fleet also returns `unknown`.

### Report recent SELinux denials

Add `selinux.recent_denials` in report mode to a standalone policy or a
custom pack. The check counts distinct SELinux denial events in the preceding
ten minutes. It fails above `max_denials`, which defaults to 10. Set
`max_denials` to 0 to flag any denial.

Install Fedora's `audit` package and make sure the agent can read the audit
log. The check reports an error if the query fails. Only the count and limit
appear in the check result. Inspect the local audit log for event details.

### Report network sysctl settings

Use `kernel.hardening_sysctl` in report mode to check specific Linux
sysctl settings. For example, this policy checks reverse-path filtering,
IPv4 forwarding, and TCP SYN cookies against the values below.

```json
{
  "checks": [
    {
      "check_id": "kernel.hardening_sysctl",
      "mode": "report",
      "params": {
        "settings": [
          "net.ipv4.conf.all.rp_filter=1",
          "net.ipv4.ip_forward=0",
          "net.ipv4.tcp_syncookies=1"
        ]
      }
    }
  ]
}
```

The settings list replaces the check's default list. Include the defaults
in the list if you also want to report them. Use values that match the
device's role. In particular, a router or mesh gateway can require IPv4
forwarding.

## Review a staged rollout

Use `POST /api/v1/rollouts` with a device `group_id` and a
`failure_threshold_percent` to start a canary ring. Use
`POST /api/v1/rollouts/{id}/advance` to evaluate the group and record the
next stage. A device counts as failed if a reported check has an error
or an automatic fix failed. The ring halts if the failure percentage
exceeds the threshold. A group without reported results cannot advance.

Apply the desired check pack to each cohort through the assignment API.
The rollout stage records the health decision. Use `GET /api/v1/rollouts`
to see the stage and device counts, and `GET /api/v1/audit` for the
transition record.

## Public enrollment listener

An Internet-connected device can enrol without Tailscale or a Cloudflare
Tunnel. Set these values in `/etc/zorva/server.env`, then restart `zorva-server`:

| Setting | Value |
| --- | --- |
| `ZORVA_PUBLIC_ENROLL_BIND` | Address for the enrollment-only listener, for example `0.0.0.0:443` |
| `ZORVA_PUBLIC_ENROLL_ORIGIN` | Public HTTPS origin written into new enrollment codes, for example `https://zorva.example.org` |
| `ZORVA_WIREGUARD_PUBLIC_KEY` | Server WireGuard public key in Base64 |
| `ZORVA_WIREGUARD_ENDPOINT` | Server WireGuard UDP endpoint, for example `203.0.113.5:51820` |
| `ZORVA_PRIVATE_MANAGEMENT_URL` | Private HTTPS origin that the device uses after the tunnel is up |
| `ZORVA_PRIVATE_MANAGEMENT_IPS` | Optional comma-separated management IP addresses to reserve from overlay allocation |
| `ZORVA_WIREGUARD_INTERFACE` | Optional server interface, for example `wg-srv`. Set it to add each enrollment peer with `wg set`. |
| `ZORVA_PUBLIC_ENROLL_TLS_CERT_PATH` | Optional certificate chain for the public listener, for example a Let's Encrypt certificate for the public name |
| `ZORVA_PUBLIC_ENROLL_TLS_KEY_PATH` | Private key for that certificate; set both or neither |

The public listener uses its own certificate when the two
`ZORVA_PUBLIC_ENROLL_TLS_*` values are set, and otherwise reuses the main
server certificate. Keep the main certificate valid for the address named in
`ZORVA_PRIVATE_MANAGEMENT_URL`, including an IP subject alternative name when
the private origin is a tunnel address. Give agents the matching root with
`ZORVA_TLS_CA_PATH`; certificate hostname or IP checks still apply. It
serves only `/healthz`, `/api/v1/ca.pem`, `/api/v1/policy-keys`,
and `/api/v1/enroll/csr`. The public CSR route requires an enrollment code,
the CA fingerprint, and a valid WireGuard public key. The legacy
`/api/v1/enroll/code` route is available only on the private listener.
Device sync, device data and
administrator routes return `404` on the public listener.

Open the public TCP port for HTTPS and the WireGuard UDP port on the host
firewall. Keep the administrator console, the management API and the database
on private addresses.

The server checks these settings at startup. Both origins must use HTTPS. A
private management IP must be inside `100.64.0.0/10` or `fd7a::/32`, which are
the routes installed by the bootstrap client. If the private origin uses a DNS
name, make its address reachable through those routes; startup cannot verify
the DNS result on each device. For a DNS name, list every management IP in
`ZORVA_PRIVATE_MANAGEMENT_IPS`, for example `100.64.0.1,fd7a::1`, and update
the setting when DNS changes. The server reserves the listed addresses and any
literal IP in the management URL for bootstrap and mesh allocation. It does
not resolve the name or discover other host peers. Missing addresses and
concurrent bootstrap allocations can still conflict. The WireGuard key and
endpoint must also be valid.

When the public listener is configured, codes created in the console contain
its public origin. Otherwise they use the console's management origin. API
callers can set `prefer_public_origin` to use the configured public origin
with `api_url` as a fallback. Without that option, an explicit `api_url`
continues to take precedence.

An agent that has `wireguard-tools` and a state path generates its WireGuard
key locally and signs the public key with its device identity in the enrollment
request. The server checks that signature before it provisions the peer. Agents
that do not send the signature cannot request a WireGuard bootstrap when public
enrollment is configured, including through a private listener. Update agents
before the server when you use public enrollment. The server
signs a bootstrap payload with its active policy signing key. The payload
carries the device identity, the device public key, the assigned tunnel
address, the server public key and endpoint, and the private management URL.
Verify it with the keys in the enrollment code.

The current public bootstrap derives a tunnel address from the device identifier.
Different devices can receive the same address, and mesh registration can select
a different address. Mesh registration reserves the management URL's literal IP
and the addresses listed in `ZORVA_PRIVATE_MANAGEMENT_IPS`. An existing
conflicting node is reported and keeps its address. Bootstrap enrollment rejects
an address that equals a reserved management IP or an already registered mesh
address, but does not select a replacement. It also rejects a public key already
used by a registered mesh node. The server does not resolve DNS names for this
check.
These checks do not cover unmanaged peers and are not atomic with peer setup, so
concurrent changes can still conflict. Do not rely
on public bootstrap for multiple devices until
the server has a shared, collision-safe allocation and recovery mechanism.
When a device has a verified management bootstrap, the agent preserves the
signed management peer, its host route, and an exact TCP grant rule for the
private management endpoint during mesh map updates. Before the agent commits a
map update or a replacement management peer, it checks the private `/readyz`
endpoint over the mesh interface. If the check fails, the agent restores the
last verified configuration and reports a `degraded` management path in
`zorva-cli net status`. Mesh map updates stay paused while host isolation is
active or while an initial bootstrap handoff is pending.
On normal agent shutdown, the existing bootstrap interface stays present. Before
sync, the agent tries to recreate a missing interface from the verified bootstrap
and existing private key without modifying existing routes or `nftables` host
isolation chains. Check the `wireguard_bootstrap` fact or `zorva-cli net status`
if recovery fails; the agent retries on a later sync.

When `ZORVA_WIREGUARD_INTERFACE` is set, the server adds the enrollment peer to
that interface before the code is consumed. A failure returns an error and the
code stays usable for a retry. The packaged `mdm-api` systemd unit runs as a
dynamic user without `CAP_NET_ADMIN`, so it cannot modify a host WireGuard
interface with its default settings. The server container image includes `wg`.
A container also needs access to the host network namespace and the necessary
network administration privilege to modify a host interface. Granting that
privilege gives the server broad control over
the host network. With the default unit, automatic peer provisioning is not
available; leaving `ZORVA_WIREGUARD_INTERFACE` unset requires a separate method
to add peers.

On a self-hosted RPM installation, an administrator can opt in to that privilege
with the packaged example. Install `wireguard-tools`, configure the existing
server interface and `ZORVA_WIREGUARD_INTERFACE`, and then run:

```sh
sudo install -d -m 0755 /etc/systemd/system/mdm-api.service.d
sudo install -m 0644 /usr/share/doc/zorva-server/examples/mdm-api-wireguard.conf /etc/systemd/system/mdm-api.service.d/wireguard.conf
sudo systemctl daemon-reload
sudo systemctl restart mdm-api.service
```

The example grants `CAP_NET_ADMIN` to the entire server process and its child
commands, not just to one WireGuard interface. Use it only when that broad host
network control is acceptable. To remove it, delete the drop-in, reload systemd,
and restart the service. This opt-in does not resolve the address-allocation and
recovery limitations described above.

The server requests termination of a peer command
that runs longer than ten seconds. A timeout can leave the peer changed even though enrollment
failed. Check the server interface and resolve any conflict before a retry.
The legacy shared-token CSR enrollment path can also leave a provisioned peer
if the later device or certificate storage step fails. Before a retry, inspect
the interface and verify peer ownership; do not remove an unfamiliar peer based
on its address alone.
Without the setting, add the returned public key and address to the server
WireGuard configuration by hand.

When the signed payload verifies and the device key matches, the agent creates
or reuses its own `wg-mdm0` interface, installs the local private key, adds the
assigned address and the `100.64.0.0/10` and `fd7a::/32` routes, and applies the
first peer. It checks the private `/readyz` endpoint over the WireGuard
interface with the device certificate before it stores the private management
URL as its sync origin. The management address must be reachable through the
bootstrap peer's `100.64.0.0/10` or `fd7a::/32` routes. An
interface with a different owner alias is not changed. A failed WireGuard
configuration removes an interface only if that attempt created it. An existing
interface stays present, but a failed update can leave its configuration changed.
If the readiness check fails after the configuration succeeds, the interface
remains for the retry. The agent records
the outcome in the `wireguard_bootstrap` fact.

If the bootstrap fails, the enrolment command reports the failure. The agent keeps the device certificate and the signed
payload, does not set a sync origin, and reports `failed: <reason>`. It saves
the pending handoff before it applies WireGuard and checks readiness. If the
agent restarts after that save, the handoff remains available for retry. Run the
enrolment command again with the same code: the agent retries only the
WireGuard apply and readiness check and does not redeem the code a second time.
If the agent cannot save a completed handoff, it reports an error and keeps the
handoff pending for another retry.
After a successful handoff, the agent keeps the signed management bootstrap
in its local state. After a restart, the status reports that the saved peer has
not yet been revalidated; this does not mean the management tunnel is active.

## Retry an unenrolment

For server-authorized unenrolment, a PostgreSQL failure before the device
update commits leaves the single-use token unused. The operator can retry it
until it expires. A successful unenrolment consumes the token.

If queued telemetry could not be deleted, the device is still unenrolled and
the token is consumed. Check the agent log, fix the storage or spool-lock
error, and restart the agent to retry deletion. Do not retry the consumed token.

## Enrol with a CA-pinned code

Create a code in **Fleet Operations** in the administrator console. You
can also create a code with `POST /api/v1/enrollment-codes`. Set `api_url`
to the reachable HTTPS origin when you use the API.
Set `max_uses` and `expires_in_hours` to limit where the code can be used.
Optionally include `default_pack_id` to apply a pack at enrolment.

On the unenrolled device, the HTTPS server certificate must be trusted by
the system or by the agent's configured `ZORVA_TLS_CA_PATH`. Open
**Zorva**, paste the code into **Enrolment code**, and select **Enrol with
code**. Approve the operation if the desktop asks for administrator access.

On a device without a desktop session, save the code in a private file
and run these commands.

```sh
sudo zorva-cli enroll - < /secure/path/enrollment.code
sudo zorva-cli sync
```

The agent checks the device CA fingerprint before it sends the code. After
enrolment, it uses the code's signing keys for policy, mesh maps, and remote
commands. If you set `MDM_POLICY_TRUSTED_KEYS` explicitly, the agent uses
those configured keys instead. Share codes only with their intended users.

## HTTPS for device sync

Set `ZORVA_TLS_CERT_PATH` and `ZORVA_TLS_KEY_PATH` on the server to use its
HTTPS certificate and private key. Set `MDM_CA_KEY` to the device certificate
authority key. Keep that key across server restarts.

To enrol a Fedora device with the packaged agent:

1. For a server certificate from a private CA, copy the CA certificate to the device.
2. In a systemd drop-in for `zorvad`, set `ZORVA_TLS_CA_PATH` to that certificate path if applicable.
3. Get the public policy keys from the trusted HTTPS endpoint `/api/v1/policy-keys`.
4. In the same drop-in, set `MDM_POLICY_TRUSTED_KEYS` to the comma-separated `key_id:public_key_b64` pairs.
5. Reload systemd with `sudo systemctl daemon-reload`.
6. Restart the agent with `sudo systemctl restart zorvad`.
7. Run `sudo zorva-cli enroll --api-url https://zorva.example.org:8080` with your server URL.
8. Run `sudo zorva-cli sync`.
9. Use `zorva-cli status` to make sure that the device shows `Enrolled`.

If the server requires an enrolment token, supply it to the enrol command
through the `MDM_ENROLLMENT_TOKEN` environment variable.

Device sync and certificate renewal require HTTPS with an enrolled client
certificate. Use the enrolment token only to enrol a new device. To renew
a device certificate, the agent must present its current valid certificate.
Device enrolment and the administrator console use the same HTTPS address.
If an agent still has an HTTP server URL, configure the HTTPS URL to resume
sync. The agent continues local protection and enforces the last verified
policy while the server is unavailable.

## Protection event reports

The console's device page shows compliance, endpoint protection, and private
mesh state. These states come from the last authenticated device sync.
Mesh configuration status shows whether the agent applied its network map.
The page shows **Not reported** when a device has yet to send a state.

The agent can start when the system DNF cache directory has not yet been
created. Package query results still depend on the package manager and its data.

To refresh an OSV advisory cache daily on a Fedora device, create
`/etc/zorva/advisories.env` with `ZORVA_OSV_URL=https://example.org/osv.json`,
using the HTTPS URL of an OSV JSON export for the device's packages. Then run
`sudo systemctl enable --now zorva-advisory-refresh.timer`. The timer is
disabled until an administrator enables it. It writes the validated cache to
`/var/lib/zorva/osv.json` and retains the previous cache if a refresh fails.
The refresh rejects the whole export if an active advisory record or affected
package is malformed or cannot be represented. It does not silently omit that
record; correct the source feed and retry the refresh.
The report warns when the export has no explicitly scoped records for an
available package source. A scoped record does not prove that the export covers
all packages or advisories. The [OSV data-source list](https://google.github.io/osv.dev/data/)
does not list Fedora or Flatpak; use a suitable export and the Fedora package
manager's own advisory results for those packages.
The agent associates a Fedora advisory with an update by exact package name
and, when the advisory includes an architecture, the update's architecture.
For a versioned advisory, the available update must also reach its listed
version, and a known installed version must be older. A name-only advisory does
not provide a version to compare.
To include known-exploited flags, add a `ZORVA_KEV_URL` line with the HTTPS
URL of a CISA KEV JSON catalog or CVE list to the same environment file. The
refresh stores it as `/var/lib/zorva/kev.json`. The refresh rejects invalid CVE
identifiers and catalogs whose declared count does not match their entries.
The OSV output file cannot be named `kev.json`; that name is reserved for the
known-exploited catalog, even when no KEV URL is configured for a refresh.
If the stored catalog is invalid, reports mark exploitation status as unknown.
Local vulnerability reports warn when the OSV cache file, KEV cache file, or
Fedora advisory inventory is more than 48 hours old. A timestamp more than five
minutes in the future is also reported as uncertain. The age of a cache file
uses its local modification time; it does not prove how current the source data
is. Reports from older agents mark freshness as unknown. JSON reports include
`cache_freshness`, `inventory_freshness`, and `kev_freshness` where applicable.
When `zorva-cli inventory vulns` reads an explicit local feed or KEV file, age
warnings go to standard error. For downloaded feeds, the command cannot verify
the publication age from the download alone.
The refresh writes the KEV cache
before the OSV cache. If the OSV file cannot
be replaced, the previous OSV cache stays in place but the KEV cache can have
the new data. Check the service error and retry the refresh.
The desktop and the local
`zorva-cli inventory vulns` report flag package advisory CVEs found in this
catalog. If the RPM inventory query fails or returns a malformed row, the agent
retains its previous RPM inventory and marks package update and advisory queries
unavailable. If the DNF update query fails or returns malformed data, the agent
marks package updates unavailable. This includes DNF versions that do not support
structured `check-upgrade --json` output. The agent uses a 60-second limit
per RPM or DNF query, a 64 MiB standard output limit,
and a 1 MiB standard error limit. Exceeding a limit reports the query unavailable.
Security advisories are collected
separately; a missing or invalid advisory response, including malformed CVE references or
package lists, is reported as unavailable. Flatpak and firmware inventory still refresh independently. Firmware device enumeration,
update lookup, and HSI lookup report their collection status. An unavailable
or unverified update lookup is shown as unknown, not up to date. The agent uses
`fwupdmgr get-updates --json --no-metadata-check --no-remote-check` to query
updates and does not refresh metadata.
If that command returns no structured result, including a no-action exit, the
agent reports update availability as unknown.
 Local vulnerability reports
can match available Flatpak data even when no RPM inventory exists. They show
the last RPM refresh result and collection time when available. The command
`zorva-cli inventory packages` reports missing RPM inventory as unavailable.
Explicit-feed `zorva-cli inventory vulns` also warns on standard error if RPM
inventory is missing, stale after a failed refresh, or cannot be verified on an
older agent. RPM advisory matching compares epoch, version and release, and
treats a missing epoch as zero. Flatpak applications and runtimes with no usable
version are excluded from OSV version matching; the desktop and explicit-feed
CLI reports note incomplete coverage, including when application collection
fails, returns malformed data, or an older agent does not report its status.
The system agent inventories system-wide Flatpaks, including runtime extensions.
A user-session timer also queries that user's Flatpak applications and runtimes,
then sends their IDs, names, versions, branches and origins to the local agent.
On enrolled devices, the agent includes recent reports and their user IDs in the
inventory sent to the administrator. Local users can read only their own report;
root can read all reports. The system agent does not open user home directories.
The local agent drops reports after 24 hours or when it restarts. The server keeps
the last synced inventory until a later inventory replaces it, so a device that
is offline can show older user reports. Masking the timer stops new collection,
but the agent may continue to send its last report until it expires. It does not
erase reports already sent to the server. Users without a recent session report
are not covered. Collection failures and entries without versions remain unknown.
The agent accepts up to 32 recent user reports, each at most 128 KiB and 1,024
applications and 1,024 runtimes. A larger report is rejected. User reports are
self-reported and do not determine system compliance checks.

The Fedora package enables `zorva-user-flatpak.timer` for user sessions. Existing
sessions may need a new login or `systemctl --user daemon-reload` and a timer
start before collection begins. A user can stop and mask it with `systemctl --user mask --now zorva-user-flatpak.timer`.
To resume it, run `systemctl --user unmask zorva-user-flatpak.timer` and then
`systemctl --user enable --now zorva-user-flatpak.timer`. The timer first runs
within about four minutes and repeats hourly, with a random delay of up to two
minutes. Use `systemctl --user list-timers zorva-user-flatpak.timer` to check it.
The RPM uses a vendor target link, so `systemctl --user is-enabled` can say
`disabled` even while the timer is active. If the agent uses a non-default Unix socket, set `ZORVA_USER_FLATPAK_SOCKET` to
its absolute path in a user service override.

Both reports note when
exploitation status is unknown because the catalog is unavailable; the desktop
also shows its update time. OSV advisories that apply to every package in an
ecosystem match only packages in that ecosystem.
OSV `ECOSYSTEM` ranges are compared with RPM ordering only for Fedora. Flatpak
and other unsupported ecosystem ranges are not ordered as RPM versions. Reports
list affected advisory IDs as incomplete coverage. Explicit OSV `versions`
entries still match exactly, and valid `SEMVER` ranges use semantic version
ordering. For these supported range types, OSV `limit` events bound the affected
versions. A limit does not identify a fixed version. Unscoped `ECOSYSTEM`, `GIT`, and unrecognized ranges are also reported
as unsupported. A report also lists advisory IDs when an installed version or
cached range bound cannot be parsed as `SEMVER`, when an RPM version has an invalid epoch or format,
or when range events are malformed.
A wildcard advisory without an ecosystem is ignored.
Use `systemctl status zorva-advisory-refresh.timer` and
`journalctl -u zorva-advisory-refresh.service` to check its status.

The `eep-cli vulnerabilities` command and the **Vulnerabilities** tab in
`eep-gui` read local OSV matches and Fedora security advisories from the
Zorva agent. They do not need a management server. Start `zorvad` and prepare
the advisory cache as described above. An unavailable agent or cache is shown
as unavailable, not as a clean report. Set `MDM_SERVICE_URL` to use a
non-default local agent socket. The CLI also accepts `--agent` and `--json`.


When a device sync reports a newly failed critical or high check, the server
sends a `critical_high_check_failed` alert unless the check is off or excepted.
When enforcement for an active check changes to suspended, it sends an
`enforcement_circuit_breaker_tripped` alert. These alerts are sent individually,
subject to the channel's filters, deduplication and quiet hours. An unknown
check severity does not generate a critical or high failure alert. The server
also reports tamper events. When a sync changes a device to non-compliant, it
queues one warning for that transition. The scheduler checks the queue every
minute; a recovery cancels a queued warning that has not been sent. A pending
check evaluation does not count as recovery. A queued warning can still arrive
while the device shows stale; it describes the last confirmed transition. An in-flight
warning may still arrive, and a retry can produce duplicate deliveries.

The server schedules one warning per check exception during the seven days
before it expires. It checks for new warnings every minute and processes up to
20 queued warnings per pass. PostgreSQL retains pending warnings across server
restarts; the in-memory store does not. If no channel matches, the server keeps
the warning pending. Delivery failures and quiet hours are retried after five
minutes until the exception expires. Removing an exception cancels its warning
in the scheduler and skips it in a queued digest. A delivery already in flight
may still arrive. If the exception expires before the next daily digest, its warning is
sent individually instead, subject to quiet hours. A retry or a server
interruption can cause duplicate deliveries,
including when another channel already accepted the same warning. Completed
warning records become eligible for removal 30 days after the exception expires.

For an enrolled device that has not checked in for more than seven days, the
server marks the device stale in device list and detail responses and schedules
one stale-device warning. A complete last-reported check snapshot remains
available for inspection. Device views recalculate compliance using current
exceptions and the time that checks have been unavailable. The server does not repeat the warning while
the same check-in remains the latest. A later check-in cancels queued warnings
for the old stale period; a delivery already in flight may still arrive. A later
period of inactivity can generate a new warning. Completed stale-warning records for recovered or removed devices
become eligible for removal after 30 days. Delivery retries, quiet hours, and
digests follow the same rules as other scheduled warnings.

The server also schedules a warning one hour before an unused enrollment code
expires. Revoked codes and codes with no remaining uses do not generate a
warning. If a code is revoked or fully used before delivery, the scheduler and
digest worker discard its queued warning. Delivery retries and retention follow
the same rules as exception warnings. The alert includes the code ID, not its
secret.

The server warns one hour before the client certificate last presented by an
enrolled device during sync expires. It records the fingerprint after an
authenticated sync; it does not assume that a newly issued certificate was
installed. A later sync with a different certificate cancels the old pending
warning, as does revocation. After upgrading, a device must sync once before the
server can identify its certificate for this warning. Already-expired
certificates do not generate an expiry warning. The alert follows the same
retry and digest rules as the enrollment-code warning.

Alert channels with `daily_digest` enabled batch device noncompliance and stale
state, expiring exceptions, and expiring certificates or tokens if those event
kinds are generated. Other events,
including tamper and critical or high check failures, are sent individually.
Individual alerts that occur during quiet hours are suppressed.
The server sends digest batches after 00:00 UTC and outside the channel's quiet
hours. Each batch contains up to 100 events; a backlog can require several
minutes to clear. Failed batches are retried. PostgreSQL retains queued events
across restarts; the in-memory development store does not. Pending PostgreSQL
events are not pruned automatically. A delivery may be repeated if the server
stops after the receiver accepts it but before the server records success.
For webhook channels, a digest is a JSON object with `kind` set to
`daily_digest` and an `events` array of the usual alert payloads. If the channel
has a secret, the webhook is signed.

Device compliance uses the check severities reported by that device. A critical
or high active, non-excepted failure makes the device non-compliant; a low or
medium active, non-excepted failure makes it at risk. An active error or unknown
status also makes it at risk after 24 hours in that status. Repeated reports, including a change between error and unknown, do not restart
the timer. Disabling the check resets the timer. Stale devices are reported
separately. The server retains the last reported check catalog when a later sync
omits it. If no definition is available for a check, the server uses medium
severity. Fleet check summaries use the highest reported severity when devices
report different severities for the same check ID. If a device has not yet
evaluated its current policy, the server keeps its previous check results and
reports the check state as stale. A complete evaluation replaces the current
results only when its check settings match the current effective policy, including
group assignments. Each enabled check must have exactly one result with its assigned
mode. Missing, duplicate, extra, or wrong-mode results make the snapshot stale and
the server retains the previous results. This also applies when the policy contains no checks. Older
agents do not report the settings fingerprint, so their check state remains
stale until they are upgraded. Check history is retained. While the evaluation is
pending or unverified, new mesh maps omit grants that require compliance state
or specific checks. Upgrade device agents before relying on those grants.

Event-triggered administrator alert delivery history is available at
`GET /api/v1/alerts/deliveries`, newest first, with up to 1,000 records.
PostgreSQL stores delivery results and uses successful deliveries for the
configured deduplication window, including after a server restart. PostgreSQL
delivery records are not pruned automatically. Concurrent sends of the same
alert can still produce duplicates. The in-memory development
store retains only the latest 1,000 delivery records and loses them on restart.

The protection panel also shows the number of files held in quarantine and
the active signed feed version. The fleet list shows the protection state
and flags devices with files in quarantine.

The fleet list shows unknown package or advisory status when a device cannot
query its package manager, or when an older agent does not report query
status. Advisory counts include only data that devices reported; repository
metadata can be out of date even when a query succeeds. If a device has not
reported package inventory, its packages API returns empty lists with unknown
update and advisory status. The response timestamp then reflects the request
time, not a device inventory collection time.

Set `ZORVA_SYNC_PROTECTION_EVENTS=true` on a managed device to send local
protection events over authenticated HTTPS sync. Reports include event
descriptions, rule names, and targets such as file paths. Process command
lines and lineage stay on the device.
Blocked DNS query events include the source IP address observed by the DNS
listener. It can identify a local DNS proxy instead of the original client.
Malicious file scan events include the scanned file's SHA-256 hash. Malicious
results from on-demand file scans create detection events, even when the file is
not quarantined. Download scans also record detections before
attempting quarantine. Clean scan results do not create events.
The device page displays the file hash for events that include it.

The agent keeps queued events when the connection fails. The server
acknowledges each stored batch. Administrators can read the recent reports
from `GET /api/v1/devices/{id}/protection/events`. For a SIEM, read the recent
events of the whole fleet as newline-delimited OCSF JSON from
`GET /api/v1/protection/events/ocsf?limit=1000`. Each line includes the device
ID in `unmapped.device_id`. System activity and detection findings also put the
ID in `device.uid`, with an unknown device type. Consumers that used the former
top-level `device_id` must read `unmapped.device_id` instead. The OCSF
`unmapped` object contains the Zorva target and,
when available, the matching rule. The target and rule no longer appear as
observables: consumers should read `unmapped.target` and `unmapped.rule`.
The original event kind is in `unmapped.kind`.
DNS and file activity can include observables for `query.hostname`, `file.path`,
and `file.hashes[0].value` when those fields are present.
Every event has its identifier in `metadata.uid`. Only detection findings
include `finding_info`. Consumers of activity events that used
`finding_info.uid` must use `metadata.uid` instead.
DNS activity includes the queried domain in `query.hostname` when available.
New blocked DNS query events also include the observed source in
`src_endpoint.ip`. Older events without this address use the generic Base Event
class (`class_uid` 0), with their original kind and target in `unmapped`.
Blocked IP events use Network Activity when the target is an individual IP
address; CIDR targets use Base Event. File activity with no usable file name
also uses Base Event. Consumers should use `unmapped.kind` to include these
events when filtering by kind.
File system activity includes the target path in `file` when available, with
the recorded SHA-256 hash when present. The file type is reported as unknown.
Quarantine and restore events identify the Zorva protection service as the
actor and use the custom activity names `Quarantine` and `Restore` with
activity ID 99. They do not identify the user who requested an operation.
Consumers that selected these events as Rename (activity ID 5) must update
their filters.
Events with ATT&CK technique data declare the `security_control` profile;
detection findings also include those techniques in `finding_info.attacks`.
Suspicious process-chain and persistence-change alerts use the Detection
Finding class (`class_uid` 2004). Consumers that previously selected these
alerts as system activity must update their class filters. The target remains
in `unmapped.target`; available process details are in `unmapped.process`.
Feed update and rollback events use the generic Base Event class (`class_uid`
0), because they do not carry API request details. Consumers that selected
these events as API activity should use `unmapped.kind` instead.
When a file hash is available, `unmapped.file_sha256` carries it. File activity
also includes the hash in `file.hashes`. Older events may not contain a hash.

The server publishes an OpenAPI document at `GET /api/v1/openapi.json`
on its main listener. It describes the health and readiness checks, the device
CA certificate, policy verification keys, per-device protection events, the
fleet OCSF export, the webhook dead-letter endpoints, the compliance report,
insurance questionnaire, check-exception, check-pack and alert-delivery history
endpoints.
It also describes the administrator enrollment-code endpoints, including their
session and CSRF requirements, code redemption, device certificate enrollment
and renewal, and the device sync endpoint. Code redemption creates a device
record; it does not issue a device certificate. The sync entry describes its top-level fields and
certificate authentication, device status, inventory, desired policy and
signed command envelopes. It also includes group and rollout management, fleet
audit and sink configuration, administrator bootstrap, sign-in, session, user,
role and audit APIs,
mesh node, resource and access-grant administration,
device mesh registration, signed maps, certificates and relay tickets,
desired host-isolation state endpoints, signed-command queue and result APIs,
recovery-key escrow, reveal and audit APIs,
device unenrolment, revocation and tamper-event APIs,
device listing, policy updates and check
enforcement confirmation, and package, Flatpak,
and firmware inventory endpoints. If a device has not reported an inventory,
the three inventory endpoints return an empty fallback with the current time
and `inventory_reported: false`. That time does not mean a scan succeeded.
`inventory_reported: true` means the device sent an inventory; check the
individual collection-status fields for query failures. The console displays
missing or unverified inventory as unknown. A policy update with an empty check
list keeps the device’s existing assigned checks. Policy changes and check
confirmations take effect when the device next syncs; a successful API response
does not confirm that the device applied them. The document lists the current
main-listener routes; use the response and authentication details for each operation.
Some administrator audit events are recorded on a best-effort basis. If one
of those writes fails, the server logs an error with the action name; the
operation may still complete without an audit record. Monitor server logs for
`failed to record administrator audit event` and investigate database failures.
Fleet audit webhook and syslog sinks use best-effort delivery. For a syslog
sink, register a `tls://hostname:6514` target and configure the server with
`ZORVA_AUDIT_SYSLOG_CA_PATH`, `ZORVA_AUDIT_SYSLOG_CERT_PATH`, and
`ZORVA_AUDIT_SYSLOG_KEY_PATH`. These files contain the receiver CA, client
certificate chain, and client private key in PEM format. The server verifies
the receiver certificate and presents the client certificate. Restart the
server after changing the files or paths. Delivery failures are logged; events
are not queued or retried, and a concurrency limit can drop events.
These fleet audit sinks are separate from the signed protection-event webhooks
described below.

The OCSF export returns the `application/x-ndjson` content type.

Set `ZORVA_WEBHOOK_URL` and a non-empty `ZORVA_WEBHOOK_SECRET` on the server to
push every synced protection event as JSON. An invalid URL or empty secret
disables webhook delivery. Each request carries
`X-Zorva-Signature: sha256=<hex HMAC-SHA256 of the body>`, times out after
`ZORVA_WEBHOOK_TIMEOUT_SECS` (default 5, maximum 30), and retries twice before
the server records a dead letter. Redirects are treated as delivery failures;
configure the final receiver URL directly. With PostgreSQL, the server stores each
queued delivery in the same transaction as its protection event. Pending and
dead deliveries survive server restarts. The development-only in-memory store
loses its queue when the server stops.

If a stored event cannot be decoded, delivery retries and then moves to the
dead-letter list. The original event remains stored for investigation.

Delivery is at least once: a server restart after the receiver accepts an
event but before the server records success can cause a duplicate. Receivers
should deduplicate events by device ID and event ID. Events received while
the webhook is disabled are not queued. A retry uses the current webhook URL,
secret and format. Deleting a device also deletes its queued deliveries.

An authenticated administrator can list dead deliveries with
`GET /api/v1/protection/webhook-dead-letters` and retry one with
`POST /api/v1/protection/webhook-dead-letters/{id}/retry`. The POST requires
an administrator role that can change settings and the session's
`X-CSRF-Token` header. The server records successful retries in the admin audit
log in the same PostgreSQL transaction as the retry. If the audit record cannot
be stored, the delivery stays dead and the retry returns an error.
Dead deliveries remain in the database until retried successfully or
their device is deleted.
The list returns 100 entries per page, newest first. Add `?offset=100` for
the next page. Pages can shift when deliveries are retried or added.

By default, webhook JSON contains `device_id` and the native `event`. Set
`ZORVA_WEBHOOK_FORMAT=ocsf` to send a single OCSF event instead. This has the
same event structure as the fleet OCSF export, including `unmapped.device_id`.
The signature covers the exact body in either format. Accepted format values
are `native` and `ocsf`; an invalid value disables webhook delivery and writes
a warning to the server log.

Flatpak remote and update counts are unknown when collection fails or an older
client does not report collection status. An incomplete remote list cannot pass
the remote allowlist check.
