# Getting Started with OpenHATOS MDM

This guide walks you through setting up OpenHATOS MDM on one server, creating
your first administrator account, enrolling a Fedora workstation, choosing a
check pack, and reading check results.

## 1. Install the Server (Single-Host Deployment)

You do not need Kubernetes or Helm. Use the included Compose stack or Podman
Quadlet units from `deploy/single-host/`:

```bash
export POSTGRES_PASSWORD="choose-a-strong-password"
podman compose -f deploy/single-host/compose.yaml up -d
curl -fsS http://127.0.0.1:8080/readyz
```

For production HTTPS, put Caddy in front of `mdm-api` (`:8080`) and `mdm-web`
(`:3000`) using `deploy/single-host/Caddyfile.example`.

## 2. Create Your First Admin Account

1. Check the `mdm-api` logs for the one-time setup link containing a 1-hour
   bootstrap token:
   ```bash
   podman compose -f deploy/single-host/compose.yaml logs mdm-api | grep bootstrap
   ```
2. Open `/setup` in the web console, paste the token, and register your passkey
   (or configure OIDC via `MDM_OIDC_*` environment variables).

## 3. Enroll a Fedora Workstation

1. In the web console, open **Fleet Operations** (`/fleet`) -> **Guided Device
   Enrollment Codes** and click **Generate Enrollment Code**.
2. Install the agent package on the Fedora workstation and run the printed
   command:
   ```bash
   sudo dnf install openhatos-mdm
   mdm enroll <paste-compact-code>
   mdm sync
   ```

The enrollment code automatically pins your server's CA fingerprint and
assigns your chosen default check pack (such as `Recommended`).

## 4. Pick a Check Pack & Read Results

Open your device in the web console to switch between built-in packs
(`Essentials`, `Recommended`, `Strict`), preview enforcement changes, or grant
time-bounded risk exceptions.

On the workstation itself, anyone using the computer can inspect local health
even when offline:

```bash
mdm checks
mdm checks show disk.root_encrypted
mdm checks run
```
