# Single-Host Deployment (Households & Small Offices)

Run `mdm-api`, PostgreSQL, and the static `web/` console on a single Fedora Server, Fedora CoreOS, NAS, or small VPS without Kubernetes or Helm.

## Minimum Hardware & Network Requirements

- **CPU / RAM:** 2 vCPU, 1 GB RAM (2 GB recommended for >25 devices)
- **Disk:** 10 GB free storage (PostgreSQL volume + OS containers)
- **OS:** Fedora Server 43+, Fedora CoreOS, or any Linux host with Podman 4.4+ (Quadlet) or Docker Compose
- **Network:** Port `443/tcp` exposed via Caddy reverse proxy (automatic HTTPS) forwarding `/api/*` -> `127.0.0.1:8080` and `/` -> `127.0.0.1:3000`

## Option A: Podman Quadlet (Recommended on Fedora)

1. Copy `.network` and `.container` files to `/etc/containers/systemd/`:
   ```bash
   sudo cp deploy/single-host/*.network deploy/single-host/*.container /etc/containers/systemd/
   ```
2. Create the database secret and `/etc/openhatos-mdm/mdm-api.env`:
   ```bash
   printf 'strong-random-pg-password' | sudo podman secret create mdm_pg_password -
   ```
3. Reload systemd and start services:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl start mdm-postgres.service mdm-api.service mdm-web.service
   curl -fsS http://127.0.0.1:8080/readyz
   ```

## Option B: Compose Stack

```bash
POSTGRES_PASSWORD=change-me podman compose -f deploy/single-host/compose.yaml up -d
```

## Backup & Restore

Back up signing keys, configuration, and PostgreSQL dump into an encrypted bundle:

```bash
mdm-api backup --output /var/backups/mdm-backup.enc --database-url "$DATABASE_URL"
mdm-api restore --input /var/backups/mdm-backup.enc --database-url "$DATABASE_URL"
```

## Database Engine Decision: PostgreSQL vs SQLite

We evaluated SQLite as an alternative backend via `sqlx` for very small fleets.
**Decision:** Keep PostgreSQL 16 as the single persistent SQL backend (even for single-host deployments via the `mdm-postgres` Quadlet/Compose container) and retain the in-memory backend for unit tests. Maintaining parallel PostgreSQL (`JSONB`, `UUID`, `$1` bindings) and SQLite SQL dialects across 15+ migrations doubles test and migration surface for little operational gain when `mdm-postgres.container` adds ~40 MB RAM.
