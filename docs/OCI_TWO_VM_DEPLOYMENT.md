# VibeShield Two-VM OCI Always Free Deployment Guide

This guide documents the prepared **Option B** deployment architecture for running VibeShield across **two Oracle Cloud Infrastructure (OCI) Always Free Ampere A1 ARM64 VMs** (`VM1`: Control Plane, `VM2`: Isolated Scanner Host) without modifying local single-host development ([docker-compose.yml](../docker-compose.yml)).

> [!IMPORTANT]
> **Preparation Only**: Nothing in this repository provisions cloud resources or exposes a live deployment. Every future cloud, network, DNS, or billing-related action in the [16-step runbook](#11-future-deployment-runbook) is marked **`[REQUIRES USER APPROVAL]`** and must be executed only when you explicitly approve and run it yourself.

---

## 1. OCI Always Free Quotas & Planning Constraints

The deployment targets **₹0/month** recurring infrastructure cost, strictly conditional on tenancy eligibility, remaining within OCI Always Free quotas, and home-region Ampere A1 capacity availability. Official Oracle references:

1. [OCI Always Free Resources](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm)
2. [Oracle Cloud Free Tier](https://www.oracle.com/cloud/free/)
3. [OCI Free Tier Overview & Idle Reclamation](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier.htm)

Published Always Free allowances used as design constraints (not guarantees of regional capacity):

| Resource | Documented Always Free Allowance | Planned Allocation (VM1 + VM2) |
| :--- | :--- | :--- |
| **Ampere A1 Compute** | **1,500 OCPU-hours & 9,000 GB-hours/month** (2 OCPUs & 12 GB RAM continuous/month) | VM1: 1 OCPU / 6 GB RAM; VM2: 1 OCPU / 6 GB RAM |
| **Boot + Block Volumes** | **200 GB** combined in home region (~47 GB minimum boot volume per VM) | VM1: 60 GB boot; VM2: 60 GB boot (120 GB total, 80 GB headroom) |
| **Volume Backups** | **5** total Always Free boot/block volume backups in home region | Periodic VM1 boot volume snapshots |
| **Object Storage** | **20 GB** total (Always Free-only accounts) + 50,000 API requests/month | Optional encrypted off-VM `mongodump` archives |
| **Outbound Egress** | **10 TB/month** | Web UI/API responses & git archive downloads |
| **Idle Reclamation** | Stopped/reclaimed after **7 consecutive days** if CPU, network, **and** A1 memory all stay `<20%` (95th percentile) | Verify utilization and external monitoring once live |

> [!WARNING]
> Do not upgrade an OCI Free Tier account to Pay-As-You-Go without explicit review; regional `VM.Standard.A1.Flex` capacity ("Out of capacity") is common on Free Tier tenancies and may require retrying availability domains or waiting for capacity.

---

## 2. Architecture & Component Placement

### 2.1 Mermaid Topology

```mermaid
flowchart LR
    User["Internet Client (HTTPS :443)"] -->|"TLS + Let's Encrypt"| Caddy["VM1 Host: Caddy (:80 / :443)"]
    Caddy -->|"/api/* (1 proxy hop)"| API["VM1 Container: api (127.0.0.1:4000 -> :4000)"]
    Caddy -->|"/* SPA assets"| Web["VM1 Container: web Nginx (127.0.0.1:8080 -> :8080)"]

    API -->|"Docker bridge"| Mongo[("VM1 Container: mongodb rs0 :27017")]
    API -->|"Docker bridge"| Redis[("VM1 Container: redis AOF :6379")]

    Worker["VM2 Container: security-worker (No public ports)"] -->|"VCN Private IP :27017"| Mongo
    Worker -->|"VCN Private IP :6379"| Redis
    Worker -->|"VCN Private IP :4001 (HMAC-SHA256)"| API_Int["VM1 Internal API Listener (:4001)"]
    Worker -->|"/var/run/docker.sock"| DockerEngine["VM2 Host Docker Engine"]
    DockerEngine -->|"--network=none --read-only"| Scanners["Ephemeral Scanners (Semgrep, Gitleaks, Trivy, OSV)"]
```

### 2.2 Service Placement & Responsibilities

- **VM1 — Control Plane (`deploy/oci/docker-compose.vm1.yml`)**
  - Runs `mongodb-init`, `mongodb` (`mongo:7`, replica set `rs0` with `--auth` and `--keyFile`), `redis` (`redis:7-alpine`, `--appendonly yes`, `--requirepass`, `--maxmemory-policy noeviction`), `api` (`apps/api/Dockerfile`), and `web` (`apps/web/Dockerfile`).
  - Does **not** run `worker` and does **not** mount `/var/run/docker.sock` into `api` or `web`.
  - Runs Caddy natively on the VM1 host (`deploy/oci/Caddyfile.example`) to terminate HTTPS on `80/443`, proxy `/api/*` directly to `127.0.0.1:4000` (preserving `trust proxy = 1` in [apps/api/src/app.ts](../apps/api/src/app.ts) so per-IP rate limiting uses the real client IP), and proxy SPA traffic to `127.0.0.1:8080`.
- **VM2 — Isolated Scanner Host (`deploy/oci/docker-compose.vm2.yml`)**
  - Runs only `worker` (`workers/security-worker/Dockerfile`), mounts `/var/run/docker.sock`, an immutable offline `.scanner-cache` (`:ro`), and a `0700` UID-1000 workspace directory (`:rw`).
  - Publishes **no ports** (`ports:` omitted), does **not** run `api`, `web`, `mongodb`, or `redis`, and defaults to `WORKER_CONCURRENCY=1`.

### 2.3 Cross-Host MongoDB Replica Set (`rs0`) Resolution

VibeShield requires a MongoDB replica set (`rs0`) for multi-document ACID transactions. In `docker-compose.vm1.yml`, `mongodb` initiates `rs0` with member host `mongodb:27017` and listens on `${VM1_PRIVATE_IP}:27017` plus its internal Docker bridge:

- On **VM1**, `api` connects to `mongodb:27017` over the local Docker bridge, avoiding host-hairpin routing or firewall rejections.
- On **VM2**, `worker` sets `extra_hosts: ['mongodb:${VM1_PRIVATE_IP}']` so the Mongoose/MongoDB driver resolves `mongodb` to VM1's private VCN IP when discovering the `rs0` primary topology.

### 2.4 Single Points of Failure & Availability Limits

Two VMs separate **blast radius** (untrusted scanner workloads stay off VM1), **not high availability**. Both `mongodb` and `redis` reside solely on VM1; a VM1 disk failure, OS reboot, or volume loss stops the API, database, and queue. Reclaim/maintenance risk on Free Tier means real user data must never rely exclusively on VM1 storage without off-VM backups.

### 2.5 MongoDB First Initialization & Keyfile Verification

Inspected directly inside the official `mongo:7` image (`/usr/local/bin/docker-entrypoint.sh`):

- The entrypoint checks `$dbPath/WiredTiger`, `$dbPath/journal`, `$dbPath/local.0`, and `$dbPath/storage.bson` to decide whether initialization has already occurred (`shouldPerformInitdb`). Writing `/data/db/.mongo-keyfile` in `mongodb-init` does **not** cause the entrypoint to skip initial setup.
- On an uninitialized volume with `MONGO_INITDB_ROOT_USERNAME` and `MONGO_INITDB_ROOT_PASSWORD`, the entrypoint strips `--auth`, `--keyFile`, and `--replSet` for bootstrap startup, creates the root admin user in `admin`, and restarts `mongod` with `--replSet rs0 --bind_ip_all --keyFile /data/db/.mongo-keyfile`.
- The healthcheck then runs `rs.initiate({ _id: 'rs0', members: [{ _id: 0, host: 'mongodb:27017' }] })` using admin credentials and verifies `rs.status().ok === 1`.
- Confirmed working in the local two-project Docker Compose boot verification; runtime execution on physical OCI `linux/arm64` hardware remains to be verified on first VM1 boot (official `mongo:7` publishes a native `linux/arm64` manifest).

---

## 3. Private Network & Port Matrix

| Plane | Source | Destination | Port / Proto | Binding / Firewall Rule | Purpose |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Public | Internet | VM1 Host (Caddy) | `80, 443 / TCP` | OCI NSG + OS firewall (`0.0.0.0/0`) | HTTPS ingress + ACME HTTP-01 challenge |
| Admin | Admin IP CIDR | VM1 & VM2 | `22 / TCP` | OCI NSG + OS firewall (`<ADMIN_IP>/32` only) | SSH administration |
| Loopback | VM1 Host Caddy | VM1 `api` | `4000 / TCP` | `127.0.0.1:4000:4000` (not exposed externally) | API reverse proxy (1 hop for `trust proxy = 1`) |
| Loopback | VM1 Host Caddy | VM1 `web` | `8080 / TCP` | `127.0.0.1:8080:8080` (not exposed externally) | SPA static frontend |
| Private VCN | VM2 Private IP | VM1 `mongodb` | `27017 / TCP` | Bound to `${VM1_PRIVATE_IP}:27017`; NSG allow VM2 CIDR only | Replica-set state & job leases |
| Private VCN | VM2 Private IP | VM1 `redis` | `6379 / TCP` | Bound to `${VM1_PRIVATE_IP}:6379`; NSG allow VM2 CIDR only | BullMQ queue & Redis connectivity |
| Private VCN | VM2 Private IP | VM1 `api` Internal | `4001 / TCP` | Bound to `${VM1_PRIVATE_IP}:4001`; `api` binds eth0; NSG allow VM2 CIDR only | HMAC-signed repository archive transfer |
| Public Egress | VM1 Host | GitHub / AI (optional) | `443 / TCP` | Outbound only | GitHub App/OAuth/archive fetch |
| Container | VM2 Scanners | None | None | `--network=none` | Complete network isolation during scans |

> [!CAUTION]
> Never bind ports `27017`, `6379`, `4001`, `4000`, or `8080` to `0.0.0.0` in OCI NSGs or host firewalls. Rely on **OCI VCN Security Lists / NSGs as the primary network boundary** combined with a **Docker-aware VM1 host firewall** (detailed below) allowing `27017`, `6379`, and `4001` solely from `VM2_PRIVATE_IP/32`.

### 3.1 Docker-Aware Host Firewall Policy (VM1)

According to official Docker documentation ([Packet filtering and firewalls](https://docs.docker.com/engine/network/packet-filtering-firewalls/), [iptables firewall](https://docs.docker.com/engine/network/firewall-iptables/), [nftables firewall](https://docs.docker.com/engine/network/firewall-nftables/)):

- **Why UFW alone is insufficient:** Published container ports (`27017`, `6379`, and `4001` published on `${VM1_PRIVATE_IP}`) traverse kernel `PREROUTING` (DNAT) and `FORWARD` chains, **bypassing UFW's default `INPUT` rules**. Do **not** rely on UFW alone to protect Docker-published ports.
- **Intended VM1 access policy:**
  - `27017/TCP` (MongoDB): `VM2_PRIVATE_IP/32` only (blocked for all other hosts).
  - `6379/TCP` (Redis): `VM2_PRIVATE_IP/32` only (blocked for all other hosts).
  - `4001/TCP` (Internal worker API): `VM2_PRIVATE_IP/32` only (blocked for all other hosts).
  - `80, 443/TCP`: Public (`0.0.0.0/0`) via host **Caddy** only (reverse-proxying locally to loopback `127.0.0.1:4000` and `127.0.0.1:8080`).
  - `22/TCP` (SSH): Restricted `<ADMIN_IP>/32` only (managed in OCI NSG + UFW `INPUT`, untouched by Docker bridge rules so SSH is not locked out).
- **Check Docker's firewall backend before choosing host firewall rules (fail-closed):**

```bash
# Prerequisite: Docker Engine installed and running on VM1
docker info --format '{{.FirewallBackend.Driver}}'
```

  - Both firewall scripts require live Docker backend detection (`iptables` vs `nftables`) and an explicit `--confirm-backend <backend>` flag before modifying any kernel rules. If Docker is stopped, missing, or returns an unrecognized driver, the scripts abort cleanly without altering rules.
  - Note: Linux distributions using the `iptables-nft` userspace wrapper **still report Docker driver `iptables`** (not `nftables`). Only Docker's native nftables driver (`"firewall-backend": "nftables"` in `/etc/docker/daemon.json`) reports `nftables`.
  - Use `--dry-run` to preview rules safely (or `--dry-run --override-backend` only for offline syntax inspection when Docker is not running the target backend; `--override-backend` cannot be used for live application).
  - **If Docker reports `iptables`:** Use [deploy/oci/firewall/apply-vm1-iptables.sh](../deploy/oci/firewall/apply-vm1-iptables.sh) (`--confirm-backend iptables`). Docker evaluates the `DOCKER-USER` chain ahead of `DOCKER-FORWARD`/`DOCKER`. Because DNAT rewrites container destination addresses beforehand, rules filter incoming VCN traffic (`-i <NIC>`) by original flow tuple (`-m conntrack --ctorigdst <VM1_IP> --ctorigdstport <PORT> --ctdir ORIGINAL`).
  - **If Docker reports `nftables`:** **`DOCKER-USER` does not exist.** Use [deploy/oci/firewall/apply-vm1-nftables.sh](../deploy/oci/firewall/apply-vm1-nftables.sh) (`--confirm-backend nftables`), which manages an isolated `inet vibeshield_vm1_filter` table with `hook forward priority filter - 1` (`ct original ip daddr` + `ct original proto-dst`) without modifying Docker's `ip docker-bridges` tables.
- **Why protected-port rules MUST precede general `RELATED,ESTABLISHED` returns:**
  - If an unauthorized client connects to `27017`, `6379`, or `4001` before the firewall loads (e.g., during container startup), that socket already exists in conntrack state `ESTABLISHED` with original direction (`ctdir ORIGINAL`) toward `VM1_PRIVATE_IP`. Placing a blanket `RELATED,ESTABLISHED -> RETURN` rule at index 1 would allow those pre-existing unauthorized sockets to bypass `DROP` forever.
  - Both scripts therefore evaluate protected ports (`27017`, `6379`, `${INTERNAL_PORT}`) in strict `ORIGINAL`-direction order **first** (allow `VM2_PRIVATE_IP` -> `RETURN`, then `DROP` all other sources even when `ESTABLISHED`), and place general `RELATED,ESTABLISHED -> RETURN` **afterwards** so legitimate response packets (`ctdir REPLY`) and unrelated Docker traffic stay intact.
- **Reboot persistence & safe rollback (install ONLY ONE unit):**
  - For Docker `iptables` backend: install [deploy/oci/firewall/vibeshield-vm1-firewall-iptables.service.example](../deploy/oci/firewall/vibeshield-vm1-firewall-iptables.service.example) to `/etc/systemd/system/vibeshield-vm1-firewall-iptables.service`.
  - For Docker `nftables` backend: install [deploy/oci/firewall/vibeshield-vm1-firewall-nftables.service.example](../deploy/oci/firewall/vibeshield-vm1-firewall-nftables.service.example) to `/etc/systemd/system/vibeshield-vm1-firewall-nftables.service`.
  - Never enable both units simultaneously. Both units order `After=docker.service network-online.target` and `Requires=docker.service`.
  - Safe rollback (`iptables`): `sudo systemctl disable --now vibeshield-vm1-firewall-iptables.service` (executes `apply-vm1-iptables.sh --remove`, deleting only rules tagged `vibeshield-vm1-isolation`).
  - Safe rollback (`nftables`): `sudo systemctl disable --now vibeshield-vm1-firewall-nftables.service` (executes `apply-vm1-nftables.sh --remove`, deleting only `table inet vibeshield_vm1_filter`).

> [!NOTE]
> Local `docker compose config --quiet` and local isolated namespace packet tests do **not** validate firewall rules on physical OCI VMs. Do not consider the firewall deployment-ready until physical-host rule inspection and external negative-connectivity tests pass on VM1 (Step 11).

---

## 4. Deployment Files Overview

All OCI deployment templates reside under `deploy/oci/` without altering local `docker-compose.yml`:

- [deploy/oci/docker-compose.vm1.yml](../deploy/oci/docker-compose.vm1.yml): VM1 control plane (`mongodb-init`, `mongodb`, `redis`, `api`, `web`).
- [deploy/oci/docker-compose.vm2.yml](../deploy/oci/docker-compose.vm2.yml): VM2 isolated scanner host (`worker`).
- [deploy/oci/.env.vm1.example](../deploy/oci/.env.vm1.example): Placeholder-only template for VM1 (`.env.vm1` is Git-ignored).
- [deploy/oci/.env.vm2.example](../deploy/oci/.env.vm2.example): Placeholder-only template for VM2 (`.env.vm2` is Git-ignored).
- [deploy/oci/Caddyfile.example](../deploy/oci/Caddyfile.example): Caddy TLS site configuration proxying `/api/*` -> `127.0.0.1:4000` and `/*` -> `127.0.0.1:8080`.
- [deploy/oci/firewall/apply-vm1-iptables.sh](../deploy/oci/firewall/apply-vm1-iptables.sh), [deploy/oci/firewall/apply-vm1-nftables.sh](../deploy/oci/firewall/apply-vm1-nftables.sh), [deploy/oci/firewall/vibeshield-vm1-firewall-iptables.service.example](../deploy/oci/firewall/vibeshield-vm1-firewall-iptables.service.example), and [deploy/oci/firewall/vibeshield-vm1-firewall-nftables.service.example](../deploy/oci/firewall/vibeshield-vm1-firewall-nftables.service.example): Parameterized, idempotent, fail-closed VM1 firewall helpers and backend-specific systemd persistence templates.

---

## 5. Environment Variable Reference (VM1 & VM2)

Every variable below is verified against [apps/api/src/config/env.ts](../apps/api/src/config/env.ts), [workers/security-worker/src/config/env.ts](../workers/security-worker/src/config/env.ts), and the two OCI Compose files. All example files use non-functional placeholders; generate production values locally on the VM using `openssl rand -hex ...` (hex avoids URL-delimiter bugs in `MONGODB_URI` / `REDIS_URL`).

### 5.1 VM1 Variables (`.env.vm1`)

| Variable | Req / Opt | Secret | Supported | Example / Generation | Purpose |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `VM1_PRIVATE_IP` | Required | No | Compose | `10.0.1.10` | VM1 VCN private IP for binding `27017`, `6379`, `4001` |
| `WEB_LOCAL_PORT` | Optional | No | Compose | `8080` | Loopback port for `web` Nginx container |
| `API_LOCAL_PORT` | Optional | No | Compose | `4000` | Loopback port for `api` Express container |
| `NODE_ENV` | Required | No | API | `production` | Enables strict production config & `secure` cookies |
| `LOG_LEVEL` | Optional | No | API | `info` | Structured logger level (`debug`/`info`/`warn`/`error`) |
| `API_PREFIX` | Optional | No | API | `/api/v1` | API route prefix |
| `VITE_API_BASE_URL` | Optional | No | Web build | `/api/v1` | Same-origin frontend API path |
| `CORS_ORIGIN` | Required | No | API | `https://vibeshield.example.com` | Exact HTTPS origin allowed by CORS (no `*` in prod) |
| `MONGODB_DATABASE` | Optional | No | Compose | `vibeshield` | Database name in constructed `MONGODB_URI` |
| `MONGODB_ROOT_USERNAME` | Required | No | Compose/Mongo | `vibeshield_admin` | MongoDB admin username (shared with VM2) |
| `MONGODB_ROOT_PASSWORD` | Required | Yes | Compose/Mongo | `openssl rand -hex 24` | MongoDB admin password (shared with VM2) |
| `MONGO_KEYFILE_PATH` | Required | Yes | Compose | `/opt/vibeshield/mongo-keyfile` | Generated via `openssl rand -base64 756`, `chmod 400` |
| `REDIS_PASSWORD` | Required | Yes | Compose/Redis | `openssl rand -hex 24` | Redis `AUTH` password (shared with VM2) |
| `REDIS_CONNECT_TIMEOUT_MS` | Optional | No | API | `5000` | Redis TCP connect timeout |
| `REDIS_COMMAND_TIMEOUT_MS` | Optional | No | API | `5000` | Redis command timeout |
| `QUEUE_DEFAULT_ATTEMPTS` | Optional | No | API | `3` | BullMQ retry count |
| `QUEUE_BACKOFF_DELAY_MS` | Optional | No | API | `1000` | BullMQ exponential backoff base |
| `SCAN_OUTBOX_DISPATCHER_ENABLED` | Optional | No | API | `true` | Durable outbox dispatcher toggle |
| `SCAN_DISPATCHER_POLL_INTERVAL_MS` | Optional | No | API | `1000` | Outbox poll interval |
| `SCAN_DISPATCHER_BATCH_SIZE` | Optional | No | API | `20` | Outbox batch size |
| `SCAN_DISPATCHER_CLAIM_WINDOW_MS` | Optional | No | API | `30000` | Outbox claim lease duration |
| `SCAN_RECONCILER_ENABLED` | Optional | No | API | `true` | Expired scan/lease reconciler toggle |
| `SCAN_RECONCILER_POLL_INTERVAL_MS` | Optional | No | API | `10000` | Reconciler poll interval |
| `SCAN_RECONCILER_BATCH_SIZE` | Optional | No | API | `20` | Reconciler batch size |
| `JWT_ACCESS_SECRET` | Required | Yes | API | `openssl rand -hex 32` | HS256 JWT signing key (`>=32` chars, distinct from worker secret) |
| `JWT_ACCESS_TTL` | Optional | No | API | `15m` | Short-lived access token TTL |
| `JWT_ISSUER` | Optional | No | API | `vibeshield-api` | JWT `iss` claim |
| `JWT_AUDIENCE` | Optional | No | API | `vibeshield-clients` | JWT `aud` claim |
| `AUTH_REFRESH_TOKEN_TTL` | Optional | No | API | `7d` | HttpOnly `vs_refresh_token` TTL |
| `INTERNAL_API_PORT` | Optional | No | API | `4001` | Private listener port on VM1 |
| `INTERNAL_WORKER_AUTH_SECRET` | Required | Yes | API/Worker | `openssl rand -hex 32` | HMAC-SHA256 shared secret (shared with VM2; must differ from `JWT_ACCESS_SECRET`) |
| `INTERNAL_AUTH_TIMESTAMP_TOLERANCE_MS` | Optional | No | API | `30000` | HMAC replay window tolerance |
| `INTERNAL_ARCHIVE_MAX_BYTES` | Optional | No | API | `104857600` | Max streamed archive size (100 MiB) |
| `INTERNAL_GITHUB_REQUEST_TIMEOUT_MS` | Optional | No | API | `10000` | GitHub metadata timeout |
| `INTERNAL_CODELOAD_TIMEOUT_MS` | Optional | No | API | `60000` | GitHub archive stream timeout |
| `INTERNAL_ACQUISITION_TOTAL_TIMEOUT_MS` | Optional | No | API | `120000` | End-to-end acquisition timeout |
| `AI_PROVIDER` | Optional | No | API | `disabled` | Kept `disabled` for ₹0 deployment; later `gemini`/`openai`/`anthropic` |
| `AI_API_KEY` | Conditional | Yes | API | Empty unless AI enabled | Paid provider API key (requires user approval later) |
| `AI_MODEL` | Optional | No | API | Unset (uses provider default) | Optional model override |
| `AI_REQUEST_TIMEOUT_MS` | Optional | No | API | `20000` | AI HTTP timeout |
| `AI_MAX_CONTEXT_CHARS` | Optional | No | API | `12000` | Source snippet cap |
| `GITHUB_APP_ID`, `GITHUB_APP_SLUG`, `GITHUB_APP_PRIVATE_KEY`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GITHUB_WEBHOOK_SECRET`, `GITHUB_CALLBACK_URL` | Conditional (all 7 together) | Mixed (`PRIVATE_KEY`, `CLIENT_SECRET`, `WEBHOOK_SECRET`) | API | `https://vibeshield.example.com/integrations/github/callback` | Required when connecting GitHub repositories; `GITHUB_WEBHOOK_SECRET_PREVIOUS` optional for rotation |

> [!NOTE]
> `docker-compose.vm1.yml` constructs `MONGODB_URI`, `REDIS_URL`, `QUEUE_ENABLED=true`, `REDIS_REQUIRED=true`, `INTERNAL_API_ENABLED=true`, and dynamically sets `INTERNAL_API_HOST` to the `api` container's non-loopback IPv4 interface so it accepts private VCN traffic forwarded by `${VM1_PRIVATE_IP}:4001` without binding `0.0.0.0` (which `apps/api/src/config/env.ts` rejects).

### 5.2 VM2 Variables (`.env.vm2`)

| Variable | Req / Opt | Secret | Supported | Example / Generation | Purpose |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `VM1_PRIVATE_IP` | Required | No | Compose | `10.0.1.10` | Target VM1 private VCN IP for Redis, Internal API, & `extra_hosts: mongodb` |
| `INTERNAL_API_PORT` | Optional | No | Compose | `4001` | Must match VM1 `INTERNAL_API_PORT` |
| `MONGODB_DATABASE` | Optional | No | Compose | `vibeshield` | Must match VM1 |
| `MONGODB_ROOT_USERNAME` | Required | No | Compose | `vibeshield_admin` | Must match VM1 |
| `MONGODB_ROOT_PASSWORD` | Required | Yes | Compose | Copied securely from VM1 | Must match VM1 |
| `MONGODB_CONNECT_TIMEOUT_MS` | Optional | No | Worker | `10000` | Mongoose connect timeout over VCN |
| `REDIS_PASSWORD` | Required | Yes | Compose | Copied securely from VM1 | Must match VM1 |
| `REDIS_CONNECT_TIMEOUT_MS` | Optional | No | Worker | `5000` | BullMQ Redis connect timeout |
| `REDIS_MAX_RECONNECT_ATTEMPTS` | Optional | No | Worker | `10` | Worker reconnect limit |
| `INTERNAL_WORKER_AUTH_SECRET` | Required | Yes | Worker | Copied securely from VM1 | Must match VM1 |
| `NODE_ENV` | Required | No | Worker | `production` | Enables strict URL/secret validation |
| `LOG_LEVEL` | Optional | No | Worker | `info` | Worker logger level |
| `WORKER_CONCURRENCY` | Optional | No | Worker | `1` | **Default `1`** on 1 OCPU / 6 GB VM2 |
| `WORKER_LOCK_DURATION` | Optional | No | Worker | `75000` | Must exceed `WORKER_LEASE_DURATION_MS` |
| `WORKER_STALLED_INTERVAL` | Optional | No | Worker | `30000` | BullMQ stalled-job interval |
| `WORKER_MAX_STALLED_COUNT` | Optional | No | Worker | `2` | Max stall recoveries before fail |
| `WORKER_MAX_STARTED_ATTEMPTS` | Optional | No | Worker | `5` | Worker lease attempt bound |
| `WORKER_LEASE_DURATION_MS` | Optional | No | Worker | `60000` | MongoDB scan lease duration |
| `WORKER_SHUTDOWN_GRACE_MS` | Optional | No | Worker | `10000` | Graceful shutdown wait (`< stop_grace_period: 20s`) |
| `WORKER_WORKSPACE_HOST_DIR` | Required | No | Worker/Compose | `/var/lib/vibeshield/workspaces` | Host dir owned by UID `1000`, mode `0700` |
| `SCANNER_CACHE_HOST_DIR` | Required | No | Worker/Compose | `/var/lib/vibeshield/scanner-cache` | Host dir mounted `:ro` to `/app/.scanner-cache`; provision explicitly via `SCANNER_CACHE_DIR` / `--cache-dir` (see Step 8), `root:root`, `a+rX,go-w` |
| `DOCKER_GID` | Required | No | Compose | `getent group docker \| cut -d: -f3` | Grants UID `1000` worker access to `/var/run/docker.sock` |
| `SCANNER_EXECUTION_MODE` | Optional | No | Worker | `docker` | Forces isolated sibling containers |
| `SCANNER_ENABLED_SCANNERS` | Optional | No | Worker | `semgrep,gitleaks,trivy,osv` | Enabled scanner suite |
| `SCANNER_TIMEOUT_MS` | Optional | No | Worker | `180000` | Per-scanner timeout + container kill |
| `SCANNER_MAX_OUTPUT_BYTES` | Optional | No | Worker | `16777216` | Output truncation/cap (16 MiB) |
| `SCANNER_CONTAINER_MEMORY` | Optional | No | Worker | `2048m` | Hard memory limit per scanner |
| `SCANNER_CONTAINER_CPUS` | Optional | No | Worker | `1.0` | CPU quota per scanner (matches 1 OCPU VM2) |
| `SCANNER_CONTAINER_PIDS_LIMIT` | Optional | No | Worker | `128` | Fork-bomb protection |
| `SCANNER_*_IMAGE` | Optional | No | Worker | Digest/tag pinned defaults | Rejects `:latest` / untagged images |

### 5.3 Enabling AI Remediation Later (Optional Future Upgrade)

AI stays off (`AI_PROVIDER=disabled`) at ₹0/month. If later approved with a provider billing quota, add `AI_PROVIDER=gemini` (or `openai`/`anthropic`) and `AI_API_KEY=...` to VM1's `.env.vm1` and recreate `api` (`docker compose -f deploy/oci/docker-compose.vm1.yml --env-file deploy/oci/.env.vm1 up -d api`).

---

## 6. Deployment Threat Review & Residual Risks

1. **Docker Socket Boundary (Critical Mitigation):** Mounting `/var/run/docker.sock` is effectively host-root equivalent on the host running Docker. Separating `worker` onto **VM2** ensures that even a container-escape compromise via `docker.sock` does **not** directly yield VM1's JWT keys, GitHub App private key, TLS certificates, or direct root shell on VM1. Residual risk: compromised VM2 still holds `MONGODB_ROOT_*`, `REDIS_PASSWORD`, and `INTERNAL_WORKER_AUTH_SECRET` in its environment; keep OS patches current and restrict SSH strictly.
2. **Database & Queue Authentication:** Local dev runs unauthenticated Mongo/Redis. Across two VMs over a VCN subnet, `docker-compose.vm1.yml` mandates MongoDB `--auth` + `--keyFile` and Redis `--requirepass`, eliminating unauthenticated access even from other hosts inside the same VCN.
3. **Internal Acquisition Listener (`4001`):** Protected by `INTERNAL_WORKER_AUTH_SECRET` HMAC-SHA256 signatures, `30s` timestamp tolerance, and Redis nonce replay rejection, plus bound solely to `${VM1_PRIVATE_IP}:4001` and firewalled to VM2's `/32` IP.
4. **TLS, Cookies & Rate Limiting:** Refresh tokens use `vs_refresh_token` (`HttpOnly`, `SameSite=Lax`, and `Secure=true` in `production`), which **requires HTTPS** on VM1. Caddy routing `/api/*` directly to `127.0.0.1:4000` avoids the double-proxy hop through `web` Nginx so Express `trust proxy = 1` resolves genuine client IPs for rate limiting.
5. **Scanner Containment:** Preserves `--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, non-root user, `:ro` workspace, `:rw` temp output, CPU/RAM/PID limits, startup orphan sweep, and `0700` extracted workspace cleanup.
6. **Workspace Disk Exhaustion:** VM2 ephemeral extraction directories live under `${WORKER_WORKSPACE_HOST_DIR}` (`60 GB` boot volume with `~40 GB` free); alert/clean if disk utilization exceeds `80%` and verify startup orphan cleanup logs.
7. **Secrets & Log Hygiene:** `.env.vm1`, `.env.vm2`, and `mongo-keyfile` stay on host (`chmod 600`/`400`), never committed; API error redaction and secret masking in scanner output remain active.

---

## 7. ARM64 Compatibility Audit & Evidence

| Component | Image / Dependency | ARM64 Status | Evidence Observed in Repo / Registry |
| :--- | :--- | :--- | :--- |
| **API & Worker Base** | `node:22-slim`, `node:22-alpine` | Supported (`linux/arm64`) | Official Docker Hub multi-arch images + lockfile verified below |
| **Web Reverse Proxy** | `nginxinc/nginx-unprivileged:1.27-alpine` | Supported (`linux/arm64`) | Official Docker Hub multi-arch image |
| **MongoDB** | `mongo:7` | Supported (`linux/arm64`) | `docker manifest inspect mongo:7` (`linux/arm64`) |
| **Redis** | `redis:7-alpine` | Supported (`linux/arm64`) | Official Docker Hub multi-arch Alpine image |
| **Password Hashing** | `argon2@0.45.2` | Prebuilt ARM64 binaries | Local `node_modules/.pnpm/argon2@0.45.2/.../prebuilds/linux-arm64/{argon2.armv8.glibc.node,argon2.armv8.musl.node}` |
| **Other Native Node Deps** | `pnpm-lock.yaml` (`esbuild`, `rollup`, `lightningcss`, `tailwindcss/oxide`, `msgpackr-extract`, `@pnpm/exe`) | Lockfile includes `linux-arm64` | Present in `pnpm-lock.yaml` optional platform packages |
| **Semgrep** | `returntocorp/semgrep:1.99.0` | Native `linux/arm64` | `docker manifest inspect` (`sha256:6b2c...` arm64/v8) |
| **Gitleaks** | `zricethezav/gitleaks:v8.21.2` | Native `linux/arm64` | `docker manifest inspect` (`sha256:3625...` arm64/v8) |
| **Trivy** | `aquasec/trivy:0.58.1` | Native `linux/arm64` | `docker manifest inspect` (`sha256:7f64...` arm64/v8) |
| **OSV-Scanner** | `ghcr.io/google/osv-scanner:v1.9.1` | Native `linux/arm64` | `docker manifest inspect` (`sha256:9f27...` arm64/v8) |

> [!NOTE]
> Native ARM64 execution **was not executed locally** because the local workstation is `x86_64`. On first deployment on VM1/VM2, verify ARM64 container builds and `diagnose-scanners.mjs` directly on the Ampere instances (Step 11 & Step 12 of the runbook). If `node:22-slim` npm install attempts source builds on ARM64, ensure `build-essential`/`python3` are present only if needed (currently `argon2` ships `linux-arm64` prebuilds).

---

## 8. Resource, Concurrency & Disk Estimates

### 8.1 Compute & Memory Estimates (Assumptions vs Measured Limits)

- **VM1 (1 OCPU / 6 GB RAM + 2 GB swap recommended):**
  - Caddy + OS: ~200 MB
  - `mongodb` (`--wiredTigerCacheSizeGB` default ~2.5 GB, or tune if needed): ~500 MB–1.2 GB idle/light load
  - `redis`: ~50–150 MB
  - `api` (Node.js 22): ~150–350 MB
  - `web` (Nginx unprivileged): ~20–50 MB
  - Estimated baseline total: **~1.0–2.0 GB RAM**, comfortably inside 6 GB, leaving burst headroom for archive streaming (`INTERNAL_ARCHIVE_MAX_BYTES=100 MiB`).
- **VM2 (1 OCPU / 6 GB RAM + 2 GB swap recommended):**
  - Docker Engine + OS: ~300–450 MB
  - `worker` (`WORKER_CONCURRENCY=1`): ~150–250 MB
  - Single active scanner sibling container: hard-capped at `SCANNER_CONTAINER_MEMORY=2048m` and `SCANNER_CONTAINER_CPUS=1.0`
  - Peak simultaneous RAM with `WORKER_CONCURRENCY=1`: **~2.75 GB**, leaving ~3.2 GB margin on 6 GB RAM.
  - **Do not raise `WORKER_CONCURRENCY` above `1`** on a 1 OCPU / 6 GB VM2 without testing memory/CPU saturation (2 parallel `2048m` scanners + archive extraction risks OOM/thrashing).

### 8.2 Measured Local Footprint & Boot Volume Allocation

Measured on local workstation prior to Task 122 deployment:
- `.scanner-cache` (offline Semgrep rules + Trivy DB + OSV zips): **~2.1 GB** (`1.9 GB` Trivy + `214 MB` OSV)
- 4 pulled scanner images: **~3.11 GB**
- Built `api`, `web`, `worker`, `mongo:7`, `redis:7-alpine` images: **~2.84 GB**
- Total static image/cache footprint: **~8.05 GB** (split across VM1's DB/app images vs VM2's worker/scanner cache & images).

Recommended OCI boot volume sizes (well under the **200 GB** Always Free total):
- **VM1 Boot Volume: 60 GB** (~1.5 GB images + OS + MongoDB/Redis data + staging backups -> `>45 GB` free).
- **VM2 Boot Volume: 60 GB** (~5.5 GB worker+scanner images + `2.1 GB` offline `.scanner-cache` + OS + ephemeral workspaces -> `>45 GB` free).
- Maintain an operational alert/cleanup threshold if root disk usage exceeds **80%** on either VM.

---

## 9. Health Checks, Graceful Shutdown & Observability

- **VM1 API**: `http://127.0.0.1:4000/api/v1/health/live` and `/api/v1/health/ready` (checks live `pingDatabase` + Redis `PING` + shutdown flag); container healthcheck probes `/health/ready`; `stop_grace_period: 20s`.
- **VM1 Web**: container healthcheck probes `http://127.0.0.1:8080/`.
- **VM1 MongoDB / Redis**: container healthchecks verify authenticated `rs.status().ok === 1` and authenticated `redis-cli ping`.
- **VM2 Worker**: healthcheck runs `node scripts/scanners/diagnose-scanners.mjs` (verifies Docker daemon socket accessibility, workspace permissions, pinned images, and offline scanner cache manifest); `WORKER_SHUTDOWN_GRACE_MS=10000` inside `stop_grace_period: 20s`.

---

## 10. Backup, Restore & Disaster Recovery Plan

### 10.1 Consistent MongoDB `rs0` Backup (VM1)

Run inside VM1's `mongodb` container using root credentials from `.env.vm1` (`--oplog` captures point-in-time writes during replica-set dump):

```bash
set -euo pipefail
source /path/to/vibeshield/deploy/oci/.env.vm1
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_DIR="/var/backups/vibeshield"
sudo install -d -m 0700 "$BACKUP_DIR"

docker compose -f deploy/oci/docker-compose.vm1.yml --env-file deploy/oci/.env.vm1 exec -T mongodb \
  mongodump \
    --username "$MONGODB_ROOT_USERNAME" \
    --password "$MONGODB_ROOT_PASSWORD" \
    --authenticationDatabase admin \
    --oplog \
    --gzip \
    --archive > "${BACKUP_DIR}/mongo-${STAMP}.archive.gz"

chmod 600 "${BACKUP_DIR}/mongo-${STAMP}.archive.gz"
```

### 10.2 Encryption & Off-VM Storage Requirement

Before real user data or repository findings exist, **never** store backups solely on VM1's boot volume:

1. Encrypt archives before leaving VM1 (`gpg --symmetric --cipher-algo AES256` or `age -p`).
2. Store off-VM copies via either:
   - Pulling the `.gpg`/`.age` file to another secure device via `scp`/`rsync`, or
   - Uploading to a private OCI Object Storage bucket (stays within the **20 GB** Always Free Object Storage allowance) using OCI CLI/pre-authenticated credentials `[REQUIRES USER APPROVAL]`, combined with periodic Always Free Boot Volume backups (up to **5** total backups allowed in home region).
3. Validate backups periodically by testing `gzip -t` and restoring into an isolated temporary Mongo container and running `countDocuments()` checks.

### 10.3 Restore & Multi-VM Recovery Order

1. **Stop writers first**: On VM2 stop `worker`, then on VM1 stop `api` (keep `mongodb` and `redis` up).
2. **Restore MongoDB** into VM1 (`mongorestore --drop --oplogReplay --gzip --archive`).
3. **Verify indexes / start VM1**: Start `api` on VM1 (`syncAllDatabaseIndexes()` runs automatically on startup) and verify `/api/v1/health/ready`.
4. **Recover VM2**: Start `worker` on VM2. On startup, the worker runs orphan scanner container/workspace cleanup; VM1's scan reconciler resets expired leases and `BullMQ` handles interrupted jobs per `WORKER_STALLED_INTERVAL` / `WORKER_MAX_STALLED_COUNT`.

---

## 11. Future Deployment Runbook (Not Executed)

Every step that allocates cloud infrastructure, edits account/billing/DNS settings, modifies host firewalls, or exposes public services requires explicit approval before execution. Run all commands **only after installing the noted prerequisites**.

1. **Verify OCI Tenancy & Eligibility `[REQUIRES USER APPROVAL]`**: Confirm your OCI Free Tier account is active in a home region without enabling Pay-As-You-Go billing.
2. **Verify Regional Ampere A1 Capacity `[REQUIRES USER APPROVAL]`**: Check Availability Domains for `VM.Standard.A1.Flex` capacity (`2 OCPUs`, `12 GB` RAM total).
3. **Plan VCN, Subnet & NSGs `[REQUIRES USER APPROVAL]`**: Create one VCN (NSGs act as the primary network boundary):
   - VM1 NSG: ingress TCP `80, 443` from `0.0.0.0/0`; TCP `22` from `<YOUR_IP>/32`; TCP `27017, 6379, 4001` from `VM2_PRIVATE_IP/32` only.
   - VM2 NSG: ingress TCP `22` from `<YOUR_IP>/32` only; egress to VM1 private subnet + internet HTTPS (for initial `apt`/Docker/scanner image pulls, later optional).
4. **Provision VM1 & VM2 `[REQUIRES USER APPROVAL]`**: Launch two Ubuntu 24.04 LTS `VM.Standard.A1.Flex` instances (`1 OCPU`, `6 GB RAM`, `60 GB` boot volume each); record `VM1_PRIVATE_IP`, `VM1_PUBLIC_IP`, and `VM2_PRIVATE_IP`.
5. **Configure SSH Hardening `[REQUIRES USER APPROVAL]`**: Use ED25519 key-only SSH (`PasswordAuthentication no`) before installing workloads.
6. **Install Base Tools, Docker, Swap, Caddy & Docker-Aware Firewall `[REQUIRES USER APPROVAL]`**:
   - **Prerequisites:** Fresh Ubuntu 24.04 LTS VMs with root/sudo access.
   - **Both VMs:** Install base utilities (`git`, `curl`, `openssl`, `netcat-openbsd`), **Docker Engine + `docker-compose-plugin`** (official Docker apt repository), and a `2 GB` swapfile; add your admin user to the `docker` group (`sudo usermod -aG docker "$USER"` and re-login).
   - **VM2 only:** Also install **Node.js >= 22** (required to run `scripts/scanners/provision-scanners.mjs` cleanly without `pnpm`) and record `DOCKER_GID=$(getent group docker | cut -d: -f3)`.
   - **VM1 only:** Install **Caddy**, configure host UFW for `INPUT` rules only (`22` from `<YOUR_IP>/32`, `80/443` from `0.0.0.0/0`), verify Docker's exact backend (`docker info --format '{{.FirewallBackend.Driver}}'`), preview the **matching** firewall script with `--dry-run`, apply it with `--confirm-backend <iptables|nftables>`, and install **only the matching** systemd unit ([vibeshield-vm1-firewall-iptables.service.example](../deploy/oci/firewall/vibeshield-vm1-firewall-iptables.service.example) OR [vibeshield-vm1-firewall-nftables.service.example](../deploy/oci/firewall/vibeshield-vm1-firewall-nftables.service.example)):
     ```bash
     # Prerequisite: Docker running on VM1; inspect default NIC via: ip route show default
     docker info --format '{{.FirewallBackend.Driver}}'

     # Example for Docker driver = "iptables":
     sudo ./deploy/oci/firewall/apply-vm1-iptables.sh \
       --iface <VM1_NIC> --vm1-ip <VM1_PRIVATE_IP> --vm2-ip <VM2_PRIVATE_IP> --confirm-backend iptables --dry-run
     sudo ./deploy/oci/firewall/apply-vm1-iptables.sh \
       --iface <VM1_NIC> --vm1-ip <VM1_PRIVATE_IP> --vm2-ip <VM2_PRIVATE_IP> --confirm-backend iptables
     ```
7. **Prepare VM1 Control Plane Config**:
   - **Prerequisites:** `git`, `openssl`, and cloned repository on VM1 (Step 6).
   - Generate `/opt/vibeshield/mongo-keyfile` (`sudo install -d -m 0750 /opt/vibeshield && openssl rand -base64 756 | sudo tee /opt/vibeshield/mongo-keyfile >/dev/null && sudo chmod 400 /opt/vibeshield/mongo-keyfile`).
   - Copy `deploy/oci/.env.vm1.example` -> `deploy/oci/.env.vm1`, populate fresh `openssl rand -hex` secrets/passwords (keeping `AI_PROVIDER=disabled`), and run `chmod 600 deploy/oci/.env.vm1`.
8. **Prepare VM2 Offline Scanner Cache & Worker Config**:
   - **Prerequisites:** Step 6 completed on VM2 (`docker` running, user in `docker` group, `node >= 22`, `git`), cloned repository, and VM1 credentials copied securely into `deploy/oci/.env.vm2` (`chmod 600`, `WORKER_CONCURRENCY=1`).
   - Create host workspace and cache directories (never default to `<REPO_ROOT>/.scanner-cache`; `scripts/scanners/provision-scanners.mjs` rejects sub-path overrides outside `SCANNER_CACHE_DIR`):
     ```bash
     sudo install -d -m 0700 -o 1000 -g 1000 /var/lib/vibeshield/workspaces
     sudo install -d -m 0755 -o "$USER" -g "$USER" /var/lib/vibeshield/scanner-cache

     SCANNER_CACHE_DIR=/var/lib/vibeshield/scanner-cache \
     SCANNER_TRIVY_CACHE_DIR=/var/lib/vibeshield/scanner-cache/trivy-cache \
     SCANNER_OSV_LOCAL_DB_DIR=/var/lib/vibeshield/scanner-cache/osv-db \
     SCANNER_SEMGREP_RULES_DIR=/var/lib/vibeshield/scanner-cache/semgrep-rules \
     SCANNER_PROVISION_MANIFEST_PATH=/var/lib/vibeshield/scanner-cache/provision-manifest.json \
     node scripts/scanners/provision-scanners.mjs --cache-dir /var/lib/vibeshield/scanner-cache

     # Lock cache ownership to root while keeping files readable by UID 1000 worker & :ro scanners
     sudo chown -R root:root /var/lib/vibeshield/scanner-cache
     sudo chmod -R a+rX,go-w /var/lib/vibeshield/scanner-cache

     # Verify expected manifest & offline DB layout at exact Compose host mount path
     SCANNER_CACHE_DIR=/var/lib/vibeshield/scanner-cache \
     SCANNER_TRIVY_CACHE_DIR=/var/lib/vibeshield/scanner-cache/trivy-cache \
     SCANNER_OSV_LOCAL_DB_DIR=/var/lib/vibeshield/scanner-cache/osv-db \
     SCANNER_SEMGREP_RULES_DIR=/var/lib/vibeshield/scanner-cache/semgrep-rules \
     SCANNER_PROVISION_MANIFEST_PATH=/var/lib/vibeshield/scanner-cache/provision-manifest.json \
     node scripts/scanners/provision-scanners.mjs --cache-dir /var/lib/vibeshield/scanner-cache --verify-only
     ```
9. **Configure DNS & TLS `[REQUIRES USER APPROVAL]`**:
   - **Prerequisites:** Caddy installed (Step 6), domain registrar access.
   - Point your domain's `A` record to `VM1_PUBLIC_IP`, copy `deploy/oci/Caddyfile.example` to `/etc/caddy/Caddyfile` with your domain, update `CORS_ORIGIN=https://<your-domain>` (and `GITHUB_CALLBACK_URL` if enabled) in `deploy/oci/.env.vm1`, and reload Caddy.
10. **Build & Start Application `[REQUIRES USER APPROVAL]`**:
    - **Prerequisites:** Steps 7–9 completed on VM1 and VM2; `docker compose` plugin installed.
    - On VM1: `docker compose -f deploy/oci/docker-compose.vm1.yml --env-file deploy/oci/.env.vm1 up -d --build`
    - On VM2: `docker compose -f deploy/oci/docker-compose.vm2.yml --env-file deploy/oci/.env.vm2 up -d --build`
11. **Verify Firewall Rules & Positive/Negative Network Isolation (VM1 & External)**:
    - **Prerequisites:** Stack running (Step 10) and `netcat-openbsd`/`ss` installed (Step 6).
    - **Inspect VM1 bindings & rules:** `sudo ss -lntp` (`4000` and `8080` bound only on `127.0.0.1`; `27017`, `6379`, `4001` bound only on `VM1_PRIVATE_IP`) and `sudo iptables -L DOCKER-USER -n -v --line-numbers` (for Docker `iptables` backend) or `sudo nft list table inet vibeshield_vm1_filter` (for Docker `nftables` backend). Confirm protected-port rules (`27017`, `6379`, `4001`) appear **above** any `RELATED,ESTABLISHED` / `established,related` return rule.
    - **Positive check from VM2:** `nc -zv -w 3 "$VM1_PRIVATE_IP" 27017 6379 4001` succeeds.
    - **Negative verification (MANDATORY):** From an **unauthorized source** (external workstation targeting `VM1_PUBLIC_IP`, and an unauthorized third host in the VCN if any), verify `nc -zv -w 3 "$VM1_PUBLIC_IP" 27017 6379 4001 4000 8080` and `nc -zv -w 3 "$VM1_PRIVATE_IP" 27017 6379 4001` **all fail/time out**.
12. **Verify Runtime Health & ARM64 Readiness**:
    - **Prerequisites:** `curl` and `docker` available.
    - On VM1: verify `docker compose -f deploy/oci/docker-compose.vm1.yml --env-file deploy/oci/.env.vm1 ps` shows `mongodb`, `redis`, `api`, and `web` healthy (`mongodb-init` exited `0`) and `curl -fsS https://<your-domain>/api/v1/health/ready` returns `200`.
    - On VM2: verify `worker` shows `healthy` and `docker compose -f deploy/oci/docker-compose.vm2.yml --env-file deploy/oci/.env.vm2 exec worker node scripts/scanners/diagnose-scanners.mjs` reports `READY` (proves UID `1000` container reads `:ro` `/app/.scanner-cache/provision-manifest.json` cleanly on ARM64).
13. **Configure & Run Authorized Repo Scan `[REQUIRES USER APPROVAL]`**: Register the first user, create an organization, connect GitHub App credentials (if enabled) or test an authorized repository scan, and observe VM2 logs (`worker` claiming lease, acquiring archive over `:4001`, launching networkless scanner containers).
14. **Verify Findings, Reports & Cleanup**: Confirm findings persist per organization, export JSON/SARIF/CSV reports, and verify zero leftover scanner containers (`docker ps -a --filter label=vibeshield.managed=true`) or stale temp directories under `/var/lib/vibeshield/workspaces`.
15. **Verify Off-VM Backup & Restore Drill**: Run Section 10.1 `mongodump`, encrypt and copy off-VM (do not treat VM1-local backups as durable), and validate the archive against a temporary Mongo container before storing real user data.
16. **Ongoing Maintenance**: Monitor disk utilization (`<80%`), verify systemd firewall rules remain active after kernel/Docker upgrades, monitor idle utilization against OCI's 7-day reclamation policy, and apply rolling updates (`git pull` + Compose `--build` on VM1 then VM2).

---

## 12. Verification Boundaries & Status Distinctions

Neither high availability nor production readiness is claimed from local preparation alone:

- **Locally verified facts:** Static validation (`config --quiet`) for VM1, VM2, and local Compose files; local two-project boot smoke test verifying `mongo:7` first-init (`--auth --keyFile --replSet rs0`), Redis `--requirepass --maxmemory-policy noeviction`, API readiness (`/health/live`, `/health/ready`), web delivery, and worker health check on `x86_64`; `provision-scanners.mjs` path-containment and temp-directory layout tests; firewall script bash syntax, `--dry-run`, fail-closed backend detection, systemd unit template tests, and isolated local network-namespace (`unshare -Urn`) kernel packet-filtering tests (iptables & nftables); Prettier, ESLint, TypeScript build/typecheck, and unit tests.
- **Officially documented provider & Docker behavior:** OCI Always Free Ampere A1 limits (1,500 OCPU-hours / 9,000 GB-hours/month, 200 GB volumes, 5 backups, 20 GB Object Storage, 7-day idle reclamation); Docker `DOCKER-USER` vs UFW `FORWARD` bypass and nftables `priority filter - 1` hook behavior; `mongo:7` entrypoint initdb path checks (`WiredTiger`, `journal`, `local.0`, `storage.bson`); multi-arch `linux/arm64` scanner & DB manifests.
- **Planning estimates:** VM1/VM2 RAM headroom (`~1–2 GB` VM1 baseline, `~2.75 GB` VM2 peak with `WORKER_CONCURRENCY=1`), 60 GB boot volume headroom, and `$0`/₹0 monthly billing assuming continuous Free Tier compliance.
- **Future checks requiring physical OCI VMs:** Native `linux/arm64` container builds and runtime `diagnose-scanners.mjs`; actual two-VM OCI VCN routing; VM1 `iptables`/`nftables` enforcement + external negative port scan verification; Caddy Let's Encrypt issuance; end-to-end scan across physical VMs; real `mongodump` off-VM backup/restore drill.
- **Steps requiring explicit user approval:** All OCI tenancy/VM/VCN/NSG provisioning, firewall modifications on real hosts, DNS record edits, Caddy public TLS exposure, and any future paid AI/cloud upgrades.
