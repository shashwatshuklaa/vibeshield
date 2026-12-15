# VibeShield Production Deployment Guide

This guide covers deploying VibeShield (`apps/web`, `apps/api`, and `workers/security-worker`) with MongoDB (replica set), Redis/BullMQ, and the isolated Docker scanner runtime.

---

## 1. Architecture Overview

| Service | Container / Process | Network Exposure | Role |
| --- | --- | --- | --- |
| `web` | Nginx (`nginxinc/nginx-unprivileged`, port `8080`) | Public (behind TLS reverse proxy) | Serves the React SPA and proxies `/api/` to `api:4000` |
| `api` | Node.js 22 (`apps/api/dist/server.js`, port `4000`, internal `4001`) | Internal Docker network only | Public REST API, webhook receiver, internal worker acquisition API, outbox & schedule dispatchers |
| `worker` | Node.js 22 (`workers/security-worker/dist/worker.js`) | Internal Docker network only | Consumes BullMQ `vibeshield-v1-scan-jobs`, fetches archives via `api:4001`, executes Semgrep/Gitleaks/Trivy/OSV in isolated containers |
| `mongodb` | MongoDB 7 (`--replSet rs0`) | Internal Docker network only | Primary persistent store; replica set required for multi-document transactions |
| `redis` | Redis 7 (`--appendonly yes`) | Internal Docker network only | BullMQ queue transport, rate limiting, and internal HMAC nonce replay protection |

**Security boundaries:**
- `mongodb`, `redis`, and `api` internal port `4001` are **never** published to the host.
- `api` and `web` **never** mount `/var/run/docker.sock`.
- Only `worker` mounts `/var/run/docker.sock` to spawn sibling scanner containers, which run with `--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, and non-root UIDs.

---

## 2. Prerequisites

1. **Docker Engine & Docker Compose v2** (`docker compose version`)
2. **TLS-terminating reverse proxy** (Caddy, Traefik, Nginx, or cloud load balancer) in front of `web:8080`
3. **Host disk space** for MongoDB, Redis, and `.scanner-cache` (at least 10 GB recommended for Trivy/OSV offline vulnerability databases and scanner images)

---

## 3. Environment Configuration

Copy `.env.example` to `.env` and populate all production secrets:

```bash
cp .env.example .env
```

### Required Production Variables

- `NODE_ENV=production`
- `CORS_ORIGIN`: Exact HTTPS frontend origin(s), comma-separated (e.g., `https://vibeshield.example.com`). Do **not** leave the `http://localhost:5173` default in production.
- `MONGODB_URI`: MongoDB replica-set URI (e.g., `mongodb://mongodb:27017/vibeshield?replicaSet=rs0`).
- `REDIS_URL`: Redis connection URL (e.g., `redis://redis:6379`).
- `QUEUE_ENABLED=true` and `REDIS_REQUIRED=true`
- `JWT_ACCESS_SECRET`: Random secret, minimum 32 characters (`openssl rand -hex 32`).
- `INTERNAL_API_ENABLED=true` and `INTERNAL_WORKER_AUTH_SECRET`: Random HMAC secret, minimum 32 characters (`openssl rand -hex 32`), shared between `api` and `worker`.
- `INTERNAL_API_BASE_URL=http://api:4001` (for `worker` inside Docker Compose).
- `WORKER_WORKSPACE_HOST_DIR`: Absolute non-root host directory path bind-mounted into `worker` at `/tmp/vibeshield-worker` (must exist on host, be owned by UID `1000` (`node` in worker container), and must **not** be a symlink or group/world-writable). Example setup: `install -d -m 0700 -o 1000 -g 1000 /var/lib/vibeshield/workspaces`.
- `SCANNER_CACHE_HOST_DIR`: Absolute non-root host directory path containing provisioned offline caches and `provision-manifest.json`, bind-mounted read-only into `worker` at `/app/.scanner-cache`.
- `DOCKER_GID`: Numeric group ID owning `/var/run/docker.sock` on the Docker host (e.g. `stat -c '%g' /var/run/docker.sock`; Compose defaults to `989`).

### Reverse Proxy, Cookies, and HTTPS

- `apps/api` sets refresh-token cookies with `Secure` when `NODE_ENV=production` and `SameSite=Lax` scoped to `${API_PREFIX}/auth`.
- Terminate TLS at your reverse proxy and forward `Host`, `X-Real-IP`, `X-Forwarded-For`, and `X-Forwarded-Proto`.
- `GITHUB_CALLBACK_URL` **must** use `https://` when `NODE_ENV=production` (enforced at startup).

### Optional Integrations

- **GitHub App**: If any `GITHUB_*` variable is set, all seven required keys (`GITHUB_APP_ID`, `GITHUB_APP_SLUG`, `GITHUB_APP_PRIVATE_KEY`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GITHUB_WEBHOOK_SECRET`, `GITHUB_CALLBACK_URL`) must be present and valid.
- **AI Remediation**: Set `AI_PROVIDER` (`openai` or `anthropic`), `AI_API_KEY`, and `AI_MODEL` when enabling AI-assisted vulnerability analysis.
- **Email Delivery**: Set `EMAIL_PROVIDER=resend`, `RESEND_API_KEY`, and `EMAIL_FROM` for invitation/notification emails.

---

## 4. Scanner Image, Shared Workspace & Offline Database Provisioning

Before starting `worker` in `SCANNER_EXECUTION_MODE=docker`, provision the pinned scanner images, offline Trivy/OSV vulnerability databases, and local Semgrep ruleset:

```bash
pnpm scanners:provision
pnpm scanners:diagnose
```

### Container-to-Host Shared Workspace & Cache Architecture

In Docker Compose deployments, `worker` invokes sibling scanner containers through `/var/run/docker.sock` on the **host Docker daemon**. The host daemon resolves `--mount=type=bind,src=...` paths on the **host filesystem**, not inside the `worker` container's filesystem:

1. **Shared Workspace Mount (`WORKER_WORKSPACE_DIR` <-> `WORKER_WORKSPACE_HOST_DIR`):**
   - `worker` extracts untrusted repository archives into isolated `0700` per-scan directories and allocates separate `0700` per-execution `/output` and ephemeral Trivy DB directories under `WORKER_WORKSPACE_DIR` (`/tmp/vibeshield-worker`).
   - Docker Compose bind-mounts `${WORKER_WORKSPACE_HOST_DIR}:/tmp/vibeshield-worker:rw`.
   - Before invoking `docker run`, `worker` verifies non-symlink/containment constraints (`lstat`, `realpath`, no `..`, no commas/control characters) and translates `/tmp/vibeshield-worker/...` to `${WORKER_WORKSPACE_HOST_DIR}/...`.
2. **Offline Cache Mount (`SCANNER_CACHE_DIR` <-> `SCANNER_CACHE_HOST_DIR`):**
   - Docker Compose bind-mounts `${SCANNER_CACHE_HOST_DIR}:/app/.scanner-cache:ro`.
   - `worker` translates `/app/.scanner-cache/semgrep-rules`, `trivy-cache`, and `osv-db` into `${SCANNER_CACHE_HOST_DIR}/...` when mounting read-only caches into scanner containers.
3. **Scanner Container Isolation Boundaries:**
   - Source code is mounted read-only at `/workspace` (`dst=/workspace,readonly`).
   - Scanner reports are written strictly to a separate per-execution `0700` directory mounted at `/output`, which is removed on success, failure, timeout, cancellation, and startup orphan sweeps (`vs-scanner-out-*`, `vs-trivy-db-*`).
   - Every scanner container runs with `--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--pids-limit`, `--memory`, `--cpus`, scrubbed subprocess environment variables, non-root `--user`, and **never** mounts `/var/run/docker.sock`.
4. **Docker Socket Permissions & Security Implications:**
   - Mounting `/var/run/docker.sock` into `worker` grants container-creation access on the host Docker daemon (`DOCKER_GID` via `group_add`). Treat `worker` as a privileged control-plane boundary: never expose ports on `worker`, never share its filesystem with `api`/`web`, and keep repository untrusted code strictly confined to `--network=none --read-only` sibling scanner containers.

The worker container healthcheck runs `node scripts/scanners/diagnose-scanners.mjs` and reports unhealthy (`NOT_READY`) if Docker, any pinned image, offline database, Semgrep ruleset, or required container-to-host path mapping (`WORKER_WORKSPACE_HOST_DIR` / `SCANNER_CACHE_HOST_DIR`) is missing or invalid.

---

## 5. Build and Start with Docker Compose

Validate configuration and build images:

```bash
docker compose config
docker compose build
```

Start the stack:

```bash
docker compose up -d
```

Check container status and health:

```bash
docker compose ps
```

---

## 6. Database Initialization, Health Endpoints & Observability

- **Automatic index synchronization**: On startup, `apps/api` connects to MongoDB and runs `syncAllDatabaseIndexes()` across all 33 Mongoose models before binding HTTP ports. Startup fails loudly if any index fails to synchronize.
- **Liveness** (`GET /api/v1/health/live`): Returns `200` when the Node.js HTTP process is responsive (independent of database state).
- **Readiness** (`GET /api/v1/health/ready`): Returns `200` only when MongoDB responds to a live ping (`pingDatabase`), required Redis responds to `PING`, and the API is not shutting down; otherwise returns `503`.
- **Metrics** (`GET /api/v1/health/metrics`): Returns non-sensitive in-process API request/latency/error counts, process memory, and BullMQ queue depth counts.

See [PERFORMANCE_AND_RELIABILITY.md](./PERFORMANCE_AND_RELIABILITY.md) for detailed worker concurrency, queue retry/timeout defaults, scanner resource bounds, graceful shutdown, benchmarks, and operational troubleshooting.

---

## 7. GitHub Actions CI Security Gate

The template workflow at `.github/workflows/vibeshield-security-gate.yml` uses:
- `permissions: { contents: read }` (least privilege)
- `pull_request` (never `pull_request_target`)
- An explicit fork-PR guard (`github.event.pull_request.head.repo.full_name == github.repository`) so fork PRs without `secrets.VIBESHIELD_CI_TOKEN` are skipped cleanly rather than failing.

Configure repository variables (`VIBESHIELD_ENABLED=true`, `VIBESHIELD_API_URL`, `VIBESHIELD_ORG_ID`, `VIBESHIELD_PROJECT_ID`) and repository secret `VIBESHIELD_CI_TOKEN` in GitHub Settings.

---

## 8. End-to-End Acceptance & Scanner Smoke Verification

Run the automated end-to-end acceptance suite (spins up ephemeral MongoDB replica set and Redis containers via Docker, boots the real API, internal acquisition proxy, outbox/schedule/notification dispatchers, and BullMQ security worker with deterministic mocks for external GitHub/AI providers):

```bash
pnpm run test:e2e
pnpm run test:e2e:docker
```

Run real isolated Docker scanner smoke tests (requires `pnpm scanners:provision`):

```bash
pnpm scanners:smoke
```

## 9. Troubleshooting, Backup, and Known Limitations

- **Troubleshooting `worker` Docker scanner mounts**:
  - **`docker-workspace-host-mapping` / `docker-cache-host-mapping` failed**: Ensure `WORKER_WORKSPACE_DIR` + `WORKER_WORKSPACE_HOST_DIR` and `SCANNER_CACHE_DIR` + `SCANNER_CACHE_HOST_DIR` are all set to absolute non-root paths without commas, `..`, or NUL bytes.
  - **`WORKSPACE_CONTAINMENT_ERROR` on startup**: Ensure `WORKER_WORKSPACE_HOST_DIR` exists on the host, is **not** a symlink, is owned by UID `1000` (matching `USER node` inside `worker`), and has restrictive permissions (`0700` or `0755`, not group/world writable without sticky bit).
  - **`permission denied` on `/var/run/docker.sock`**: Check `stat -c '%g' /var/run/docker.sock` on the host and set `DOCKER_GID` in `.env` accordingly.
  - **`bind source path does not exist` from host Docker**: Verify `${WORKER_WORKSPACE_HOST_DIR}` and `${SCANNER_CACHE_HOST_DIR}` point to the real paths on the Docker daemon host (not paths valid only inside another container).
- **Backups**: Back up the `mongodb_data` volume (using `mongodump` on a consistent snapshot) and `redis_data` (`appendonly.aof` / RDB snapshots). Store backups encrypted off-host.
- **Worker Docker socket (residual risk)**: `SCANNER_EXECUTION_MODE=docker` requires `worker` to access `/var/run/docker.sock` to launch isolated sibling containers (`--network=none`). Because host Docker socket access is equivalent to host root control over Docker, run `worker` on dedicated single-purpose hosts, or against a dedicated rootless Docker daemon / isolated DinD runtime for multi-tenant isolation (note: if running Docker-in-Docker on another host/container, `WORKER_WORKSPACE_HOST_DIR` must still match the path namespace visible to that target Docker daemon).
- **Zero-downtime rotation**: Rotate `JWT_ACCESS_SECRET` and `INTERNAL_WORKER_AUTH_SECRET` during maintenance windows; `GITHUB_WEBHOOK_SECRET_PREVIOUS` supports zero-downtime GitHub webhook secret rotation.
