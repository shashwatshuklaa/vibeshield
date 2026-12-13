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

### Reverse Proxy, Cookies, and HTTPS

- `apps/api` sets refresh-token cookies with `Secure` when `NODE_ENV=production` and `SameSite=Lax` scoped to `${API_PREFIX}/auth`.
- Terminate TLS at your reverse proxy and forward `Host`, `X-Real-IP`, `X-Forwarded-For`, and `X-Forwarded-Proto`.
- `GITHUB_CALLBACK_URL` **must** use `https://` when `NODE_ENV=production` (enforced at startup).

### Optional Integrations

- **GitHub App**: If any `GITHUB_*` variable is set, all seven required keys (`GITHUB_APP_ID`, `GITHUB_APP_SLUG`, `GITHUB_APP_PRIVATE_KEY`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GITHUB_WEBHOOK_SECRET`, `GITHUB_CALLBACK_URL`) must be present and valid.
- **AI Remediation**: Set `AI_PROVIDER` (`openai` or `anthropic`), `AI_API_KEY`, and `AI_MODEL` when enabling AI-assisted vulnerability analysis.
- **Email Delivery**: Set `EMAIL_PROVIDER=resend`, `RESEND_API_KEY`, and `EMAIL_FROM` for invitation/notification emails.

---

## 4. Scanner Image & Offline Database Provisioning

Before starting `worker` in `SCANNER_EXECUTION_MODE=docker`, provision the pinned scanner images, offline Trivy/OSV vulnerability databases, and local Semgrep ruleset:

```bash
pnpm scanners:provision
pnpm scanners:diagnose
```

For Docker Compose deployments using the `scanner_cache` named volume, copy `.scanner-cache` into the `scanner_cache` volume or bind-mount your provisioned `.scanner-cache` directory read-only into `worker` at `/app/.scanner-cache`.

The worker container healthcheck runs `node scripts/scanners/diagnose-scanners.mjs` and reports unhealthy if Docker, any configured scanner image, offline database, or the Semgrep ruleset is missing or mismatched.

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

## 6. Database Initialization & Health Endpoints

- **Automatic index synchronization**: On startup, `apps/api` connects to MongoDB and runs `syncAllDatabaseIndexes()` across all 33 Mongoose models before binding HTTP ports. Startup fails loudly if any index fails to synchronize.
- **Liveness** (`GET /api/v1/health/live`): Returns `200` when the Node.js HTTP process is responsive (independent of database state).
- **Readiness** (`GET /api/v1/health/ready`): Returns `200` only when MongoDB is connected and (when `REDIS_REQUIRED=true`) Redis/BullMQ is connected; otherwise returns `503`.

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
```

Run real isolated Docker scanner smoke tests (requires `pnpm scanners:provision`):

```bash
pnpm scanners:smoke
```

## 9. Backup, Recovery, and Known Limitations

- **Backups**: Back up the `mongodb_data` volume (using `mongodump` on a consistent snapshot) and `redis_data` (`appendonly.aof` / RDB snapshots). Store backups encrypted off-host.
- **Worker Docker socket**: `SCANNER_EXECUTION_MODE=docker` requires `worker` to access `/var/run/docker.sock` to launch isolated sibling containers (`--network=none`). For stricter host isolation in multi-tenant environments, run `worker` against a dedicated rootless Docker daemon or DinD sidecar.
- **Zero-downtime rotation**: Rotate `JWT_ACCESS_SECRET` and `INTERNAL_WORKER_AUTH_SECRET` during maintenance windows; `GITHUB_WEBHOOK_SECRET_PREVIOUS` supports zero-downtime GitHub webhook secret rotation.
