# VibeShield Performance and Reliability Architecture

This document summarizes the performance, reliability, observability, graceful shutdown, and operational configuration of VibeShield (`apps/api`, `apps/web`, `workers/security-worker`, `@vibeshield/database`, `@vibeshield/queue`).

---

## 1. Architecture & Isolation Preserved

VibeShield runs as a modular monolith across three runtime containers (`web`, `api`, `worker`) backed by MongoDB (replica set `rs0`) and Redis/BullMQ:
- **Tenant scoping**: Every API query, aggregation, and transaction enforces `organizationId` scoping and organization-level mutation locks (`acquireOrganizationMutationLock`).
- **Scanner sandbox preservation**: Sibling scanner containers launched by `worker` in `SCANNER_EXECUTION_MODE=docker` continue to enforce `--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, non-root `--user`, `--pids-limit`, `--memory`, `--cpus`, `--tmpfs`, read-only `/workspace`, separately writable `/output`, scrubbed subprocess environment, explicit host-path translation, and symlink/traversal protections. Scanner containers never receive `/var/run/docker.sock`.

---

## 2. API & Database Performance

- **Authentication & org authorization hot path**:
  - `apps/api/src/modules/auth/auth.service.ts` (`authenticateAccessToken`) runs `findActiveSessionByIdAndUserId` and `findActiveUserById` in parallel (`Promise.all`) with `.select(...)` and `.lean()`.
  - `apps/api/src/modules/organizations/organization.service.ts` (`resolveOrganizationAuth`) runs `findActiveMembership` and `findOrganizationById` in parallel with `.select(...)` and `.lean()`.
- **Bounded pagination & projections**:
  - `page` query parameters across findings, scan occurrences, members, and invitations are bounded (`max(10_000)`); `limit` is capped (`<= 100`).
  - `listMembersPaged` (`organization-team.service.ts`) executes `$lookup` + `$match` + `$facet` pagination inside MongoDB rather than loading all organization memberships and users into Node.js memory.
  - Read-only stores across `projects`, `organizations`, `github`, `ci`, `notifications`, `reports`, and `scans` use `.lean()`, tight `.select(...)` projections, and bounded `.limit(...)` caps.
  - Report generation (`report.service.ts`) removes duplicate `ProjectModel` reads and replaces full occurrence list hydration in `SCAN_EXECUTION` with `countDocuments`.
- **Compound indexes**:
  - `ScanModel`: `scans_org_project_created_idx` (`{ organizationId: 1, projectId: 1, createdAt: -1, _id: -1 }`) and `scans_org_project_status_created_idx` (`{ organizationId: 1, projectId: 1, status: 1, createdAt: -1, _id: -1 }`).
  - `VulnerabilityFindingModel`: `vuln_findings_org_project_last_seen_idx` (`{ organizationId: 1, projectId: 1, lastSeenAt: -1, _id: -1 }`) and `vuln_findings_org_project_severity_last_seen_idx` (`{ organizationId: 1, projectId: 1, severity: 1, lastSeenAt: -1, _id: -1 }`).
  - `ScanFindingOccurrenceModel`: `scan_occurrences_org_scan_id_idx` (`{ organizationId: 1, scanId: 1, _id: 1 }`).
- **Transactional batching**:
  - `persistScanFindingsWithLease` (`packages/database/src/scans/scan-findings.ts`) chunks `VulnerabilityFindingModel.bulkWrite` and `ScanFindingOccurrenceModel.bulkWrite` in batches of `250` operations inside the MongoDB transaction to stay safely below the 16 MiB BSON command limit on large scans.

---

## 3. Background Jobs, Worker Concurrency & Scanner Reliability

### Worker & Queue Configuration Defaults

| Variable | Default | Valid Range | Purpose |
| --- | --- | --- | --- |
| `WORKER_CONCURRENCY` | `2` | `1..50` | Concurrent BullMQ scan jobs per worker process |
| `WORKER_LOCK_DURATION` | `75000` (75s) | `5000..600000` | BullMQ job lock duration (must exceed `WORKER_LEASE_DURATION_MS`) |
| `WORKER_STALLED_INTERVAL` | `30000` (30s) | `5000..600000` | BullMQ stalled-job check interval |
| `WORKER_MAX_STALLED_COUNT` | `2` | `0..10` | Max stalled recoveries before failing job |
| `WORKER_MAX_STARTED_ATTEMPTS` | `5` | `1..20` | Hard BullMQ start limit |
| `WORKER_LEASE_DURATION_MS` | `60000` (60s) | `5000..600000` | MongoDB scan worker lease duration |
| `WORKER_HEARTBEAT_INTERVAL_MS` | `20000` (`floor(lease/3)`) | `500..180000` | Lease renewal interval (must be `< lease/2`) |
| `WORKER_SHUTDOWN_GRACE_MS` | `10000` (10s) | `500..120000` | Graceful close timeout before forced worker close |
| `QUEUE_DEFAULT_ATTEMPTS` | `3` | `1..20` | Default BullMQ job attempts |
| `QUEUE_BACKOFF_DELAY_MS` | `1000` (1s) | `100..60000` | Exponential retry base delay |
| `SCANNER_TIMEOUT_MS` | `180000` (3m) | `1000..1800000` | Per-scanner execution timeout |
| `SCANNER_MAX_OUTPUT_BYTES` | `16777216` (16 MiB) | `65536..104857600` | Max captured stdout/stderr/report bytes |
| `SCANNER_CONTAINER_MEMORY` | `2048m` | Docker size | Per-scanner container memory limit |
| `SCANNER_CONTAINER_CPUS` | `1.0` | Decimal > 0 | Per-scanner container CPU quota |
| `SCANNER_CONTAINER_PIDS_LIMIT` | `128` | `16..2048` | Per-scanner container PID limit |

### Scanner Container Lifecycle & Cleanup
- Every isolated scanner container receives a unique managed name (`vs-scan-<16hex>`) and label (`vibeshield.managed=true`).
- On **timeout**, **cancellation/abort** (lease loss, scan cancel, worker shutdown), or **output-limit overflow**, `defaultScannerCommandExecutor` terminates the `docker run` CLI subprocess AND executes `docker rm -f <containerName>` (5s timeout) so the container in `dockerd` does not outlive the job or race with `/output` cleanup.
- On **worker startup** in Docker mode, `cleanupOrphanedDockerContainers` sweeps `vibeshield.managed=true` containers older than `WORKER_LEASE_DURATION_MS + 10000` ms, alongside `cleanupOrphanedWorkspaces` (including `vs-scanner-out-*` and `vs-trivy-db-*` scratch directories).
- On **worker shutdown**, active executions are aborted via `shutdownSignal`, `closeWorkerWithGrace` drains active jobs, `cleanupActiveDockerContainers` force-removes any remaining tracked containers, workspace ownership leases are released, and MongoDB/Redis connections close cleanly.
- **Disk-space protection**: `checkSufficientDiskSpace` (`statfs`) enforces at least `128 MiB` free before repository archive extraction and `dbSize + metaSize + 16 MiB` free before preparing ephemeral Trivy database copies.
- **Trivy DB optimization**: `prepareEphemeralTrivyDbCopy` computes the source SHA-256 in a single read pass during streaming copy, followed by destination SHA-256 verification.

---

## 4. Frontend Performance

- **Route-level code splitting & vendor chunking**: `apps/web/src/App.tsx` lazy-loads all route pages (`React.lazy` + `Suspense`), and `apps/web/vite.config.ts` splits `vendor-react`, `vendor-query`, `vendor-charts` (`recharts`), and `vendor-icons`. Entry JS size dropped from `853.19 kB` (`234.37 kB` gzip) to `69K` (`index-*.js`), and `recharts` (`380K`) is only fetched when visiting `OverviewPage`.
- **N+1 elimination**: `ProjectsPage` reads repository linkage and latest scan status from the shared `useOrganizationSecurityPostureQuery` cache instead of spawning 2 queries + polling loops per project row.
- **Debounced filters & smooth pagination**: Search inputs (`ProjectsPage`, `FindingsPage`, `SettingsPage`) are debounced (`250ms`), paginated queries use `keepPreviousData`, `OverviewPage` disables Recharts re-animation on 5s posture polls, `ScanDetailPage` invalidates occurrences/findings upon terminal scan completion, and `downloadSecurityReport` uses `apiFetchResponse` with single-flight 401 token refresh.
- **Nginx delivery**: `apps/web/nginx.conf` enables gzip compression, immutable 1-year caching for `/assets/`, `no-cache` for `index.html`, and `proxy_buffering off` / `proxy_read_timeout 300s` for `/api/`.

---

## 5. Health Checks, Shutdown & Observability

- **Liveness** (`GET /api/v1/health/live` & `/api/v1/health`): Returns `200` when the HTTP process is responsive.
- **Readiness** (`GET /api/v1/health/ready`): Returns `503` immediately during `shutdownServer()` drain, executes bounded active pings (`pingDatabase(1500)` and `RedisConnectionManager.ping(1500)` when enabled), and returns `200` only when MongoDB and required Redis are genuinely responsive.
- **Operational metrics** (`GET /api/v1/health/metrics`): Returns non-sensitive in-process API request totals, status class counts (`2xx`/`3xx`/`4xx`/`5xx`), latency (`avg`, `p95`, `max` over a 512-sample ring buffer), slow-request counts (`>= 1000ms`), bounded route-group counts, Node.js memory usage, and BullMQ queue counts (`waiting`, `active`, `delayed`, `failed`, `completed`) when Redis is connected.
- **Structured logs**: Slow (`>= 1000ms`) and `5xx` HTTP requests log low-cardinality JSON lines with ObjectIds/UUIDs masked (`/:id`, `/:uuid`) and query strings/headers omitted.
- **External monitoring note**: Multi-instance metric aggregation, long-term time-series storage, and alerting require an external monitoring stack (e.g., Prometheus/OpenTelemetry collector + Grafana + centralized log aggregation) scraping `/api/v1/health/metrics` and container stdout/stderr.
- **Docker Compose stop grace**: `docker-compose.yml` configures `stop_grace_period: 20s` on `api` and `worker` so 10s internal shutdown grace windows complete before Docker sends `SIGKILL`.

---

## 6. Benchmark Methodology & Measured Baseline/Results

Environment: Linux x86_64 (`linux-x64`), Node.js `v22.23.4`, local NVMe + tmpfs `/tmp`, Docker Engine `29.10.2`.

1. **Frontend production bundle (`pnpm --filter @vibeshield/web build`)**:
   - Before: single entry chunk `index-Bh1Lc0yi.js` = `853.19 kB` (`234.37 kB` gzip), Vite chunk warning emitted.
   - After: `index-DFV0jRiL.js` = `69K` (~91.9% reduction in entry JS), `vendor-charts` (`recharts`) = `380K` (loaded only on `/`), `vendor-react` = `172K`, `vendor-query` = `49K`, `vendor-icons` = `21K`, zero chunk size warnings.
2. **Reproducible microbenchmarks (`node scripts/benchmark-performance.mjs`)**:
   - `apiReadinessConcurrent` (400 requests @ concurrency 20 over local HTTP): `210.38 ms` total, `1901.34 RPS`, `p50 = 7.22 ms`, `p95 = 26.16 ms`, `p99 = 74.17 ms`.
   - `trivyEphemeralDbCopy32MiB` (32 MiB payload, 5 iterations, single-pass source SHA-256 + write + verify + cleanup): `avg = 64.31 ms`, `p95 = 81.8 ms`.
3. **Real Docker scanner smoke suite (`pnpm run scanners:smoke`)**:
   - Before: total `17.82s` (`semgrep` `1491ms`, `gitleaks` `233ms`, `trivy` `6578ms`, `osv` `8691ms`).
   - After: total `16.68s` (`semgrep` `1202ms`, `gitleaks` `215ms`, `trivy` `5888ms`, `osv` `8602ms`).

*(Note: Do not extrapolate single-node microbenchmarks to production cluster capacity without representative multi-user load testing against production-sized MongoDB/Redis instances.)*

---

## 7. Known Limitations & Troubleshooting

- **Docker socket residual risk**: `worker` mounts `/var/run/docker.sock` to spawn sibling scanner containers. Run `worker` on dedicated nodes or against a rootless Docker / isolated DinD runtime in multi-tenant environments.
- **Replica-set & Redis failover**: Tested against single-node ephemeral MongoDB replica set (`rs0`) and single Redis instance in integration/E2E suites; multi-node primary election failover and Redis Sentinel/Cluster failover were not tested in this environment.
- **Unhealthy readiness during outage**: If `/api/v1/health/ready` returns `503`, inspect `checks.database` and `checks.queue` in the JSON payload and verify `MONGODB_URI` / `REDIS_URL` connectivity.
- **High disk utilization**: If worker logs `Insufficient free disk space`, inspect `WORKER_WORKSPACE_DIR` / `WORKER_WORKSPACE_HOST_DIR` for orphaned `vs-ws-*` or `vs-trivy-db-*` directories and ensure `worker` restarted cleanly to trigger startup sweeps.
