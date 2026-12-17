# VibeShield

> AI-Powered Application Security Engineering Platform.

## Capabilities & Supported Workflows

VibeShield provides an end-to-end application security workflow across multi-tenant organizations:

1. **Identity, Organizations & RBAC**: Argon2id user registration/login, rotating `HttpOnly` refresh cookies + HS256 JWT access tokens, organization creation, invitations, membership/role management (`OWNER`, `ADMIN`, `MEMBER`, `VIEWER`), and audit logs.
2. **GitHub Onboarding & Secure Acquisition**: GitHub App installation linking, repository discovery and project connection, HMAC-SHA256 webhook verification with replay tracking, and an authenticated internal worker-to-API acquisition proxy with bounded streaming archive extraction.
3. **Isolated Security Scanning**: BullMQ-dispatched scan jobs executed by `@vibeshield/security-worker` inside hardened, networkless (`--network=none`), read-only, non-root sibling Docker containers running **Semgrep** (SAST), **Gitleaks** (secrets), **Trivy** (SCA + IaC), and **OSV-Scanner** (SCA).
4. **Findings, Policies & CI Security Gates**: Deduplicated findings and per-scan occurrences, severity/status triage, organization/project security policies, scheduled scans, and `@vibeshield/ci-cli` / GitHub Actions security gate workflows.
5. **Evidence-Grounded AI Remediation & Human Approval**: Optional OpenAI, Anthropic, or Gemini integration wrapping untrusted scanner evidence inside `<UNTRUSTED_FINDING_EVIDENCE>` boundaries with strict Zod JSON validation, path/patch safety checks, and mandatory human approval before opening remediation PRs (never auto-merged).
6. **Reporting, Notifications & Observability**: JSON/CSV security report generation and authorized downloads, in-app notifications and SSRF-hardened signed webhooks, liveness/readiness probes, and `/api/v1/health/metrics`.

---

## Workspace Architecture

VibeShield is a **pnpm workspace monorepo** operating as a modular monolith across three runtime services backed by **MongoDB (replica set `rs0`)** and **Redis / BullMQ**:

- **`apps/web`** (`@vibeshield/web`): React + TypeScript + Vite + Tailwind + TanStack Query + Zustand + Recharts security console, served by unprivileged Nginx (`nginxinc/nginx-unprivileged`, port `8080`) with `/api/` reverse proxying.
- **`apps/api`** (`@vibeshield/api`): Express REST API (`4000`), internal worker acquisition API (`4001`), scan outbox dispatcher, scan recovery reconciler, schedule dispatcher, and notification dispatcher.
- **`workers/security-worker`** (`@vibeshield/security-worker`): Standalone BullMQ worker (`vibeshield-v1-scan-jobs`) orchestrating repository acquisition and isolated Docker scanner containers.
- **`packages/types`**: Shared domain contracts, enums, and DTOs.
- **`packages/config`**: Shared TypeScript presets.
- **`packages/env`**: Strict Zod environment validation with secret redaction.
- **`packages/database`**: Mongoose models (33 collections), centralized index synchronization, connection lifecycle, and transactional scan/finding persistence.
- **`packages/queue`**: Redis connection management, BullMQ queue/worker factories, deterministic job IDs, and rate-limit / replay-nonce primitives.
- **`packages/ci-cli`**: CLI security gate runner for CI pipelines.

---

## Prerequisites

- **Node.js**: `>= 20.0.0` (verified on Node.js `v22.23.4`)
- **pnpm**: `12.23.0` (`corepack enable pnpm`)
- **Docker Engine & Docker Compose v2**: Required for integration/E2E suites, isolated Docker scanner execution, and containerized deployment
- **MongoDB 7 (Replica Set `rs0`)** & **Redis 7**: Managed automatically by `docker-compose.yml` or ephemeral test runners

---

## Local Development Setup

1. **Install dependencies and build shared packages**:
   ```bash
   corepack enable pnpm
   pnpm install
   pnpm run build
   ```
2. **Configure environment**:
   ```bash
   cp .env.example .env
   ```
   Replace `JWT_ACCESS_SECRET` and `INTERNAL_WORKER_AUTH_SECRET` with distinct 32+ character random values (e.g., `openssl rand -hex 32`), and configure `MONGODB_URI` (replica set for transactional scan workflows) and `REDIS_URL`.
3. **Provision scanner images and offline caches** (for `SCANNER_EXECUTION_MODE=docker`):
   ```bash
   pnpm scanners:provision
   pnpm scanners:diagnose
   ```
4. **Run services locally**:
   ```bash
   pnpm --filter @vibeshield/api dev
   pnpm --filter @vibeshield/web dev
   pnpm --filter @vibeshield/security-worker dev
   ```

---

## Verification Commands & Expected Outcomes

- `pnpm test` — Unit & component tests across all workspaces (Vitest; `scanners.smoke.test.ts` skipped unless `RUN_SCANNER_SMOKE_TESTS=1`).
- `pnpm test:integration` — Real MongoDB replica-set + standalone integration tests (ephemeral Docker MongoDB containers).
- `pnpm test:integration:redis` — Real Redis & BullMQ integration tests (ephemeral Docker Redis container).
- `pnpm scanners:smoke` — Real isolated Docker container smoke tests for Semgrep, Gitleaks, Trivy, and OSV.
- `pnpm test:e2e` / `pnpm test:e2e:docker` — End-to-end API + worker + real MongoDB/Redis + real Docker scanner acceptance tests (GitHub/AI providers mocked).
- `pnpm typecheck`, `pnpm lint`, `pnpm format:check`, `pnpm run build` — Static typechecking, linting, formatting, and production builds.

---

## Release & Operations Documentation

- **[docs/DEPLOYMENT.md](./docs/DEPLOYMENT.md)**: Production environment reference, Docker Compose deployment, GitHub App & AI provider setup, TLS/reverse-proxy requirements, backup & restore procedures, upgrade/rollback guidance, and security boundaries.
- **[docs/OCI_TWO_VM_DEPLOYMENT.md](./docs/OCI_TWO_VM_DEPLOYMENT.md)**: Zero-budget Option B preparation for separating VM1 control-plane services from an isolated VM2 OCI Always Free ARM64 scanner host (`deploy/oci/`).
- **[docs/PERFORMANCE_AND_RELIABILITY.md](./docs/PERFORMANCE_AND_RELIABILITY.md)**: Query optimization, indexes, worker concurrency & BullMQ recovery defaults, scanner container lifecycle/cleanup, frontend chunking, health checks, observability metrics, and benchmark results.
