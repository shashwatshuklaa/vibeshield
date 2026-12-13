import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { chmod, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { afterAll, afterEach, describe, expect, it } from 'vitest';
import {
  connectDatabase,
  disconnectDatabase,
  getDatabaseStatus,
  GitHubInstallationModel,
  GitHubOAuthStateModel,
  isDatabaseConnected,
  NotificationModel,
  OrganizationModel,
  ProjectModel,
  ProjectRepositoryConnectionModel,
  ProjectScanScheduleModel,
  ScanDispatchOutboxModel,
  ScanFindingOccurrenceModel,
  ScanModel,
  SecurityReportModel,
  SessionModel,
  UserModel,
  VulnerabilityFindingModel,
} from '@vibeshield/database';
import { createScanJobsQueue, RedisConnectionManager } from '@vibeshield/queue';
import { FindingCategoryValue, ScanLifecycleStatusValue } from '@vibeshield/types';
import {
  buildIsolatedDockerRunArgs,
  defaultScannerCommandExecutor,
  loadWorkerConfig,
  prepareDockerScannerExecutionContext,
  readScannerOutputFileOrStdout,
  runScannerRuntimeDiagnostics,
  startSecurityWorkerHost,
  verifyProvisionedScannerImage,
  type RunningWorkerHost,
} from '../../../../workers/security-worker/src/index.js';
import { createApp } from '../app.js';
import { toGitHubConfig, type ApiEnv } from '../config/env.js';
import { createGitHubClient } from '../modules/github/github.client.js';
import { createGitHubRepositoryConnectionService } from '../modules/github/github-connection.service.js';
import { mongooseGitHubRepositoryConnectionStore } from '../modules/github/github-connection.store.js';
import { createGitHubService } from '../modules/github/github.service.js';
import { mongooseGitHubIntegrationStore } from '../modules/github/github.store.js';
import { resetServerStateForTests, shutdownServer, startServer } from '../server.js';

const REPLICA_URI = process.env.MONGODB_INTEGRATION_URI;
const REDIS_URI = process.env.REDIS_INTEGRATION_URI;

const COMMIT_SHA = 'b1c2d3e4f5a6b1c2d3e4f5a6b1c2d3e4f5a6b1c2';
const REPO_ROOT = path.resolve(import.meta.dirname, '../../../..');
const CACHE_DIR = path.resolve(
  process.env.SCANNER_CACHE_DIR || path.join(REPO_ROOT, '.scanner-cache')
);
const SMOKE_FIXTURE_DIR = path.resolve(
  REPO_ROOT,
  'workers/security-worker/src/__tests__/fixtures/smoke-repo'
);
const { privateKey: TEST_RSA_PRIVATE_KEY } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
});

async function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (!address || typeof address === 'string') {
        server.close(() => reject(new Error('Unable to allocate ephemeral port')));
        return;
      }
      const { port } = address;
      server.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

function createTarEntry(filePath: string, content: string): Buffer {
  const data = Buffer.from(content, 'utf8');
  const header = Buffer.alloc(512, 0);
  header.write(filePath, 0, 100, 'utf8');
  header.write('0000644\0', 100, 8, 'ascii');
  header.write('0000000\0', 108, 8, 'ascii');
  header.write('0000000\0', 116, 8, 'ascii');
  header.write(`${data.length.toString(8).padStart(11, '0')}\0`, 124, 12, 'ascii');
  header.write(
    `${Math.floor(Date.now() / 1000)
      .toString(8)
      .padStart(11, '0')}\0`,
    136,
    12,
    'ascii'
  );
  header.fill(0x20, 148, 156);
  header.write('0', 156, 1, 'ascii');
  header.write('ustar\0', 257, 6, 'ascii');
  header.write('00', 263, 2, 'ascii');
  let checksum = 0;
  for (let i = 0; i < 512; i += 1) {
    checksum += header[i]!;
  }
  header.write(`${checksum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'ascii');

  const padLen = (512 - (data.length % 512)) % 512;
  return Buffer.concat([header, data, Buffer.alloc(padLen, 0)]);
}

async function buildFullSmokeFixtureTarGz(): Promise<Buffer> {
  const [vulnJs, syntheticEnv, pkgLock, dockerfile] = await Promise.all([
    readFile(path.join(SMOKE_FIXTURE_DIR, 'src/vuln.js'), 'utf8'),
    readFile(path.join(SMOKE_FIXTURE_DIR, 'src/synthetic.env'), 'utf8'),
    readFile(path.join(SMOKE_FIXTURE_DIR, 'package-lock.json'), 'utf8'),
    readFile(path.join(SMOKE_FIXTURE_DIR, 'Dockerfile'), 'utf8'),
  ]);

  const tarBuffer = Buffer.concat([
    createTarEntry('acme-docker-sha/src/vuln.js', vulnJs),
    createTarEntry('acme-docker-sha/src/synthetic.env', syntheticEnv),
    createTarEntry('acme-docker-sha/package-lock.json', pkgLock),
    createTarEntry('acme-docker-sha/Dockerfile', dockerfile),
    Buffer.alloc(1024, 0),
  ]);
  return zlib.gzipSync(tarBuffer);
}

async function httpJson<T = Record<string, unknown>>(
  baseUrl: string,
  urlPath: string,
  options: { method?: string; token?: string; body?: unknown } = {}
): Promise<{ status: number; body: T; text: string }> {
  const res = await fetch(`${baseUrl}${urlPath}`, {
    method: options.method ?? 'GET',
    headers: {
      ...(options.body !== undefined ? { 'content-type': 'application/json' } : {}),
      ...(options.token ? { authorization: `Bearer ${options.token}` } : {}),
    },
    ...(options.body !== undefined ? { body: JSON.stringify(options.body) } : {}),
  });
  const text = await res.text();
  let parsed: unknown = null;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = text;
  }
  return { status: res.status, body: parsed as T, text };
}

async function pollUntil<T>(
  fn: () => Promise<T>,
  predicate: (value: T) => boolean,
  timeoutMs = 90_000,
  intervalMs = 400
): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  let last: T | undefined;
  while (Date.now() < deadline) {
    last = await fn();
    if (predicate(last)) {
      return last;
    }
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  throw new Error(`Timed out after ${timeoutMs}ms. Last value: ${JSON.stringify(last)}`);
}

async function startMockGitHub(tarGz: Buffer, appId: number) {
  const codeloadServer = http.createServer((_req, res) => {
    res.statusCode = 200;
    res.setHeader('Content-Type', 'application/x-gzip');
    res.end(tarGz);
  });
  await new Promise<void>((resolve) => codeloadServer.listen(0, '127.0.0.1', resolve));
  const codeloadBaseUrl = `http://127.0.0.1:${(codeloadServer.address() as AddressInfo).port}`;

  const githubServer = http.createServer((req, res) => {
    const url = req.url ?? '/';
    res.setHeader('Content-Type', 'application/json');

    if (req.method === 'POST' && url.startsWith('/login/oauth/access_token')) {
      res.statusCode = 200;
      res.end(JSON.stringify({ access_token: 'ghu_docker_e2e_oauth_token' }));
      return;
    }
    if (req.method === 'GET' && url.startsWith('/user/installations')) {
      res.statusCode = 200;
      res.end(
        JSON.stringify({
          total_count: 1,
          installations: [
            {
              id: 4001,
              app_id: appId,
              account: { id: 800, login: 'acme-docker', type: 'Organization' },
              repository_selection: 'selected',
            },
          ],
        })
      );
      return;
    }
    if (req.method === 'GET' && url === '/app/installations/4001') {
      res.statusCode = 200;
      res.end(
        JSON.stringify({
          id: 4001,
          app_id: appId,
          account: { id: 800, login: 'acme-docker', type: 'Organization' },
          repository_selection: 'selected',
          permissions: { contents: 'read', metadata: 'read' },
          suspended_at: null,
        })
      );
      return;
    }
    if (req.method === 'POST' && url === '/app/installations/4001/access_tokens') {
      res.statusCode = 201;
      res.end(
        JSON.stringify({
          token: `ghs_${randomBytes(12).toString('hex')}`,
          expires_at: new Date(Date.now() + 300_000).toISOString(),
          repository_selection: 'selected',
          permissions: { contents: 'read' },
          repositories: [{ id: 9201 }],
        })
      );
      return;
    }
    if (req.method === 'DELETE' && url === '/installation/token') {
      res.statusCode = 204;
      res.end();
      return;
    }
    if (req.method === 'GET' && url.startsWith('/installation/repositories')) {
      res.statusCode = 200;
      res.end(
        JSON.stringify({
          total_count: 1,
          repositories: [
            {
              id: 9201,
              name: 'docker-e2e-repo',
              full_name: 'acme-docker/docker-e2e-repo',
              owner: { login: 'acme-docker' },
              default_branch: 'main',
              private: true,
              archived: false,
              html_url: 'https://github.com/acme-docker/docker-e2e-repo',
            },
          ],
        })
      );
      return;
    }
    if (req.method === 'GET' && url === '/repositories/9201') {
      res.statusCode = 200;
      res.end(
        JSON.stringify({
          id: 9201,
          name: 'docker-e2e-repo',
          full_name: 'acme-docker/docker-e2e-repo',
          owner: { login: 'acme-docker' },
          default_branch: 'main',
          private: true,
          archived: false,
          html_url: 'https://github.com/acme-docker/docker-e2e-repo',
        })
      );
      return;
    }
    if (
      req.method === 'GET' &&
      (url === '/repos/acme-docker/docker-e2e-repo/commits/main' ||
        url === `/repos/acme-docker/docker-e2e-repo/commits/${COMMIT_SHA}`)
    ) {
      res.statusCode = 200;
      res.end(JSON.stringify({ sha: COMMIT_SHA }));
      return;
    }
    if (
      req.method === 'GET' &&
      url === `/repos/acme-docker/docker-e2e-repo/tarball/${COMMIT_SHA}`
    ) {
      res.statusCode = 302;
      res.setHeader(
        'Location',
        `${codeloadBaseUrl}/acme-docker/docker-e2e-repo/legacy.tar.gz/${COMMIT_SHA}`
      );
      res.end();
      return;
    }
    res.statusCode = 404;
    res.end(JSON.stringify({ message: 'Not found' }));
  });
  await new Promise<void>((resolve) => githubServer.listen(0, '127.0.0.1', resolve));
  const githubBaseUrl = `http://127.0.0.1:${(githubServer.address() as AddressInfo).port}`;

  return {
    githubBaseUrl,
    codeloadBaseUrl,
    async close() {
      await Promise.all([
        new Promise<void>((resolve) => githubServer.close(() => resolve())),
        new Promise<void>((resolve) => codeloadServer.close(() => resolve())),
      ]);
    },
  };
}

describe.skipIf(!REPLICA_URI || !REDIS_URI)(
  'Real Worker-to-Docker Scanner Execution E2E Acceptance',
  () => {
    let workerHost: RunningWorkerHost | null = null;
    let apiStarted = false;
    let mockGitHub: Awaited<ReturnType<typeof startMockGitHub>> | null = null;
    const tempDirs: string[] = [];

    afterEach(async () => {
      if (workerHost) {
        await workerHost.shutdown('TEST_TEARDOWN').catch(() => undefined);
        workerHost = null;
      }
      if (apiStarted) {
        await shutdownServer('TEST_TEARDOWN').catch(() => undefined);
        resetServerStateForTests();
        apiStarted = false;
      }
      if (mockGitHub) {
        await mockGitHub.close().catch(() => undefined);
        mockGitHub = null;
      }
      if (REDIS_URI) {
        const mgr = new RedisConnectionManager();
        await mgr.connect({ url: REDIS_URI, connectTimeoutMs: 5_000 }).catch(() => undefined);
        if (mgr.isConnected()) {
          const q = createScanJobsQueue(mgr);
          await q.queue.obliterate({ force: true }).catch(() => undefined);
          await q.close().catch(() => undefined);
          await mgr.disconnect().catch(() => undefined);
        }
      }
      while (tempDirs.length > 0) {
        const target = tempDirs.pop()!;
        await rm(target, { recursive: true, force: true }).catch(() => undefined);
      }
    });

    afterAll(async () => {
      await disconnectDatabase().catch(() => undefined);
    });

    it('runs a real scan end-to-end with SCANNER_EXECUTION_MODE=docker launching Semgrep, Gitleaks, Trivy, and OSV containers and cleaning up workspaces', async () => {
      const wsParentDir = await mkdtemp(path.join(os.tmpdir(), 'vs-e2e-real-docker-ws-'));
      await chmod(wsParentDir, 0o700);
      tempDirs.push(wsParentDir);

      const workerConfig = loadWorkerConfig({
        NODE_ENV: 'test',
        LOG_LEVEL: 'silent',
        MONGODB_URI: REPLICA_URI!,
        REDIS_URL: REDIS_URI!,
        WORKER_WORKSPACE_DIR: wsParentDir,
        WORKER_CONCURRENCY: '1',
        WORKER_LEASE_DURATION_MS: '60000',
        WORKER_LOCK_DURATION: '75000',
        SCANNER_EXECUTION_MODE: 'docker',
        SCANNER_ENABLED_SCANNERS: 'semgrep,gitleaks,trivy,osv',
        SCANNER_TIMEOUT_MS: '120000',
        SCANNER_CACHE_DIR: CACHE_DIR,
        SCANNER_SEMGREP_RULES_DIR: path.join(CACHE_DIR, 'semgrep-rules'),
        SCANNER_TRIVY_CACHE_DIR: path.join(CACHE_DIR, 'trivy-cache'),
        SCANNER_OSV_LOCAL_DB_DIR: path.join(CACHE_DIR, 'osv-db'),
        SCANNER_PROVISION_MANIFEST_PATH: path.join(CACHE_DIR, 'provision-manifest.json'),
      });

      const diag = await runScannerRuntimeDiagnostics({ config: workerConfig });
      expect(diag.dockerAvailable).toBe(true);
      expect(diag.provisioningStatus).toBe('READY');
      expect(diag.configurationStatus).toBe('READY');

      const publicPort = await getFreePort();
      const internalPort = await getFreePort();
      const appId = 9002;
      const callbackUrl = `http://127.0.0.1:${publicPort}/integrations/github/callback`;
      const tarGz = await buildFullSmokeFixtureTarGz();
      mockGitHub = await startMockGitHub(tarGz, appId);

      const internalSecret = 'e2e_real_docker_internal_worker_hmac_secret_32_min';
      const envSource: Record<string, string> = {
        NODE_ENV: 'test',
        LOG_LEVEL: 'error',
        HOST: '127.0.0.1',
        PORT: String(publicPort),
        API_PREFIX: '/api/v1',
        CORS_ORIGIN: `http://127.0.0.1:${publicPort}`,
        MONGODB_URI: REPLICA_URI!,
        QUEUE_ENABLED: 'true',
        REDIS_REQUIRED: 'true',
        REDIS_URL: REDIS_URI!,
        SCAN_DISPATCHER_POLL_INTERVAL_MS: '150',
        SCAN_RECONCILER_ENABLED: 'false',
        JWT_ACCESS_SECRET: 'e2e_real_docker_jwt_access_secret_32_characters_min',
        JWT_ACCESS_TTL: '15m',
        JWT_ISSUER: 'vibeshield-api',
        JWT_AUDIENCE: 'vibeshield-clients',
        AUTH_REFRESH_TOKEN_TTL: '7d',
        INTERNAL_API_ENABLED: 'true',
        INTERNAL_API_HOST: '127.0.0.1',
        INTERNAL_API_PORT: String(internalPort),
        INTERNAL_WORKER_AUTH_SECRET: internalSecret,
        GITHUB_APP_ID: String(appId),
        GITHUB_APP_SLUG: 'vibeshield-docker-e2e',
        GITHUB_APP_PRIVATE_KEY: TEST_RSA_PRIVATE_KEY,
        GITHUB_CLIENT_ID: 'Iv1.docker_e2e_client',
        GITHUB_CLIENT_SECRET: 'docker_e2e_client_secret_value_12345',
        GITHUB_WEBHOOK_SECRET: 'docker_e2e_webhook_secret_32_chars_minimum',
        GITHUB_CALLBACK_URL: callbackUrl,
      };

      const githubConfig = toGitHubConfig({
        ...envSource,
        GITHUB_APP_ID: appId,
      } as unknown as ApiEnv);

      const ghClient = createGitHubClient({
        config: githubConfig!,
        apiBaseUrl: mockGitHub.githubBaseUrl,
        oauthBaseUrl: mockGitHub.githubBaseUrl,
        codeloadBaseUrl: mockGitHub.codeloadBaseUrl,
        allowCustomBaseUrlForTests: true,
      });

      const githubService = createGitHubService({
        config: githubConfig!,
        githubClient: ghClient,
        store: mongooseGitHubIntegrationStore,
      });

      const repositoryConnectionService = createGitHubRepositoryConnectionService({
        config: githubConfig!,
        githubClient: ghClient,
        store: mongooseGitHubRepositoryConnectionStore,
      });

      await startServer({
        envSource,
        githubClient: ghClient,
        logger: { info: () => undefined, warn: () => undefined, error: () => undefined },
        createAppFn: (options) =>
          createApp({
            ...options,
            githubService,
            repositoryConnectionService,
          }),
      });
      apiStarted = true;

      await Promise.all([
        SecurityReportModel.deleteMany({}),
        NotificationModel.deleteMany({}),
        ProjectScanScheduleModel.deleteMany({}),
        ScanFindingOccurrenceModel.deleteMany({}),
        VulnerabilityFindingModel.deleteMany({}),
        ScanDispatchOutboxModel.deleteMany({}),
        ScanModel.deleteMany({}),
        ProjectRepositoryConnectionModel.deleteMany({}),
        GitHubOAuthStateModel.deleteMany({}),
        GitHubInstallationModel.deleteMany({}),
        ProjectModel.deleteMany({}),
        OrganizationModel.deleteMany({}),
        SessionModel.deleteMany({}),
        UserModel.deleteMany({}),
      ]);

      // Start the REAL security worker using default createSecurityScanProcessor + real Docker executor
      const runtimeConfig = {
        ...workerConfig,
        internalApiBaseUrl: `http://127.0.0.1:${internalPort}`,
      };
      Object.defineProperty(runtimeConfig, 'internalWorkerAuthSecret', {
        value: internalSecret,
        enumerable: false,
        writable: false,
        configurable: true,
      });

      workerHost = await startSecurityWorkerHost({
        config: runtimeConfig,
        databaseManager: {
          async connect(uri, opts) {
            if (!isDatabaseConnected()) {
              await connectDatabase(uri, opts);
            }
          },
          async disconnect() {},
          isConnected: () => isDatabaseConnected(),
          getStatus: () => getDatabaseStatus(),
        },
      });

      const apiBaseUrl = `http://127.0.0.1:${publicPort}`;
      const password = 'StrongDockerE2EPassword!123';

      const regRes = await httpJson(apiBaseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { email: 'docker-e2e@vibeshield.dev', displayName: 'Docker Owner', password },
      });
      expect(regRes.status).toBe(201);

      const loginRes = await httpJson<{ accessToken: string }>(apiBaseUrl, '/api/v1/auth/login', {
        method: 'POST',
        body: { email: 'docker-e2e@vibeshield.dev', password },
      });
      expect(loginRes.status).toBe(200);
      const token = loginRes.body.accessToken;

      const orgRes = await httpJson<{ organization: { id: string } }>(
        apiBaseUrl,
        '/api/v1/organizations',
        {
          method: 'POST',
          token,
          body: { name: 'Docker E2E Org', slug: 'docker-e2e-org' },
        }
      );
      expect(orgRes.status).toBe(201);
      const orgId = orgRes.body.organization.id;

      const installStart = await httpJson<{ authorizeUrl: string }>(
        apiBaseUrl,
        `/api/v1/organizations/${orgId}/github/installations/start`,
        { method: 'POST', token, body: { mode: 'install' } }
      );
      const rawState = new URL(installStart.body.authorizeUrl).searchParams.get('state')!;
      const installComplete = await httpJson<{ installation: { id: string } }>(
        apiBaseUrl,
        `/api/v1/organizations/${orgId}/github/installations/complete`,
        {
          method: 'POST',
          token,
          body: { state: rawState, code: 'docker_oauth_code', installationId: 4001 },
        }
      );
      expect(installComplete.status).toBe(200);

      const projRes = await httpJson<{ project: { id: string } }>(
        apiBaseUrl,
        `/api/v1/organizations/${orgId}/projects`,
        {
          method: 'POST',
          token,
          body: { name: 'Docker Scan App', slug: 'docker-scan-app' },
        }
      );
      expect(projRes.status).toBe(201);
      const projectId = projRes.body.project.id;

      const connectRes = await httpJson(
        apiBaseUrl,
        `/api/v1/organizations/${orgId}/projects/${projectId}/github`,
        {
          method: 'POST',
          token,
          body: {
            installationRecordId: installComplete.body.installation.id,
            githubRepositoryId: 9201,
          },
        }
      );
      expect(connectRes.status).toBe(201);

      const triggerRes = await httpJson<{ scan: { id: string } }>(
        apiBaseUrl,
        `/api/v1/organizations/${orgId}/projects/${projectId}/scans`,
        { method: 'POST', token, body: { requestedRef: 'main' } }
      );
      expect(triggerRes.status).toBe(201);
      const scanId = triggerRes.body.scan.id;

      const completedScan = await pollUntil(
        () =>
          httpJson<{
            scan: {
              id: string;
              status: string;
              resolvedCommitSha: string | null;
              scannerStages: Array<{ scannerName: string; status: string; findingCount: number }>;
              findingSummary: { totalFindings: number } | null;
            };
          }>(apiBaseUrl, `/api/v1/organizations/${orgId}/projects/${projectId}/scans/${scanId}`, {
            token,
          }),
        (r) =>
          r.status === 200 &&
          (r.body.scan.status === ScanLifecycleStatusValue.COMPLETED ||
            r.body.scan.status === ScanLifecycleStatusValue.FAILED),
        90_000,
        500
      );

      expect(completedScan.body.scan.status).toBe(ScanLifecycleStatusValue.COMPLETED);
      expect(completedScan.body.scan.resolvedCommitSha).toBe(COMMIT_SHA);
      expect(completedScan.body.scan.scannerStages).toHaveLength(4);
      for (const stage of completedScan.body.scan.scannerStages) {
        expect(stage.status).toBe('COMPLETED');
        expect(stage.findingCount).toBeGreaterThanOrEqual(1);
      }

      const findingsRes = await httpJson<{
        findings: Array<{ scanner: { scannerName: string }; category: string }>;
      }>(apiBaseUrl, `/api/v1/organizations/${orgId}/projects/${projectId}/findings`, { token });
      expect(findingsRes.status).toBe(200);
      expect(findingsRes.text).not.toContain('AKIAIOSFODNN7VBSLD99');

      const scannersSeen = new Set(findingsRes.body.findings.map((f) => f.scanner.scannerName));
      expect(scannersSeen).toEqual(new Set(['semgrep', 'gitleaks', 'trivy', 'osv']));
      const categoriesSeen = new Set(findingsRes.body.findings.map((f) => f.category));
      expect(categoriesSeen).toEqual(
        new Set([
          FindingCategoryValue.SAST,
          FindingCategoryValue.SECRET,
          FindingCategoryValue.SCA,
          FindingCategoryValue.IAC,
        ])
      );

      // Verify all scan workspaces and scratch/output directories were cleaned up
      const rootEntries = await readdir(wsParentDir);
      expect(rootEntries.some((e) => e.startsWith('vs-scanner-out-'))).toBe(false);
      expect(rootEntries.some((e) => e.startsWith('vs-trivy-db-'))).toBe(false);
      const workerDirName = workerHost.runtime.workerWorkspaceDir
        ? path.basename(workerHost.runtime.workerWorkspaceDir)
        : null;
      if (workerDirName) {
        const workerChildren = await readdir(path.join(wsParentDir, workerDirName));
        expect(workerChildren).toEqual([]);
      }
    });

    it('enforces container read-only /workspace, separated /output, dropped capabilities, non-root user, and --network=none isolation in real Docker', async () => {
      const root = await mkdtemp(path.join(os.tmpdir(), 'vs-e2e-isolation-'));
      tempDirs.push(root);

      const wsParent = path.join(root, 'ws-parent');
      const wsDir = path.join(wsParent, 'vs-worker-probe', 'vs-scan-probe');
      const unrelatedHostDir = path.join(root, 'unrelated-host-secrets');
      await mkdir(wsDir, { recursive: true, mode: 0o700 });
      await mkdir(unrelatedHostDir, { recursive: true, mode: 0o700 });
      await writeFile(path.join(wsDir, 'sample.txt'), 'safe-repo-content');
      await writeFile(path.join(unrelatedHostDir, 'secret.txt'), 'TOP_SECRET_HOST_VALUE');

      const config = loadWorkerConfig({
        NODE_ENV: 'test',
        LOG_LEVEL: 'silent',
        MONGODB_URI: REPLICA_URI!,
        REDIS_URL: REDIS_URI!,
        WORKER_WORKSPACE_DIR: wsParent,
        SCANNER_EXECUTION_MODE: 'docker',
        SCANNER_PROVISION_MANIFEST_PATH: path.join(CACHE_DIR, 'provision-manifest.json'),
      });

      const verified = await verifyProvisionedScannerImage({
        scannerName: 'semgrep',
        configuredImage: config.scannerImages!.semgrep,
        manifestPath: config.scannerProvisionManifestPath,
      });

      const mounts = await prepareDockerScannerExecutionContext({
        scannerName: 'semgrep',
        workspacePath: wsDir,
        config,
        verifyRealWorkspaceOnDisk: true,
        reportFilename: 'probe.json',
      });

      const sentinelPath = path.join(unrelatedHostDir, 'secret.txt');
      const pyScript = [
        'import json, os, socket',
        'out = {}',
        'out["workspaceReadable"] = open("/workspace/sample.txt").read() == "safe-repo-content"',
        'try:',
        '  open("/workspace/write_attempt.txt", "w").write("x")',
        '  out["workspaceReadOnly"] = False',
        'except OSError:',
        '  out["workspaceReadOnly"] = True',
        'try:',
        '  open("/rootfs_write.txt", "w").write("x")',
        '  out["rootfsReadOnly"] = False',
        'except OSError:',
        '  out["rootfsReadOnly"] = True',
        `out["unrelatedHidden"] = not os.path.exists(${JSON.stringify(sentinelPath)})`,
        'out["dockerSockHidden"] = not os.path.exists("/var/run/docker.sock")',
        'out["uid"] = os.getuid()',
        'status_txt = open("/proc/self/status").read()',
        'out["noNewPrivs"] = "NoNewPrivs:\\t1" in status_txt',
        'out["capEffZero"] = "CapEff:\\t0000000000000000" in status_txt',
        's = socket.socket(socket.AF_INET, socket.SOCK_STREAM)',
        's.settimeout(1.0)',
        'try:',
        '  s.connect(("1.1.1.1", 53))',
        '  out["networkBlocked"] = False',
        'except OSError:',
        '  out["networkBlocked"] = True',
        'open("/output/probe.json", "w").write(json.dumps(out))',
      ].join('\n');

      try {
        const dockerArgs = buildIsolatedDockerRunArgs({
          image: verified.verifiedImageRef,
          workspacePath: mounts.hostWorkspacePath,
          outputPath: mounts.hostOutputPath,
          memory: '512m',
          cpus: '0.5',
          pidsLimit: 64,
          containerArgs: ['python3', '-c', pyScript],
        });

        expect(dockerArgs).toContain('--network=none');
        expect(dockerArgs).toContain('--read-only');
        expect(dockerArgs).toContain('--cap-drop=ALL');
        expect(dockerArgs).toContain('--security-opt=no-new-privileges:true');

        const res = await defaultScannerCommandExecutor({
          scannerName: 'semgrep',
          command: 'docker',
          args: dockerArgs,
          cwd: wsDir,
          timeoutMs: 30_000,
          maxOutputBytes: 1_048_576,
        });
        expect(res.exitCode).toBe(0);

        const rawProbe = await readScannerOutputFileOrStdout({
          outputHandle: mounts.outputHandle,
          fallbackStdout: res.stdout,
          maxOutputBytes: 1_048_576,
          scannerName: 'semgrep',
        });
        const probe = JSON.parse(rawProbe) as Record<string, unknown>;
        expect(probe).toEqual({
          workspaceReadable: true,
          workspaceReadOnly: true,
          rootfsReadOnly: true,
          unrelatedHidden: true,
          dockerSockHidden: true,
          uid: typeof process.getuid === 'function' ? process.getuid() : probe.uid,
          noNewPrivs: true,
          capEffZero: true,
          networkBlocked: true,
        });
        expect(probe.uid).not.toBe(0);
      } finally {
        await mounts.cleanup();
      }

      const remaining = await readdir(wsParent);
      expect(remaining.some((e) => e.startsWith('vs-scanner-out-'))).toBe(false);
    });
  }
);
