import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import { readFile, stat } from 'node:fs/promises';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import net from 'node:net';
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
import { FindingCategoryValue, ScanLifecycleStatusValue, Severity } from '@vibeshield/types';
import { CI_EXIT_CODES, runCiSecurityGate } from '../../../../packages/ci-cli/src/index.js';
import {
  createSecurityScanProcessor,
  loadWorkerConfig,
  startSecurityWorkerHost,
  type RunningWorkerHost,
  type ScannerCommandExecutor,
} from '../../../../workers/security-worker/src/index.js';
import { createApp } from '../app.js';
import { toAiConfig, toAuthConfig, toGitHubConfig, type ApiEnv } from '../config/env.js';
import type { AiProvider } from '../modules/ai/ai-provider.js';
import { createAiRemediationService } from '../modules/ai/ai-remediation.service.js';
import { mongooseAiRemediationStore } from '../modules/ai/ai-remediation.store.js';
import { createGitHubClient } from '../modules/github/github.client.js';
import { createGitHubRepositoryConnectionService } from '../modules/github/github-connection.service.js';
import { mongooseGitHubRepositoryConnectionStore } from '../modules/github/github-connection.store.js';
import { createGitHubService } from '../modules/github/github.service.js';
import { mongooseGitHubIntegrationStore } from '../modules/github/github.store.js';
import { resetServerStateForTests, shutdownServer, startServer } from '../server.js';

const REPLICA_URI = process.env.MONGODB_INTEGRATION_URI;
const REDIS_URI = process.env.REDIS_INTEGRATION_URI;

const COMMIT_SHA = 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2';
const REPO_ROOT = path.resolve(import.meta.dirname, '../../../..');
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

async function buildFixtureTarGz(): Promise<Buffer> {
  const vulnJs = await readFile(path.join(SMOKE_FIXTURE_DIR, 'src/vuln.js'), 'utf8');
  const syntheticEnv = await readFile(path.join(SMOKE_FIXTURE_DIR, 'src/synthetic.env'), 'utf8');
  const pkgLock = await readFile(path.join(SMOKE_FIXTURE_DIR, 'package-lock.json'), 'utf8');

  const tarBuffer = Buffer.concat([
    createTarEntry('acme-app-sha/src/vuln.js', vulnJs),
    createTarEntry('acme-app-sha/src/synthetic.env', syntheticEnv),
    createTarEntry('acme-app-sha/package-lock.json', pkgLock),
    Buffer.alloc(1024, 0),
  ]);
  return zlib.gzipSync(tarBuffer);
}

async function httpJson<T = Record<string, unknown>>(
  baseUrl: string,
  urlPath: string,
  options: {
    method?: string;
    token?: string;
    headers?: Record<string, string>;
    body?: unknown;
  } = {}
): Promise<{ status: number; headers: Headers; body: T; text: string }> {
  const res = await fetch(`${baseUrl}${urlPath}`, {
    method: options.method ?? 'GET',
    headers: {
      ...(options.body !== undefined ? { 'content-type': 'application/json' } : {}),
      ...(options.token ? { authorization: `Bearer ${options.token}` } : {}),
      ...(options.headers ?? {}),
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
  return {
    status: res.status,
    headers: res.headers,
    body: parsed as T,
    text,
  };
}

async function pollUntil<T>(
  fn: () => Promise<T>,
  predicate: (value: T) => boolean,
  timeoutMs = 20_000,
  intervalMs = 250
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
  throw new Error(
    `Timed out after ${timeoutMs}ms waiting for condition. Last value: ${JSON.stringify(last)}`
  );
}

interface MockGitHubControl {
  failTarball: boolean;
  revokedTokens: string[];
  codeloadAuthHeaders: Array<string | undefined>;
}

async function startMockGitHubServers(tarGz: Buffer, appId: number, callbackUrl: string) {
  const control: MockGitHubControl = {
    failTarball: false,
    revokedTokens: [],
    codeloadAuthHeaders: [],
  };

  let expectedPkceChallenge: string | null = null;
  let activeIat = '';

  const codeloadServer = http.createServer((req, res) => {
    control.codeloadAuthHeaders.push(req.headers.authorization);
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
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const payload = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
          redirect_uri?: string;
          code_verifier?: string;
        };
        if (payload.redirect_uri !== callbackUrl) {
          res.statusCode = 200;
          res.end(JSON.stringify({ error: 'redirect_uri_mismatch' }));
          return;
        }
        if (expectedPkceChallenge) {
          const computed = payload.code_verifier
            ? createHash('sha256').update(payload.code_verifier, 'ascii').digest('base64url')
            : '';
          if (computed !== expectedPkceChallenge) {
            res.statusCode = 200;
            res.end(JSON.stringify({ error: 'bad_verification_code' }));
            return;
          }
        }
        res.statusCode = 200;
        res.end(JSON.stringify({ access_token: 'ghu_e2e_user_oauth_token' }));
      });
      return;
    }

    if (req.method === 'GET' && url.startsWith('/user/installations')) {
      res.statusCode = 200;
      res.end(
        JSON.stringify({
          total_count: 1,
          installations: [
            {
              id: 3001,
              app_id: appId,
              account: { id: 700, login: 'acme-e2e', type: 'Organization' },
              repository_selection: 'selected',
            },
          ],
        })
      );
      return;
    }

    if (req.method === 'GET' && url === '/app/installations/3001') {
      res.statusCode = 200;
      res.end(
        JSON.stringify({
          id: 3001,
          app_id: appId,
          account: { id: 700, login: 'acme-e2e', type: 'Organization' },
          repository_selection: 'selected',
          permissions: { contents: 'read', metadata: 'read' },
          suspended_at: null,
        })
      );
      return;
    }

    if (req.method === 'POST' && url === '/app/installations/3001/access_tokens') {
      activeIat = `ghs_${randomBytes(12).toString('hex')}`;
      res.statusCode = 201;
      res.end(
        JSON.stringify({
          token: activeIat,
          expires_at: new Date(Date.now() + 300_000).toISOString(),
          repository_selection: 'selected',
          permissions: { contents: 'read' },
          repositories: [{ id: 9101 }],
        })
      );
      return;
    }

    if (req.method === 'DELETE' && url === '/installation/token') {
      control.revokedTokens.push(req.headers.authorization ?? '');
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
              id: 9101,
              name: 'payments-api',
              full_name: 'acme-e2e/payments-api',
              owner: { login: 'acme-e2e' },
              default_branch: 'main',
              private: true,
              archived: false,
              html_url: 'https://github.com/acme-e2e/payments-api',
            },
          ],
        })
      );
      return;
    }

    if (req.method === 'GET' && url === '/repositories/9101') {
      res.statusCode = 200;
      res.end(
        JSON.stringify({
          id: 9101,
          name: 'payments-api',
          full_name: 'acme-e2e/payments-api',
          owner: { login: 'acme-e2e' },
          default_branch: 'main',
          private: true,
          archived: false,
          html_url: 'https://github.com/acme-e2e/payments-api',
        })
      );
      return;
    }

    if (
      req.method === 'GET' &&
      (url === '/repos/acme-e2e/payments-api/commits/main' ||
        url === `/repos/acme-e2e/payments-api/commits/${COMMIT_SHA}`)
    ) {
      res.statusCode = 200;
      res.end(JSON.stringify({ sha: COMMIT_SHA }));
      return;
    }

    if (req.method === 'GET' && url === `/repos/acme-e2e/payments-api/tarball/${COMMIT_SHA}`) {
      if (control.failTarball) {
        res.statusCode = 502;
        res.end(JSON.stringify({ message: 'Simulated upstream GitHub tarball error' }));
        return;
      }
      res.statusCode = 302;
      res.setHeader(
        'Location',
        `${codeloadBaseUrl}/acme-e2e/payments-api/legacy.tar.gz/${COMMIT_SHA}?token=codeload_signed_secret`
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
    control,
    setExpectedPkceChallenge(val: string | null) {
      expectedPkceChallenge = val;
    },
    async close() {
      await Promise.all([
        new Promise<void>((resolve) => githubServer.close(() => resolve())),
        new Promise<void>((resolve) => codeloadServer.close(() => resolve())),
      ]);
    },
  };
}

function createDeterministicAiProvider(): AiProvider {
  return {
    async generateStructuredJson(req) {
      const isSuggestion = req.systemInstruction.includes('REVIEW-ONLY remediation suggestion');
      const rawText = isSuggestion
        ? JSON.stringify({
            title: 'Remove hardcoded secret and parameterize SQL query',
            explanation:
              'Load credentials from a secret manager and pass query inputs as bound parameters.',
            proposedChanges:
              '- const query = "SELECT * FROM users WHERE id = " + req.query.id;\n+ const query = "SELECT * FROM users WHERE id = $1";',
            affectedFiles: ['src/vuln.js'],
            validationInstructions: ['Run regression tests and re-scan with Semgrep and Gitleaks.'],
            evidenceReferences: ['src/vuln.js:4'],
            missingEvidence: [],
            confidence: 'HIGH',
            confidenceExplanation: 'Scanner evidence confirms concatenated SQL query.',
          })
        : JSON.stringify({
            plainLanguageExplanation:
              'User-controlled input flows into SQL query construction and an AWS key is exposed.',
            whyItMatters:
              'Attackers can execute arbitrary SQL statements or abuse exposed credentials.',
            impactAndAttackScenario: 'Crafted query parameters bypass authentication filters.',
            rootCause: 'Unsanitized string interpolation in SQL query.',
            affectedLocation: 'src/vuln.js:4',
            recommendedSteps: ['Use parameterized SQL queries and rotate exposed secrets.'],
            validationSteps: ['Verify SQL injection payload is rejected by parameterized query.'],
            confidence: 'HIGH',
            confidenceExplanation: 'Rule match and snippet confirm the vulnerability.',
            missingEvidence: [],
            confirmedFacts: ['Finding detected in src/vuln.js'],
            aiHypotheses: ['Query parameter is externally reachable'],
            evidenceReferences: ['src/vuln.js:4'],
          });
      return {
        provider: 'openai',
        model: 'gpt-4o-mini',
        rawText,
      };
    },
  };
}

/**
 * Deterministic scanner command executor used for portable E2E verification without external
 * scanner image downloads. Verifies the real extracted workspace directory on disk before
 * returning realistic Semgrep SAST + Gitleaks secret findings so real adapter parsing,
 * redaction, fingerprinting, and MongoDB persistence execute end-to-end.
 */
function createFixtureScannerExecutor(): ScannerCommandExecutor {
  return async (req) => {
    await stat(path.join(req.cwd, 'src/vuln.js'));
    await stat(path.join(req.cwd, 'src/synthetic.env'));

    if (req.scannerName === 'semgrep') {
      return {
        stdout: JSON.stringify({
          version: '1.99.0',
          results: [
            {
              check_id: 'javascript.express.security.audit.sqli',
              path: path.join(req.cwd, 'src/vuln.js'),
              start: { line: 4, col: 1 },
              end: { line: 4, col: 45 },
              extra: {
                message: 'SQL injection via string concatenation',
                severity: 'ERROR',
                lines: 'const sql = "SELECT * FROM users WHERE id = " + req.query.id;',
                metadata: {
                  cwe: ['CWE-89'],
                  confidence: 'HIGH',
                },
              },
            },
          ],
          errors: [],
        }),
        stderr: '',
        exitCode: 1,
        timedOut: false,
        aborted: false,
        durationMs: 12,
      };
    }

    if (req.scannerName === 'gitleaks') {
      return {
        stdout: JSON.stringify([
          {
            RuleID: 'aws-access-token',
            Description: 'AWS Access Token',
            File: 'src/synthetic.env',
            StartLine: 1,
            EndLine: 1,
            Match: 'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7VBSLD99',
            Secret: 'AKIAIOSFODNN7VBSLD99',
          },
        ]),
        stderr: '',
        exitCode: 1,
        timedOut: false,
        aborted: false,
        durationMs: 8,
      };
    }

    return {
      stdout: '{}',
      stderr: '',
      exitCode: 0,
      timedOut: false,
      aborted: false,
      durationMs: 5,
    };
  };
}

describe.skipIf(!REPLICA_URI || !REDIS_URI)(
  'VibeShield End-to-End Acceptance Suite (Real API + Internal Acquisition + MongoDB RS + Redis/BullMQ + Worker)',
  () => {
    let workerHost: RunningWorkerHost | null = null;
    let mockGitHub: Awaited<ReturnType<typeof startMockGitHubServers>> | null = null;
    let apiStarted = false;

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
    });

    afterAll(async () => {
      await disconnectDatabase().catch(() => undefined);
    });

    async function bootFullStack() {
      const publicPort = await getFreePort();
      const internalPort = await getFreePort();
      const appId = 9001;
      const callbackUrl = `http://127.0.0.1:${publicPort}/integrations/github/callback`;
      const tarGz = await buildFixtureTarGz();
      mockGitHub = await startMockGitHubServers(tarGz, appId, callbackUrl);

      const jwtSecret = 'e2e_jwt_access_secret_at_least_32_characters_long';
      const internalSecret = 'e2e_internal_worker_hmac_secret_32_characters_min';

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
        JWT_ACCESS_SECRET: jwtSecret,
        JWT_ACCESS_TTL: '15m',
        JWT_ISSUER: 'vibeshield-api',
        JWT_AUDIENCE: 'vibeshield-clients',
        AUTH_REFRESH_TOKEN_TTL: '7d',
        INTERNAL_API_ENABLED: 'true',
        INTERNAL_API_HOST: '127.0.0.1',
        INTERNAL_API_PORT: String(internalPort),
        INTERNAL_WORKER_AUTH_SECRET: internalSecret,
        GITHUB_APP_ID: String(appId),
        GITHUB_APP_SLUG: 'vibeshield-e2e',
        GITHUB_APP_PRIVATE_KEY: TEST_RSA_PRIVATE_KEY,
        GITHUB_CLIENT_ID: 'Iv1.e2etestclientid',
        GITHUB_CLIENT_SECRET: 'e2e_github_client_secret_value_123456',
        GITHUB_WEBHOOK_SECRET: 'e2e_github_webhook_secret_32_chars_min',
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

      const aiRemediationService = createAiRemediationService({
        store: mongooseAiRemediationStore,
        provider: createDeterministicAiProvider(),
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
            aiRemediationService,
          }),
      });
      apiStarted = true;

      // Clear collections after index sync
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

      const workerConfig = loadWorkerConfig({
        NODE_ENV: 'test',
        LOG_LEVEL: 'silent',
        MONGODB_URI: REPLICA_URI!,
        REDIS_URL: REDIS_URI!,
        INTERNAL_API_BASE_URL: `http://127.0.0.1:${internalPort}`,
        INTERNAL_WORKER_AUTH_SECRET: internalSecret,
        WORKER_CONCURRENCY: '1',
        WORKER_LEASE_DURATION_MS: '30000',
        WORKER_LOCK_DURATION: '45000',
        SCANNER_EXECUTION_MODE: 'local',
        SCANNER_ENABLED_SCANNERS: 'semgrep,gitleaks,trivy,osv',
        SCANNER_TRIVY_CACHE_DIR: '/tmp/vs-e2e-trivy-cache',
        SCANNER_OSV_LOCAL_DB_DIR: '/tmp/vs-e2e-osv-db',
      });

      workerHost = await startSecurityWorkerHost({
        config: workerConfig,
        databaseManager: {
          async connect(uri, opts) {
            if (!isDatabaseConnected()) {
              await connectDatabase(uri, opts);
            }
          },
          async disconnect() {
            // Shared in-process Mongoose connection is closed by API server teardown
          },
          isConnected: () => isDatabaseConnected(),
          getStatus: () => getDatabaseStatus(),
        },
        processor: createSecurityScanProcessor({
          config: workerConfig,
          scannerExecutor: createFixtureScannerExecutor(),
        }),
      });

      const apiBaseUrl = `http://127.0.0.1:${publicPort}`;
      return {
        apiBaseUrl,
        internalBaseUrl: `http://127.0.0.1:${internalPort}`,
        authConfig: toAuthConfig({
          ...envSource,
          PORT: publicPort,
          INTERNAL_API_PORT: internalPort,
        } as unknown as ApiEnv),
        aiConfig: toAiConfig({}),
      };
    }

    it('executes complete user, scan, finding, AI approval, policy, report, and CI gate workflows end-to-end', async () => {
      const { apiBaseUrl } = await bootFullStack();

      // Readiness check reports real MongoDB + Redis connected
      const readyRes = await httpJson<{
        status: string;
        checks: { database: { status: string }; queue: { status: string; required: boolean } };
      }>(apiBaseUrl, '/api/v1/health/ready');
      expect(readyRes.status).toBe(200);
      expect(readyRes.body.status).toBe('ready');
      expect(readyRes.body.checks.database.status).toBe('up');
      expect(readyRes.body.checks.queue.status).toBe('connected');
      expect(readyRes.body.checks.queue.required).toBe(true);

      // Unauthenticated request rejected
      const unauthRes = await httpJson(apiBaseUrl, '/api/v1/organizations');
      expect(unauthRes.status).toBe(401);

      // A. Register & Login Owner A, Outsider B, and Team Member C
      const password = 'StrongE2EPassword!123';
      for (const user of [
        { email: 'e2e-owner@vibeshield.dev', displayName: 'Owner A' },
        { email: 'e2e-outsider@vibeshield.dev', displayName: 'Outsider B' },
        { email: 'e2e-viewer@vibeshield.dev', displayName: 'Viewer C' },
      ]) {
        const reg = await httpJson(apiBaseUrl, '/api/v1/auth/register', {
          method: 'POST',
          body: { ...user, password },
        });
        expect(reg.status).toBe(201);
      }

      const loginOwner = await httpJson<{ accessToken: string }>(apiBaseUrl, '/api/v1/auth/login', {
        method: 'POST',
        body: { email: 'e2e-owner@vibeshield.dev', password },
      });
      expect(loginOwner.status).toBe(200);
      const ownerToken = loginOwner.body.accessToken;

      const loginOutsider = await httpJson<{ accessToken: string }>(
        apiBaseUrl,
        '/api/v1/auth/login',
        {
          method: 'POST',
          body: { email: 'e2e-outsider@vibeshield.dev', password },
        }
      );
      expect(loginOutsider.status).toBe(200);
      const outsiderToken = loginOutsider.body.accessToken;

      const loginViewer = await httpJson<{ accessToken: string }>(
        apiBaseUrl,
        '/api/v1/auth/login',
        {
          method: 'POST',
          body: { email: 'e2e-viewer@vibeshield.dev', password },
        }
      );
      expect(loginViewer.status).toBe(200);
      const viewerToken = loginViewer.body.accessToken;

      // Create Org A & Org B, verify tenant isolation
      const orgARes = await httpJson<{ organization: { id: string } }>(
        apiBaseUrl,
        '/api/v1/organizations',
        {
          method: 'POST',
          token: ownerToken,
          body: { name: 'E2E Org A', slug: 'e2e-org-a' },
        }
      );
      expect(orgARes.status).toBe(201);
      const orgAId = orgARes.body.organization.id;

      const orgBRes = await httpJson<{ organization: { id: string } }>(
        apiBaseUrl,
        '/api/v1/organizations',
        {
          method: 'POST',
          token: outsiderToken,
          body: { name: 'E2E Org B', slug: 'e2e-org-b' },
        }
      );
      expect(orgBRes.status).toBe(201);
      const orgBId = orgBRes.body.organization.id;

      const crossOrgAttempt = await httpJson(apiBaseUrl, `/api/v1/organizations/${orgAId}`, {
        token: outsiderToken,
      });
      expect([403, 404]).toContain(crossOrgAttempt.status);

      // B. GitHub onboarding (mock GitHub OAuth + installation) & Project creation
      const startInstall = await httpJson<{ authorizeUrl: string }>(
        apiBaseUrl,
        `/api/v1/organizations/${orgAId}/github/installations/start`,
        { method: 'POST', token: ownerToken, body: { mode: 'install' } }
      );
      expect(startInstall.status).toBe(200);
      const authUrl = new URL(startInstall.body.authorizeUrl);
      const rawState = authUrl.searchParams.get('state')!;
      mockGitHub!.setExpectedPkceChallenge(authUrl.searchParams.get('code_challenge'));

      const completeInstall = await httpJson<{ installation: { id: string } }>(
        apiBaseUrl,
        `/api/v1/organizations/${orgAId}/github/installations/complete`,
        {
          method: 'POST',
          token: ownerToken,
          body: { state: rawState, code: 'oauth_e2e_code', installationId: 3001 },
        }
      );
      expect(completeInstall.status).toBe(200);
      const installationRecordId = completeInstall.body.installation.id;

      const projRes = await httpJson<{ project: { id: string } }>(
        apiBaseUrl,
        `/api/v1/organizations/${orgAId}/projects`,
        {
          method: 'POST',
          token: ownerToken,
          body: { name: 'Payments API', slug: 'payments-api' },
        }
      );
      expect(projRes.status).toBe(201);
      const projectId = projRes.body.project.id;

      // Cross-org unauthorized repo connection attempt rejected
      const crossRepoConnect = await httpJson(
        apiBaseUrl,
        `/api/v1/organizations/${orgBId}/projects/${projectId}/github`,
        {
          method: 'POST',
          token: outsiderToken,
          body: { installationRecordId, githubRepositoryId: 9101 },
        }
      );
      expect(crossRepoConnect.status).toBe(404);

      const connectRes = await httpJson(
        apiBaseUrl,
        `/api/v1/organizations/${orgAId}/projects/${projectId}/github`,
        {
          method: 'POST',
          token: ownerToken,
          body: { installationRecordId, githubRepositoryId: 9101 },
        }
      );
      expect(connectRes.status).toBe(201);

      // C. Trigger scan with idempotencyKey -> deduplicates duplicate dispatch -> completes via Worker
      const scanCreate1 = await httpJson<{ scan: { id: string; status: string } }>(
        apiBaseUrl,
        `/api/v1/organizations/${orgAId}/projects/${projectId}/scans`,
        {
          method: 'POST',
          token: ownerToken,
          body: { requestedRef: 'main', idempotencyKey: 'e2e-scan-idem-1' },
        }
      );
      expect(scanCreate1.status).toBe(201);
      const scanId = scanCreate1.body.scan.id;

      const scanCreateDup = await httpJson<{ scan: { id: string } }>(
        apiBaseUrl,
        `/api/v1/organizations/${orgAId}/projects/${projectId}/scans`,
        {
          method: 'POST',
          token: ownerToken,
          body: { requestedRef: 'main', idempotencyKey: 'e2e-scan-idem-1' },
        }
      );
      expect([200, 409]).toContain(scanCreateDup.status);
      const scansBefore = await ScanModel.countDocuments({ projectId });
      expect(scansBefore).toBe(1);

      const completedScan = await pollUntil(
        () =>
          httpJson<{
            scan: {
              id: string;
              status: string;
              resolvedCommitSha: string | null;
              findingSummary: { totalFindings: number } | null;
            };
          }>(apiBaseUrl, `/api/v1/organizations/${orgAId}/projects/${projectId}/scans/${scanId}`, {
            token: ownerToken,
          }),
        (res) => res.status === 200 && res.body.scan.status === ScanLifecycleStatusValue.COMPLETED
      );
      expect(completedScan.body.scan.resolvedCommitSha).toBe(COMMIT_SHA);
      expect(completedScan.body.scan.findingSummary?.totalFindings).toBe(2);
      expect(mockGitHub!.control.revokedTokens.length).toBeGreaterThanOrEqual(1);
      expect(mockGitHub!.control.codeloadAuthHeaders.every((h) => h === undefined)).toBe(true);

      // D. Findings listing, redaction check, AI analysis, human approval gate, and triage
      const findingsRes = await httpJson<{
        findings: Array<{
          id: string;
          category: string;
          severity: string;
          status: string;
          evidence: { redactedExcerpt: string | null } | null;
        }>;
      }>(apiBaseUrl, `/api/v1/organizations/${orgAId}/projects/${projectId}/findings`, {
        token: ownerToken,
      });
      expect(findingsRes.status).toBe(200);
      expect(findingsRes.body.findings).toHaveLength(2);
      expect(findingsRes.text).not.toContain('AKIAIOSFODNN7VBSLD99');

      const sastFinding = findingsRes.body.findings.find(
        (f) => f.category === FindingCategoryValue.SAST
      )!;
      expect(sastFinding).toBeDefined();

      const analysisRes = await httpJson<{
        analysis: { id: string; evidenceReferences: string[] };
      }>(
        apiBaseUrl,
        `/api/v1/organizations/${orgAId}/projects/${projectId}/findings/${sastFinding.id}/ai/analysis`,
        {
          method: 'POST',
          token: ownerToken,
          body: {},
        }
      );
      expect(analysisRes.status).toBe(201);
      expect(analysisRes.body.analysis.evidenceReferences).toContain('src/vuln.js:4');

      const suggestionRes = await httpJson<{
        suggestion: { id: string; patchVersion: number; status: string };
      }>(
        apiBaseUrl,
        `/api/v1/organizations/${orgAId}/projects/${projectId}/findings/${sastFinding.id}/ai/suggestions`,
        {
          method: 'POST',
          token: ownerToken,
          body: { analysisId: analysisRes.body.analysis.id },
        }
      );
      expect(suggestionRes.status).toBe(201);
      expect(suggestionRes.body.suggestion.status).toBe('PENDING_REVIEW');

      // Creating PR before human approval must be rejected
      const unapprovedPr = await httpJson(
        apiBaseUrl,
        `/api/v1/organizations/${orgAId}/projects/${projectId}/findings/${sastFinding.id}/ai/suggestions/${suggestionRes.body.suggestion.id}/create-pr`,
        {
          method: 'POST',
          token: ownerToken,
          body: { patchVersion: suggestionRes.body.suggestion.patchVersion },
        }
      );
      expect([403, 409, 422]).toContain(unapprovedPr.status);

      const approveRes = await httpJson<{ suggestion: { status: string } }>(
        apiBaseUrl,
        `/api/v1/organizations/${orgAId}/projects/${projectId}/findings/${sastFinding.id}/ai/suggestions/${suggestionRes.body.suggestion.id}/decision`,
        {
          method: 'POST',
          token: ownerToken,
          body: {
            patchVersion: suggestionRes.body.suggestion.patchVersion,
            decision: 'APPROVED',
            note: 'Verified in E2E acceptance test',
          },
        }
      );
      expect(approveRes.status).toBe(200);
      expect(approveRes.body.suggestion.status).toBe('APPROVED');

      const triageRes = await httpJson<{ finding: { status: string } }>(
        apiBaseUrl,
        `/api/v1/organizations/${orgAId}/projects/${projectId}/findings/${sastFinding.id}/status`,
        {
          method: 'PATCH',
          token: ownerToken,
          body: { status: 'RESOLVED' },
        }
      );
      expect(triageRes.status).toBe(200);
      expect(triageRes.body.finding.status).toBe('RESOLVED');

      // E. Team invitation, RBAC, security policy versioning, mandatory lock, schedule, notifications
      const inviteRes = await httpJson<{ oneTimeInviteToken: string }>(
        apiBaseUrl,
        `/api/v1/organizations/${orgAId}/invitations`,
        {
          method: 'POST',
          token: ownerToken,
          body: { email: 'e2e-viewer@vibeshield.dev', role: 'VIEWER' },
        }
      );
      expect(inviteRes.status).toBe(201);

      const acceptRes = await httpJson(apiBaseUrl, '/api/v1/organizations/invitations/accept', {
        method: 'POST',
        token: viewerToken,
        body: { token: inviteRes.body.oneTimeInviteToken },
      });
      expect(acceptRes.status).toBe(200);

      const viewerBlocked = await httpJson(apiBaseUrl, `/api/v1/organizations/${orgAId}/projects`, {
        method: 'POST',
        token: viewerToken,
        body: { name: 'Forbidden', slug: 'forbidden' },
      });
      expect(viewerBlocked.status).toBe(403);

      const curPolicyRes = await httpJson<{
        policy: {
          scanners: Record<string, unknown>;
          severity: Record<string, unknown>;
          scan: Record<string, unknown>;
          mandatoryRestrictions: Record<string, unknown>;
        };
      }>(apiBaseUrl, `/api/v1/organizations/${orgAId}/policies`, { token: ownerToken });
      expect(curPolicyRes.status).toBe(200);

      const policyPut = await httpJson<{ policy: { version: number } }>(
        apiBaseUrl,
        `/api/v1/organizations/${orgAId}/policies`,
        {
          method: 'PUT',
          token: ownerToken,
          body: {
            scanners: curPolicyRes.body.policy.scanners,
            severity: { ...curPolicyRes.body.policy.severity, blockingSeverity: Severity.HIGH },
            scan: { ...curPolicyRes.body.policy.scan, defaultBranchOnly: true },
            enforcementMode: 'ENFORCED',
            mandatoryRestrictions: {
              ...curPolicyRes.body.policy.mandatoryRestrictions,
              lockDefaultBranchOnly: true,
            },
          },
        }
      );
      expect(policyPut.status).toBe(200);
      expect(policyPut.body.policy.version).toBe(1);

      const overrideBypass = await httpJson(
        apiBaseUrl,
        `/api/v1/organizations/${orgAId}/projects/${projectId}/policy`,
        {
          method: 'PUT',
          token: ownerToken,
          body: { scan: { defaultBranchOnly: false } },
        }
      );
      expect(overrideBypass.status).toBe(422);

      const nonDefaultScan = await httpJson(
        apiBaseUrl,
        `/api/v1/organizations/${orgAId}/projects/${projectId}/scans`,
        {
          method: 'POST',
          token: ownerToken,
          body: { requestedRef: 'feature/bypass' },
        }
      );
      expect(nonDefaultScan.status).toBe(422);

      const scheduleRes = await httpJson(
        apiBaseUrl,
        `/api/v1/organizations/${orgAId}/projects/${projectId}/schedule`,
        {
          method: 'PUT',
          token: ownerToken,
          body: {
            enabled: true,
            frequency: 'DAILY',
            dayOfWeek: null,
            timeOfDay: '14:00',
            timezone: 'UTC',
            branch: null,
          },
        }
      );
      expect(scheduleRes.status).toBe(200);

      // Critical/high finding scan emits notification for org owner
      const notifRes = await httpJson<{ notifications: Array<{ id: string }> }>(
        apiBaseUrl,
        `/api/v1/organizations/${orgAId}/notifications`,
        { token: ownerToken }
      );
      expect(notifRes.status).toBe(200);
      expect(notifRes.body.notifications.length).toBeGreaterThanOrEqual(1);

      // F. Reports (CSV/JSON) & CI Security Gate CLI + workflow template validation
      const csvGen = await httpJson<{ report: { id: string } }>(
        apiBaseUrl,
        `/api/v1/organizations/${orgAId}/reports/generate`,
        {
          method: 'POST',
          token: ownerToken,
          body: { reportType: 'VULNERABILITY_EXPORT', format: 'CSV' },
        }
      );
      expect(csvGen.status).toBe(201);

      const csvDl = await httpJson<string>(
        apiBaseUrl,
        `/api/v1/organizations/${orgAId}/reports/${csvGen.body.report.id}/download`,
        { token: ownerToken }
      );
      expect(csvDl.status).toBe(200);
      expect(csvDl.text).toContain('sql');

      const crossReport = await httpJson(
        apiBaseUrl,
        `/api/v1/organizations/${orgBId}/reports/${csvGen.body.report.id}/download`,
        { token: outsiderToken }
      );
      expect(crossReport.status).toBe(404);

      const ciTokenRes = await httpJson<{ oneTimeToken: string }>(
        apiBaseUrl,
        `/api/v1/organizations/${orgAId}/projects/${projectId}/ci/tokens`,
        {
          method: 'POST',
          token: ownerToken,
          body: { name: 'e2e-ci-gate' },
        }
      );
      expect(ciTokenRes.status).toBe(201);
      const ciToken = ciTokenRes.body.oneTimeToken;

      const invalidCi = await runCiSecurityGate({
        apiUrl: apiBaseUrl,
        ciToken: 'vs_ci_invalid_e2e_token',
        organizationId: orgAId,
        projectId,
        commitSha: COMMIT_SHA,
        branch: 'main',
        pollIntervalMs: 100,
        timeoutMs: 10_000,
      });
      expect(invalidCi.exitCode).toBe(CI_EXIT_CODES.INVALID_CONFIG_OR_AUTH);

      const validCi = await runCiSecurityGate({
        apiUrl: apiBaseUrl,
        ciToken,
        organizationId: orgAId,
        projectId,
        commitSha: COMMIT_SHA,
        branch: 'main',
        pullRequestNumber: 42,
        pollIntervalMs: 150,
        timeoutMs: 25_000,
      });
      expect(validCi.exitCode, `CI gate output: ${JSON.stringify(validCi)}`).toBe(
        CI_EXIT_CODES.GATE_BLOCKED
      );
      expect(validCi.output.status).toBe('BLOCKED');

      // Validate CI workflow template security properties
      const workflowYaml = await readFile(
        path.join(REPO_ROOT, '.github/workflows/vibeshield-security-gate.yml'),
        'utf8'
      );
      const workflowNonCommentYaml = workflowYaml
        .split('\n')
        .filter((line) => !line.trimStart().startsWith('#'))
        .join('\n');
      expect(workflowNonCommentYaml).toContain('contents: read');
      expect(workflowNonCommentYaml).toContain('pull_request:');
      expect(workflowNonCommentYaml).not.toContain('pull_request_target');
      expect(workflowNonCommentYaml).toContain(
        'github.event.pull_request.head.repo.full_name == github.repository'
      );
    });

    it('handles scan failure and explicit scan cancellation cleanly without crashing API or worker', async () => {
      const { apiBaseUrl } = await bootFullStack();
      const password = 'StrongE2EPassword!123';

      await httpJson(apiBaseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: { email: 'e2e-resilience@vibeshield.dev', displayName: 'Resilience', password },
      });
      const login = await httpJson<{ accessToken: string }>(apiBaseUrl, '/api/v1/auth/login', {
        method: 'POST',
        body: { email: 'e2e-resilience@vibeshield.dev', password },
      });
      const token = login.body.accessToken;

      const org = await httpJson<{ organization: { id: string } }>(
        apiBaseUrl,
        '/api/v1/organizations',
        { method: 'POST', token, body: { name: 'Resilience Org', slug: 'resilience-org' } }
      );
      const orgId = org.body.organization.id;

      const start = await httpJson<{ authorizeUrl: string }>(
        apiBaseUrl,
        `/api/v1/organizations/${orgId}/github/installations/start`,
        { method: 'POST', token, body: { mode: 'install' } }
      );
      const state = new URL(start.body.authorizeUrl).searchParams.get('state')!;
      const comp = await httpJson<{ installation: { id: string } }>(
        apiBaseUrl,
        `/api/v1/organizations/${orgId}/github/installations/complete`,
        {
          method: 'POST',
          token,
          body: { state, code: 'oauth_res', installationId: 3001 },
        }
      );
      const proj = await httpJson<{ project: { id: string } }>(
        apiBaseUrl,
        `/api/v1/organizations/${orgId}/projects`,
        { method: 'POST', token, body: { name: 'Res App', slug: 'res-app' } }
      );
      const projectId = proj.body.project.id;

      await httpJson(apiBaseUrl, `/api/v1/organizations/${orgId}/projects/${projectId}/github`, {
        method: 'POST',
        token,
        body: { installationRecordId: comp.body.installation.id, githubRepositoryId: 9101 },
      });

      // 1. Trigger failing acquisition scan (upstream 502)
      mockGitHub!.control.failTarball = true;
      const failScanRes = await httpJson<{ scan: { id: string } }>(
        apiBaseUrl,
        `/api/v1/organizations/${orgId}/projects/${projectId}/scans`,
        { method: 'POST', token, body: { requestedRef: 'main' } }
      );
      expect(failScanRes.status).toBe(201);

      const failedScan = await pollUntil(
        () =>
          httpJson<{ scan: { status: string; failureCode: string | null } }>(
            apiBaseUrl,
            `/api/v1/organizations/${orgId}/projects/${projectId}/scans/${failScanRes.body.scan.id}`,
            { token }
          ),
        (r) => r.status === 200 && r.body.scan.status === ScanLifecycleStatusValue.FAILED,
        30_000
      );
      expect(failedScan.body.scan.failureCode).toBeTruthy();

      // 2. API remains healthy after worker scan failure
      const readyRes = await httpJson<{ status: string }>(apiBaseUrl, '/api/v1/health/ready');
      expect(readyRes.status).toBe(200);
      expect(readyRes.body.status).toBe('ready');

      // 3. Cancel scan immediately after creation (with worker stopped so queued cancel is deterministic)
      await workerHost!.shutdown('PAUSE_FOR_CANCEL_TEST');
      workerHost = null;
      mockGitHub!.control.failTarball = false;

      const cancelTarget = await httpJson<{ scan: { id: string } }>(
        apiBaseUrl,
        `/api/v1/organizations/${orgId}/projects/${projectId}/scans`,
        { method: 'POST', token, body: { requestedRef: 'main' } }
      );
      expect(cancelTarget.status).toBe(201);

      const cancelRes = await httpJson<{ scan: { status: string } }>(
        apiBaseUrl,
        `/api/v1/organizations/${orgId}/projects/${projectId}/scans/${cancelTarget.body.scan.id}/cancel`,
        { method: 'POST', token, body: { reason: 'E2E cancellation verification' } }
      );
      expect(cancelRes.status).toBe(200);
      expect(cancelRes.body.scan.status).toBe(ScanLifecycleStatusValue.CANCELLED);
    });
  }
);
