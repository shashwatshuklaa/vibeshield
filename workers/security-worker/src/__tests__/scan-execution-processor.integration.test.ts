import { randomBytes } from 'node:crypto';
import { mkdtemp, readdir, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import zlib from 'node:zlib';
import { pack as createTarPack } from 'tar-stream';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  connectDatabase,
  createQueuedScanWithOutbox,
  disconnectDatabase,
  GitHubInstallationModel,
  GitHubInstallationStatusValue,
  InstallationAvailabilityValue,
  OrganizationModel,
  ProjectModel,
  ProjectRepositoryConnectionModel,
  reclaimExpiredScanLease,
  RepositoryAccessStateValue,
  ScanDispatchOutboxModel,
  ScanFindingOccurrenceModel,
  ScanModel,
  setScanResolvedCommitWithLease,
  UserModel,
  VulnerabilityFindingModel,
} from '@vibeshield/database';
import { UnrecoverableError, type Job, type ScanQueueJobPayload } from '@vibeshield/queue';
import {
  ScanFailureCodeValue,
  ScanLifecycleStatusValue,
  ScanTriggerSourceValue,
} from '@vibeshield/types';
import {
  createSecurityScanProcessor,
  loadWorkerConfig,
  type AcquiredRepositoryArchive,
  type ScannerCommandExecutor,
  type WorkerConfig,
} from '../index.js';

const REPLICA_URI = process.env.MONGODB_INTEGRATION_URI;

async function buildSampleTarGzBuffer(
  files: Record<string, string> = {
    'acme-app-sha/src/app.ts': 'const query = "SELECT * FROM users";\n',
    'acme-app-sha/package-lock.json': '{"name":"acme-app","version":"1.0.0"}\n',
  }
): Promise<Buffer> {
  const pack = createTarPack();
  for (const [name, content] of Object.entries(files)) {
    pack.entry({ name, mode: 0o644 }, content);
  }
  pack.finalize();

  const chunks: Buffer[] = [];
  for await (const chunk of pack) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return zlib.gzipSync(Buffer.concat(chunks));
}

function toArchiveHandle(scanId: string, tarGz: Buffer): AcquiredRepositoryArchive {
  return {
    scanId,
    contentType: 'application/gzip',
    declaredContentLength: tarGz.length,
    maxArchiveBytes: 100 * 1024 * 1024,
    stream: Readable.from([tarGz]),
    bytesReceived: () => tarGz.length,
    abort: () => undefined,
  };
}

function makeFakeJob(scanId: string): Job<ScanQueueJobPayload, unknown, 'scan'> {
  return {
    id: `scan-${scanId}-1`,
    name: 'scan',
    data: { scanId },
    attemptsMade: 0,
  } as unknown as Job<ScanQueueJobPayload, unknown, 'scan'>;
}

describe.skipIf(!REPLICA_URI)(
  '@vibeshield/security-worker End-to-End Scanner Execution Integration Tests',
  () => {
    let tempRoot = '';
    const commitSha = 'a'.repeat(40);

    beforeAll(async () => {
      await connectDatabase(REPLICA_URI!);
      tempRoot = await mkdtemp(path.join(os.tmpdir(), 'vs-scanner-int-'));
    });

    afterAll(async () => {
      if (tempRoot) {
        await rm(tempRoot, { recursive: true, force: true }).catch(() => undefined);
      }
      await disconnectDatabase();
    });

    beforeEach(async () => {
      await Promise.all([
        VulnerabilityFindingModel.deleteMany({}),
        ScanFindingOccurrenceModel.deleteMany({}),
        ScanDispatchOutboxModel.deleteMany({}),
        ScanModel.deleteMany({}),
        ProjectRepositoryConnectionModel.deleteMany({}),
        GitHubInstallationModel.deleteMany({}),
        ProjectModel.deleteMany({}),
        OrganizationModel.deleteMany({}),
        UserModel.deleteMany({}),
      ]);
    });

    async function seedQueuedScan() {
      const suffix = randomBytes(4).toString('hex');
      const user = await UserModel.create({
        email: `scanner-${suffix}@example.com`,
        passwordHash: '$2b$10$abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH',
        displayName: 'Scanner Test User',
      });
      const org = await OrganizationModel.create({
        name: `Scanner Org ${suffix}`,
        slug: `scanner-org-${suffix}`,
        createdBy: user._id,
      });
      const project = await ProjectModel.create({
        organizationId: org._id,
        name: `Scanner Project ${suffix}`,
        slug: `scanner-proj-${suffix}`,
        createdBy: user._id,
      });
      const installation = await GitHubInstallationModel.create({
        organizationId: org._id,
        githubInstallationId: Math.floor(Math.random() * 1_000_000) + 10_000,
        githubAppId: 9001,
        accountId: 90_001,
        accountLogin: 'acme-sec',
        accountType: 'Organization',
        repositorySelection: 'selected',
        grantedPermissions: { contents: 'read' },
        status: GitHubInstallationStatusValue.ACTIVE,
        isActive: true,
        connectedByUserId: user._id,
        lastSyncedAt: new Date(),
      });
      const conn = await ProjectRepositoryConnectionModel.create({
        organizationId: org._id,
        projectId: project._id,
        installationRecordId: installation._id,
        githubInstallationId: installation.githubInstallationId,
        githubRepositoryId: Math.floor(Math.random() * 1_000_000) + 20_000,
        ownerLogin: 'acme-sec',
        repoName: 'web-app',
        fullName: 'acme-sec/web-app',
        defaultBranch: 'main',
        isPrivate: true,
        isArchivedOnGitHub: false,
        repositoryAccessState: RepositoryAccessStateValue.CONNECTED,
        installationAvailability: InstallationAvailabilityValue.ACTIVE,
        connectedByUserId: user._id,
        connectedAt: new Date(),
        lastSyncedAt: new Date(),
      });

      const created = await createQueuedScanWithOutbox({
        organizationId: org._id.toString(),
        projectId: project._id.toString(),
        repositoryConnectionId: conn._id.toString(),
        githubInstallationId: installation.githubInstallationId,
        githubRepositoryId: conn.githubRepositoryId,
        requestedByUserId: user._id.toString(),
        requestedRef: 'main',
        triggerSource: ScanTriggerSourceValue.MANUAL,
        idempotencyKey: `idem-${randomBytes(6).toString('hex')}`,
        maxAttempts: 3,
      });

      return {
        organizationId: org._id.toString(),
        projectId: project._id.toString(),
        scanId: created.scan.id,
        connectionId: conn._id.toString(),
      };
    }

    function makeWorkerConfig(overrides: Partial<WorkerConfig> = {}): WorkerConfig {
      return {
        ...loadWorkerConfig({
          NODE_ENV: 'test',
          LOG_LEVEL: 'silent',
          MONGODB_URI: REPLICA_URI!,
          REDIS_URL: 'redis://127.0.0.1:6379/0',
          INTERNAL_API_BASE_URL: 'http://127.0.0.1:4001',
          INTERNAL_WORKER_AUTH_SECRET: 'InternalWorkerSecret_AtLeast32CharactersLong!',
          SCANNER_TRIVY_CACHE_DIR: '/var/cache/vibeshield/trivy',
          SCANNER_OSV_LOCAL_DB_DIR: '/var/cache/vibeshield/osv',
          SCANNER_SEMGREP_RULES_DIR: '/var/cache/vibeshield/semgrep-rules',
        }),
        workspaceParentDir: tempRoot,
        heartbeatIntervalMs: 500,
        ...overrides,
      };
    }

    it('executes all four scanners, redacts secret findings, persists findings + occurrences, and completes scan', async () => {
      const seeded = await seedQueuedScan();
      const tarGz = await buildSampleTarGzBuffer();
      const rawSecret = 'ghp_1234567890abcdef1234567890abcdef1234';

      const executor: ScannerCommandExecutor = async (req) => {
        if (req.scannerName === 'semgrep') {
          return {
            exitCode: 0,
            stdout: JSON.stringify({
              version: '1.99.0',
              results: [
                {
                  check_id: 'js.sqli',
                  path: '/workspace/src/app.ts',
                  start: { line: 1, col: 1 },
                  end: { line: 1, col: 30 },
                  extra: {
                    message: 'Possible SQL injection',
                    severity: 'ERROR',
                    lines: 'const query = "SELECT * FROM users";',
                    metadata: { cwe: ['CWE-89'], confidence: 'HIGH' },
                  },
                },
              ],
            }),
            stderr: '',
            timedOut: false,
            aborted: false,
          };
        }
        if (req.scannerName === 'gitleaks') {
          return {
            exitCode: 1,
            stdout: JSON.stringify([
              {
                RuleID: 'github-pat',
                Description: 'GitHub Token',
                File: '/workspace/src/app.ts',
                StartLine: 2,
                EndLine: 2,
                Match: `TOKEN=${rawSecret}`,
                Secret: rawSecret,
              },
            ]),
            stderr: '',
            timedOut: false,
            aborted: false,
          };
        }
        if (req.scannerName === 'trivy') {
          return {
            exitCode: 0,
            stdout: JSON.stringify({
              Metadata: { Version: '0.58.1' },
              Results: [
                {
                  Target: 'package-lock.json',
                  Vulnerabilities: [
                    {
                      VulnerabilityID: 'CVE-2024-9999',
                      PkgName: 'express',
                      InstalledVersion: '4.17.1',
                      FixedVersion: '4.19.2',
                      Severity: 'MEDIUM',
                      Title: 'Open Redirect',
                    },
                  ],
                },
              ],
            }),
            stderr: '',
            timedOut: false,
            aborted: false,
          };
        }
        return {
          exitCode: 1,
          stdout: JSON.stringify({
            results: [
              {
                source: { path: '/workspace/package-lock.json' },
                packages: [
                  {
                    package: { name: 'minimist', version: '1.2.5' },
                    vulnerabilities: [
                      {
                        id: 'GHSA-xvch-5gv4-984h',
                        aliases: ['CVE-2021-44906'],
                        summary: 'Prototype Pollution',
                        database_specific: { severity: 'CRITICAL' },
                      },
                    ],
                  },
                ],
              },
            ],
          }),
          stderr: '',
          timedOut: false,
          aborted: false,
        };
      };

      const processor = createSecurityScanProcessor({
        config: makeWorkerConfig(),
        workerId: 'security-worker',
        scannerExecutor: executor,
        acquisitionClient: {
          acquireRepositoryArchive: async ({ scanId, leaseToken }) => {
            await setScanResolvedCommitWithLease({
              scanId,
              organizationId: seeded.organizationId,
              projectId: seeded.projectId,
              leaseToken,
              resolvedCommitSha: commitSha,
            });
            return toArchiveHandle(scanId, tarGz);
          },
        },
      });

      const outcome = await processor({ scanId: seeded.scanId }, makeFakeJob(seeded.scanId));
      expect(outcome.status).toBe('COMPLETED');
      if (outcome.status === 'COMPLETED') {
        expect(outcome.findingCount).toBe(4);
        expect(outcome.stages.map((s) => [s.scannerName, s.status, s.findingCount])).toEqual([
          ['semgrep', 'COMPLETED', 1],
          ['gitleaks', 'COMPLETED', 1],
          ['trivy', 'COMPLETED', 1],
          ['osv', 'COMPLETED', 1],
        ]);
      }

      const scanDoc = await ScanModel.findById(seeded.scanId).lean();
      expect(scanDoc?.status).toBe(ScanLifecycleStatusValue.COMPLETED);
      expect(scanDoc?.findingSummary).toEqual({
        totalFindings: 4,
        criticalCount: 2,
        highCount: 1,
        mediumCount: 1,
        lowCount: 0,
        infoCount: 0,
      });

      const persistedFindings = await VulnerabilityFindingModel.find({
        organizationId: seeded.organizationId,
        projectId: seeded.projectId,
      }).lean();
      expect(persistedFindings).toHaveLength(4);
      const secretFinding = persistedFindings.find((f) => f.scanner.scannerName === 'gitleaks');
      expect(secretFinding?.evidence.redactedExcerpt).not.toContain(rawSecret);

      const occurrences = await ScanFindingOccurrenceModel.find({ scanId: seeded.scanId }).lean();
      expect(occurrences).toHaveLength(4);

      // Ephemeral workspace must be cleaned up
      const remainingEntries = await readdir(tempRoot);
      expect(remainingEntries.filter((name) => name.startsWith('vs-ws-'))).toEqual([]);
    });

    it('fails scan explicitly when a scanner fails and does not mark scan COMPLETED', async () => {
      const seeded = await seedQueuedScan();
      const tarGz = await buildSampleTarGzBuffer();

      const executor: ScannerCommandExecutor = async (req) => {
        if (req.scannerName === 'semgrep') {
          return {
            exitCode: 2,
            stdout: '',
            stderr: 'semgrep fatal syntax crash',
            timedOut: false,
            aborted: false,
          };
        }
        return { exitCode: 0, stdout: '{}', stderr: '', timedOut: false, aborted: false };
      };

      const processor = createSecurityScanProcessor({
        config: makeWorkerConfig(),
        workerId: 'security-worker',
        scannerExecutor: executor,
        acquisitionClient: {
          acquireRepositoryArchive: async ({ scanId, leaseToken }) => {
            await setScanResolvedCommitWithLease({
              scanId,
              organizationId: seeded.organizationId,
              projectId: seeded.projectId,
              leaseToken,
              resolvedCommitSha: commitSha,
            });
            return toArchiveHandle(scanId, tarGz);
          },
        },
      });

      await expect(
        processor({ scanId: seeded.scanId }, makeFakeJob(seeded.scanId))
      ).rejects.toBeInstanceOf(UnrecoverableError);

      const scanDoc = await ScanModel.findById(seeded.scanId).lean();
      expect(scanDoc?.status).toBe(ScanLifecycleStatusValue.FAILED);
      expect(scanDoc?.failureCode).toBe(ScanFailureCodeValue.SCANNER_EXECUTION_FAILED);
      expect(scanDoc?.scannerStages[0]?.status).toBe('FAILED');
      expect(scanDoc?.scannerStages[1]?.status).toBe('SKIPPED');
    });

    it('fences stale worker when lease is reclaimed mid-scanner execution', async () => {
      const seeded = await seedQueuedScan();
      const tarGz = await buildSampleTarGzBuffer();

      const executor: ScannerCommandExecutor = async (req) => {
        if (req.scannerName === 'semgrep') {
          // Simulate lease expiration + reclaim by a newer worker mid-scan
          await ScanModel.updateOne(
            { _id: seeded.scanId },
            { $set: { 'lease.expiresAt': new Date(Date.now() - 10_000) } }
          );
          await reclaimExpiredScanLease({
            scanId: seeded.scanId,
            organizationId: seeded.organizationId,
            projectId: seeded.projectId,
            workerId: 'newer-worker',
          });
        }
        return {
          exitCode: 0,
          stdout: JSON.stringify({ version: '1.99.0', results: [] }),
          stderr: '',
          timedOut: false,
          aborted: false,
        };
      };

      const processor = createSecurityScanProcessor({
        config: makeWorkerConfig({ enabledScanners: ['semgrep', 'gitleaks'] }),
        workerId: 'stale-worker',
        scannerExecutor: executor,
        acquisitionClient: {
          acquireRepositoryArchive: async ({ scanId, leaseToken }) => {
            await setScanResolvedCommitWithLease({
              scanId,
              organizationId: seeded.organizationId,
              projectId: seeded.projectId,
              leaseToken,
              resolvedCommitSha: commitSha,
            });
            return toArchiveHandle(scanId, tarGz);
          },
        },
      });

      const outcome = await processor({ scanId: seeded.scanId }, makeFakeJob(seeded.scanId));
      expect(outcome.status).toBe('LEASE_LOST');

      const scanDoc = await ScanModel.findById(seeded.scanId).lean();
      expect(scanDoc?.status).toBe(ScanLifecycleStatusValue.ACQUIRING);
      expect(scanDoc?.attemptCount).toBe(2);
      expect(
        await VulnerabilityFindingModel.countDocuments({ organizationId: seeded.organizationId })
      ).toBe(0);
    });
  }
);
