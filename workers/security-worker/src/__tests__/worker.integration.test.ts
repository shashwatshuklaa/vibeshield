import { randomBytes } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { mkdtemp, mkdir, readdir, rm, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import zlib from 'node:zlib';
import { pack as createTarPack } from 'tar-stream';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  claimQueuedScanForAcquisition,
  connectDatabase,
  createQueuedScanWithOutbox,
  DatabaseConnectionManager,
  disconnectDatabase,
  GitHubInstallationModel,
  GitHubInstallationStatusValue,
  InstallationAvailabilityValue,
  OrganizationModel,
  OutboxDispatchStateValue,
  ProjectModel,
  ProjectRepositoryConnectionModel,
  reclaimExpiredScanLease,
  RepositoryAccessStateValue,
  requestScanCancellation,
  ScanDispatchOutboxModel,
  ScanModel,
  setScanResolvedCommitWithLease,
  UserModel,
} from '@vibeshield/database';
import {
  QUEUE_NAMES,
  UnrecoverableError,
  type Job,
  type ManagedWorkerHandle,
  type ScanQueueJobPayload,
} from '@vibeshield/queue';
import {
  ScanFailureCodeValue,
  ScanLifecycleStatusValue,
  ScanTriggerSourceValue,
} from '@vibeshield/types';
import {
  createScanAcquisitionProcessor,
  createSecurityWorkerRuntime,
  extractRepositoryArchive,
  InternalAcquisitionError,
  loadWorkerConfig,
  WORKER_LEASE_FILE_SUFFIX,
  WORKER_WORKSPACE_ROOT_PREFIX,
  type AcquiredRepositoryArchive,
  type WorkerConfig,
} from '../index.js';

const REPLICA_URI = process.env.MONGODB_INTEGRATION_URI;

class MockWorkerHandle extends EventEmitter {
  public running = true;
  public readyError: Error | null = null;
  public closeCalls: boolean[] = [];

  async waitUntilReady(): Promise<void> {
    if (this.readyError) {
      throw this.readyError;
    }
    this.emit('ready');
  }

  isRunning(): boolean {
    return this.running;
  }

  async close(force = false): Promise<void> {
    this.closeCalls.push(force);
    this.running = false;
    this.emit('closed');
  }
}

describe.skipIf(!REPLICA_URI)(
  '@vibeshield/security-worker Real MongoDB Lifecycle Integration Tests',
  () => {
    const activeManagers: DatabaseConnectionManager[] = [];

    afterAll(async () => {
      for (const mgr of activeManagers.splice(0)) {
        await mgr.disconnect().catch(() => undefined);
      }
    });

    it('connects real MongoDB before becoming ready and disconnects cleanly on stop()', async () => {
      const dbManager = new DatabaseConnectionManager({ logger: {} });
      activeManagers.push(dbManager);

      const mockWorker = new MockWorkerHandle();
      const config = loadWorkerConfig({
        NODE_ENV: 'test',
        LOG_LEVEL: 'silent',
        MONGODB_URI: REPLICA_URI!,
        REDIS_URL: 'redis://localhost:6379/0',
      });

      const runtime = createSecurityWorkerRuntime({
        config,
        processor: async () => undefined,
        databaseManager: dbManager,
        workerFactory: (_proc, opts) => {
          // MongoDB must already be connected BEFORE BullMQ worker factory runs
          expect(dbManager.isConnected()).toBe(true);
          return {
            name: QUEUE_NAMES.SCAN_JOBS,
            worker: mockWorker as unknown as ManagedWorkerHandle['worker'],
            concurrency: opts.concurrency ?? 2,
            close: (force?: boolean) => mockWorker.close(force),
          };
        },
      });

      expect(dbManager.isConnected()).toBe(false);
      await runtime.start();

      expect(runtime.isReady()).toBe(true);
      expect(runtime.getStatus().database).toEqual({
        state: 'connected',
        isConnected: true,
      });

      const stopOutcome = await runtime.stop();
      expect(stopOutcome).toEqual({ timedOut: false });
      expect(runtime.isReady()).toBe(false);
      expect(dbManager.isConnected()).toBe(false);
      expect(runtime.getStatus().database.state).toBe('disconnected');
    });

    it('rolls back real MongoDB connection if Redis/BullMQ worker initialization fails', async () => {
      const dbManager = new DatabaseConnectionManager({ logger: {} });
      activeManagers.push(dbManager);

      const failingWorker = new MockWorkerHandle();
      failingWorker.readyError = new Error('Redis connection failed after Mongo connected');

      const config = loadWorkerConfig({
        NODE_ENV: 'test',
        LOG_LEVEL: 'silent',
        MONGODB_URI: REPLICA_URI!,
        REDIS_URL: 'redis://default:SuperSecretRedis99!@localhost:6379/0',
      });

      const runtime = createSecurityWorkerRuntime({
        config,
        processor: async () => undefined,
        databaseManager: dbManager,
        workerFactory: (_proc, opts) => ({
          name: QUEUE_NAMES.SCAN_JOBS,
          worker: failingWorker as unknown as ManagedWorkerHandle['worker'],
          concurrency: opts.concurrency ?? 2,
          close: (force?: boolean) => failingWorker.close(force),
        }),
      });

      await expect(runtime.start()).rejects.toMatchObject({
        code: 'WORKER_STARTUP_FAILED',
      });
      expect(dbManager.isConnected()).toBe(false);
      expect(failingWorker.closeCalls).toEqual([true]);
      expect(runtime.isReady()).toBe(false);
    });
  }
);

async function buildSampleTarGzBuffer(
  files: Record<string, string> = { 'acme-app-sha/README.md': '# Hello VibeShield\n' }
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

async function seedScanContext(maxAttempts = 3) {
  const suffix = randomBytes(4).toString('hex');
  const user = await UserModel.create({
    email: `worker-int-${suffix}@vibeshield.test`,
    passwordHash: 'argon2id$dummyhash$1234567890abcdef',
    displayName: 'Worker Int User',
    status: 'ACTIVE',
  });
  const org = await OrganizationModel.create({
    name: `Worker Int Org ${suffix}`,
    slug: `worker-int-org-${suffix}`,
    createdBy: user._id,
  });
  const project = await ProjectModel.create({
    organizationId: org._id,
    name: `Worker Int Proj ${suffix}`,
    slug: `worker-int-proj-${suffix}`,
    createdBy: user._id,
  });
  const installation = await GitHubInstallationModel.create({
    organizationId: org._id,
    githubInstallationId: 5000 + Math.floor(Math.random() * 10_000),
    githubAppId: 9001,
    accountId: 7001,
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
    githubRepositoryId: 8000 + Math.floor(Math.random() * 10_000),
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

  const { scan } = await createQueuedScanWithOutbox({
    organizationId: org._id.toString(),
    projectId: project._id.toString(),
    repositoryConnectionId: conn._id.toString(),
    githubInstallationId: installation.githubInstallationId,
    githubRepositoryId: conn.githubRepositoryId,
    requestedRef: 'main',
    triggerSource: ScanTriggerSourceValue.MANUAL,
    createdByUserId: user._id.toString(),
    maxAttempts,
  });

  return {
    userId: user._id.toString(),
    orgId: org._id.toString(),
    projectId: project._id.toString(),
    scanId: scan.id,
  };
}

function makeFakeJob(scanId: string): Job<ScanQueueJobPayload, any, 'scan'> {
  return {
    id: `scan-${scanId}-1`,
    name: 'scan',
    data: { scanId },
    attemptsMade: 0,
  } as unknown as Job<ScanQueueJobPayload, any, 'scan'>;
}

describe.skipIf(!REPLICA_URI)(
  '@vibeshield/security-worker Acquisition & Heartbeat MongoDB Replica-Set Integration Tests',
  () => {
    let workspaceRoot: string;

    beforeAll(async () => {
      await connectDatabase(REPLICA_URI!);
      workspaceRoot = await mkdtemp(path.join(os.tmpdir(), 'vs-worker-int-'));
    });

    afterAll(async () => {
      await disconnectDatabase();
      if (workspaceRoot) {
        await rm(workspaceRoot, { recursive: true, force: true }).catch(() => undefined);
      }
    });

    beforeEach(async () => {
      await Promise.all([
        ScanDispatchOutboxModel.deleteMany({}),
        ScanModel.deleteMany({}),
        ProjectRepositoryConnectionModel.deleteMany({}),
        GitHubInstallationModel.deleteMany({}),
        ProjectModel.deleteMany({}),
        OrganizationModel.deleteMany({}),
        UserModel.deleteMany({}),
      ]);
    });

    function buildConfig(overrides: Partial<WorkerConfig> = {}): WorkerConfig {
      return {
        ...loadWorkerConfig({
          NODE_ENV: 'test',
          LOG_LEVEL: 'silent',
          MONGODB_URI: REPLICA_URI!,
          REDIS_URL: 'redis://127.0.0.1:6379/0',
          WORKER_WORKSPACE_DIR: workspaceRoot,
          WORKER_LEASE_DURATION_MS: '5000',
          WORKER_HEARTBEAT_INTERVAL_MS: '1000',
          INTERNAL_API_BASE_URL: 'http://127.0.0.1:4100',
          INTERNAL_WORKER_AUTH_SECRET: 'IntegrationTestWorkerAuthSecret_AtLeast32Chars!',
        }),
        ...overrides,
      };
    }

    it('claims queued scan, acquires/extracts archive, transitions to PREPARED (not COMPLETED), suppresses outbox, and cleans workspace', async () => {
      const ctx = await seedScanContext();
      const tarball = await buildSampleTarGzBuffer();
      const commitSha = 'b'.repeat(40);

      const processor = createScanAcquisitionProcessor({
        config: buildConfig(),
        workerId: 'worker-int-1',
        acquisitionClient: {
          acquireRepositoryArchive: async ({
            scanId,
            leaseToken,
          }): Promise<AcquiredRepositoryArchive> => {
            const persisted = await setScanResolvedCommitWithLease({
              scanId,
              organizationId: ctx.orgId,
              projectId: ctx.projectId,
              leaseToken,
              resolvedCommitSha: commitSha,
            });
            expect(persisted.status).toBe('UPDATED');
            return {
              scanId,
              contentType: 'application/gzip',
              declaredContentLength: tarball.length,
              maxArchiveBytes: 1024 * 1024,
              stream: Readable.from([tarball]),
              bytesReceived: () => tarball.length,
              abort: () => undefined,
            };
          },
        },
      });

      const outcome = await processor({ scanId: ctx.scanId }, makeFakeJob(ctx.scanId));
      expect(outcome).toMatchObject({
        status: 'PREPARED',
        scanId: ctx.scanId,
        resolvedCommitSha: commitSha,
      });

      const scanDoc = await ScanModel.findById(ctx.scanId).lean();
      expect(scanDoc?.status).toBe(ScanLifecycleStatusValue.PREPARED);
      expect(scanDoc?.isActive).toBe(false);
      expect(scanDoc?.preparedAt).toBeInstanceOf(Date);
      expect(scanDoc?.completedAt).toBeNull();
      expect(scanDoc?.lease).toBeNull();
      expect(scanDoc?.acquisition?.resolvedCommitSha).toBe(commitSha);
      expect(scanDoc?.acquisition?.extractedFileCount).toBe(1);

      const outbox = await ScanDispatchOutboxModel.findOne({ scanId: ctx.scanId }).lean();
      expect(outbox?.state).toBe(OutboxDispatchStateValue.SUPPRESSED);

      const remainingDirs = await readdir(workspaceRoot);
      expect(remainingDirs).toEqual([]);
    });

    it('fences concurrent duplicate job executions so only one worker claims and executes', async () => {
      const ctx = await seedScanContext();
      const tarball = await buildSampleTarGzBuffer();
      const commitSha = 'c'.repeat(40);
      let acquireCount = 0;

      const makeProc = (workerId: string) =>
        createScanAcquisitionProcessor({
          config: buildConfig(),
          workerId,
          acquisitionClient: {
            acquireRepositoryArchive: async ({ scanId, leaseToken }) => {
              acquireCount += 1;
              await setScanResolvedCommitWithLease({
                scanId,
                organizationId: ctx.orgId,
                projectId: ctx.projectId,
                leaseToken,
                resolvedCommitSha: commitSha,
              });
              await new Promise((resolve) => setTimeout(resolve, 40));
              return {
                scanId,
                contentType: 'application/gzip',
                declaredContentLength: tarball.length,
                maxArchiveBytes: 1024 * 1024,
                stream: Readable.from([tarball]),
                bytesReceived: () => tarball.length,
                abort: () => undefined,
              };
            },
          },
        });

      const [res1, res2] = await Promise.all([
        makeProc('worker-dup-1')({ scanId: ctx.scanId }, makeFakeJob(ctx.scanId)),
        makeProc('worker-dup-2')({ scanId: ctx.scanId }, makeFakeJob(ctx.scanId)),
      ]);

      const statuses = [res1.status, res2.status].sort();
      expect(statuses).toContain('PREPARED');
      expect(statuses.some((s) => s === 'SKIPPED_NOT_CLAIMABLE' || s === 'SKIPPED_TERMINAL')).toBe(
        true
      );
      expect(acquireCount).toBe(1);
    });

    it('detects lease loss via heartbeat when another worker reclaims an expired lease and aborts without overwriting', async () => {
      const ctx = await seedScanContext();
      const commitSha = 'd'.repeat(40);

      let releaseReclaim!: () => void;
      const acquireStarted = new Promise<void>((resolve) => {
        releaseReclaim = resolve;
      });

      const processor = createScanAcquisitionProcessor({
        config: buildConfig({ leaseDurationMs: 5_000, heartbeatIntervalMs: 50 }),
        workerId: 'worker-stale-1',
        acquisitionClient: {
          acquireRepositoryArchive: async ({ scanId, leaseToken, signal }) => {
            await setScanResolvedCommitWithLease({
              scanId,
              organizationId: ctx.orgId,
              projectId: ctx.projectId,
              leaseToken,
              resolvedCommitSha: commitSha,
            });
            releaseReclaim();
            return await new Promise<AcquiredRepositoryArchive>((_resolve, reject) => {
              signal?.addEventListener('abort', () => {
                reject(new InternalAcquisitionError('ACQUISITION_CANCELLED', 'Lease lost'));
              });
            });
          },
        },
      });

      const runPromise = processor({ scanId: ctx.scanId }, makeFakeJob(ctx.scanId));
      await acquireStarted;

      // Force lease expiration in MongoDB and reclaim with a second worker.
      await ScanModel.updateOne(
        { _id: ctx.scanId },
        { $set: { 'lease.expiresAt': new Date(Date.now() - 10_000) } }
      );
      const reclaimed = await reclaimExpiredScanLease({
        scanId: ctx.scanId,
        organizationId: ctx.orgId,
        projectId: ctx.projectId,
        workerId: 'worker-new-2',
        leaseDurationMs: 60_000,
      });
      expect(reclaimed.status).toBe('RECLAIMED');

      const result = await runPromise;
      expect(result).toEqual({ status: 'LEASE_LOST', scanId: ctx.scanId });

      const scanDoc = await ScanModel.findById(ctx.scanId).lean();
      expect(scanDoc?.status).toBe(ScanLifecycleStatusValue.ACQUIRING);
      expect(scanDoc?.lease?.workerId).toBe('worker-new-2');
    });

    it('detects cancellation via heartbeat during acquisition and converges to CANCELLED with suppressed outbox', async () => {
      const ctx = await seedScanContext();
      let markInAcquire!: () => void;
      const inAcquire = new Promise<void>((resolve) => {
        markInAcquire = resolve;
      });

      const processor = createScanAcquisitionProcessor({
        config: buildConfig({ leaseDurationMs: 10_000, heartbeatIntervalMs: 40 }),
        workerId: 'worker-cancel-1',
        acquisitionClient: {
          acquireRepositoryArchive: async ({ signal }) => {
            markInAcquire();
            return await new Promise<AcquiredRepositoryArchive>((_resolve, reject) => {
              signal?.addEventListener('abort', () => {
                reject(new InternalAcquisitionError('ACQUISITION_CANCELLED', 'Cancelled'));
              });
            });
          },
        },
      });

      const runPromise = processor({ scanId: ctx.scanId }, makeFakeJob(ctx.scanId));
      await inAcquire;

      await requestScanCancellation({
        scanId: ctx.scanId,
        organizationId: ctx.orgId,
        projectId: ctx.projectId,
        requestedByUserId: ctx.userId,
        reason: 'User cancelled scan',
      });

      const result = await runPromise;
      expect(result).toEqual({ status: 'CANCELLED', scanId: ctx.scanId });

      const scanDoc = await ScanModel.findById(ctx.scanId).lean();
      expect(scanDoc?.status).toBe(ScanLifecycleStatusValue.CANCELLED);
      expect(scanDoc?.isActive).toBe(false);

      const outbox = await ScanDispatchOutboxModel.findOne({ scanId: ctx.scanId }).lean();
      expect(outbox?.state).toBe(OutboxDispatchStateValue.SUPPRESSED);
    });

    it('releases lease for retry on transient error and fails permanently when maxAttempts is exhausted', async () => {
      const ctx = await seedScanContext(2);

      const failingClient = {
        acquireRepositoryArchive: async (): Promise<AcquiredRepositoryArchive> => {
          throw new InternalAcquisitionError('ACQUISITION_TIMEOUT', 'Gateway timeout', {
            timeoutPhase: 'headers',
          });
        },
      };

      const processor = createScanAcquisitionProcessor({
        config: buildConfig(),
        workerId: 'worker-retry-1',
        acquisitionClient: failingClient,
      });

      // Attempt 1 (attemptCount: 1 < maxAttempts: 2) -> retryable Error, scan returns to QUEUED
      const err1 = await processor({ scanId: ctx.scanId }, makeFakeJob(ctx.scanId)).catch((e) => e);
      expect(err1).toBeInstanceOf(Error);
      expect(err1).not.toBeInstanceOf(UnrecoverableError);

      const afterAttempt1 = await ScanModel.findById(ctx.scanId).lean();
      expect(afterAttempt1?.status).toBe(ScanLifecycleStatusValue.QUEUED);
      expect(afterAttempt1?.attemptCount).toBe(1);
      expect(afterAttempt1?.lease).toBeNull();

      // Attempt 2 (attemptCount: 2 === maxAttempts: 2) -> UnrecoverableError, scan transitions to FAILED
      const err2 = await processor({ scanId: ctx.scanId }, makeFakeJob(ctx.scanId)).catch((e) => e);
      expect(err2).toBeInstanceOf(UnrecoverableError);

      const afterAttempt2 = await ScanModel.findById(ctx.scanId).lean();
      expect(afterAttempt2?.status).toBe(ScanLifecycleStatusValue.FAILED);
      expect(afterAttempt2?.isActive).toBe(false);
      expect(afterAttempt2?.failureCode).toBe(ScanFailureCodeValue.GITHUB_UNAVAILABLE);

      const outbox = await ScanDispatchOutboxModel.findOne({ scanId: ctx.scanId }).lean();
      expect(outbox?.state).toBe(OutboxDispatchStateValue.SUPPRESSED);
    });

    it('handles Promise.all race between requestScanCancellation and post-extraction PREPARED finalization atomically', async () => {
      const ctx = await seedScanContext();
      const tarball = await buildSampleTarGzBuffer();
      const commitSha = 'e'.repeat(40);

      let extractionEntered!: () => void;
      const extractionEnteredPromise = new Promise<void>((resolve) => {
        extractionEntered = resolve;
      });
      let allowExtractionFinish!: () => void;
      const allowExtractionFinishPromise = new Promise<void>((resolve) => {
        allowExtractionFinish = resolve;
      });

      const processor = createScanAcquisitionProcessor({
        config: buildConfig({ heartbeatIntervalMs: 5_000, leaseDurationMs: 20_000 }),
        workerId: 'worker-race-1',
        acquisitionClient: {
          acquireRepositoryArchive: async ({ scanId, leaseToken }) => {
            await setScanResolvedCommitWithLease({
              scanId,
              organizationId: ctx.orgId,
              projectId: ctx.projectId,
              leaseToken,
              resolvedCommitSha: commitSha,
            });
            return {
              scanId,
              contentType: 'application/gzip',
              declaredContentLength: tarball.length,
              maxArchiveBytes: 1024 * 1024,
              stream: Readable.from([tarball]),
              bytesReceived: () => tarball.length,
              abort: () => undefined,
            };
          },
        },
        extractArchive: async (input) => {
          const handle = await extractRepositoryArchive(input);
          extractionEntered();
          await allowExtractionFinishPromise;
          return handle;
        },
      });

      const workerPromise = processor({ scanId: ctx.scanId }, makeFakeJob(ctx.scanId));
      await extractionEnteredPromise;

      allowExtractionFinish();
      const [workerOutcome, cancelOutcome] = await Promise.all([
        workerPromise,
        requestScanCancellation({
          scanId: ctx.scanId,
          organizationId: ctx.orgId,
          projectId: ctx.projectId,
          requestedByUserId: ctx.userId,
          reason: 'Concurrent race cancellation',
        }),
      ]);

      expect(['PREPARED', 'CANCELLED']).toContain(workerOutcome.status);
      const finalScan = await ScanModel.findById(ctx.scanId).lean();
      expect(finalScan?.isActive).toBe(false);
      expect([ScanLifecycleStatusValue.PREPARED, ScanLifecycleStatusValue.CANCELLED]).toContain(
        finalScan?.status
      );
      if (cancelOutcome.status === 'CANCELLATION_REQUESTED') {
        expect(workerOutcome.status).toBe('CANCELLED');
        expect(finalScan?.status).toBe(ScanLifecycleStatusValue.CANCELLED);
      }

      const outbox = await ScanDispatchOutboxModel.findOne({ scanId: ctx.scanId }).lean();
      expect(outbox?.state).toBe(OutboxDispatchStateValue.SUPPRESSED);
      expect(await readdir(workspaceRoot)).toEqual([]);
    });

    it('runs startup cleanup safely across sibling workers on a shared volume with real MongoDB leases', async () => {
      const ctx = await seedScanContext();
      const sharedRoot = await mkdtemp(path.join(workspaceRoot, 'shared-host-'));

      try {
        const makeStubDbManager = () => {
          let connected = true;
          return {
            async connect() {
              connected = true;
            },
            async disconnect() {
              connected = false;
            },
            isConnected: () => connected,
            getStatus: () => ({
              state: connected ? ('connected' as const) : ('disconnected' as const),
              readyState: connected ? 1 : 0,
              isConnected: connected,
            }),
          };
        };

        const runtime1 = createSecurityWorkerRuntime({
          config: buildConfig({ workspaceParentDir: sharedRoot, leaseDurationMs: 20_000 }),
          workerId: 'worker-active-1',
          databaseManager: makeStubDbManager(),
          processor: async () => undefined,
          workerFactory: (_proc, opts) => ({
            name: QUEUE_NAMES.SCAN_JOBS,
            concurrency: opts.concurrency ?? 2,
            worker: new MockWorkerHandle() as unknown as ManagedWorkerHandle['worker'],
            close: async () => undefined,
          }),
        });

        await runtime1.start();
        // Worker 1 creates an active workspace + active DB lease
        const activeClaim = await claimQueuedScanForAcquisition({
          scanId: ctx.scanId,
          organizationId: ctx.orgId,
          projectId: ctx.projectId,
          workerId: runtime1.workerId,
          leaseDurationMs: 30_000,
        });
        expect(activeClaim.status).toBe('CLAIMED');
        const activeWsPath = path.join(runtime1.workerWorkspaceDir!, `vs-ws-${ctx.scanId}-live`);
        await mkdir(activeWsPath, { recursive: true });
        await writeFile(path.join(activeWsPath, 'code.ts'), 'export const x = 1;');

        // Crashed Worker X left expired lease file + orphaned workspace
        const deadDir = path.join(sharedRoot, `${WORKER_WORKSPACE_ROOT_PREFIX}worker-dead-x`);
        const deadScanDir = path.join(deadDir, 'vs-ws-dead-123');
        const deadLease = path.join(
          sharedRoot,
          `${WORKER_WORKSPACE_ROOT_PREFIX}worker-dead-x${WORKER_LEASE_FILE_SUFFIX}`
        );
        await mkdir(deadScanDir, { recursive: true, mode: 0o700 });
        await writeFile(path.join(deadScanDir, 'old.txt'), 'dead');
        await writeFile(
          deadLease,
          JSON.stringify({
            workerId: 'worker-dead-x',
            leaseTokenNonce: 'dead-nonce',
            acquiredAt: new Date(Date.now() - 120_000).toISOString(),
            heartbeatAt: new Date(Date.now() - 90_000).toISOString(),
            expiresAt: new Date(Date.now() - 30_000).toISOString(),
          })
        );

        const runtime2 = createSecurityWorkerRuntime({
          config: buildConfig({ workspaceParentDir: sharedRoot, leaseDurationMs: 20_000 }),
          workerId: 'worker-sibling-2',
          databaseManager: makeStubDbManager(),
          processor: async () => undefined,
          workerFactory: (_proc, opts) => ({
            name: QUEUE_NAMES.SCAN_JOBS,
            concurrency: opts.concurrency ?? 2,
            worker: new MockWorkerHandle() as unknown as ManagedWorkerHandle['worker'],
            close: async () => undefined,
          }),
        });

        await runtime2.start();
        // Worker 2 startup must preserve Worker 1's active workspace while cleaning crashed Worker X
        await expect(stat(activeWsPath)).resolves.toBeDefined();
        await expect(stat(deadDir)).rejects.toThrow();
        await expect(stat(deadLease)).rejects.toThrow();

        await rm(activeWsPath, { recursive: true, force: true });
        await runtime1.stop();
        await runtime2.stop();
      } finally {
        await rm(sharedRoot, { recursive: true, force: true }).catch(() => undefined);
      }
    });

    it('handles real MongoDB Promise.all race between requestScanCancellation and INVALID_BINDING finalization (REAUDIT-WRK-004)', async () => {
      const ctx = await seedScanContext();

      // Archive the parent project so loadScanExecutionTarget returns INVALID_BINDING (PROJECT_ARCHIVED)
      await ProjectModel.updateOne({ _id: ctx.projectId }, { $set: { archivedAt: new Date() } });

      const processor = createScanAcquisitionProcessor({
        config: buildConfig(),
        workerId: 'worker-invalid-race-1',
        acquisitionClient: {
          acquireRepositoryArchive: async () => {
            throw new Error('Should not acquire archive on INVALID_BINDING');
          },
        },
      });

      const [workerOutcome, cancelOutcome] = await Promise.all([
        processor({ scanId: ctx.scanId }, makeFakeJob(ctx.scanId)).catch((err) => err),
        requestScanCancellation({
          scanId: ctx.scanId,
          organizationId: ctx.orgId,
          projectId: ctx.projectId,
          requestedByUserId: ctx.userId,
          reason: 'Race cancel during invalid binding check',
        }),
      ]);

      const finalScan = await ScanModel.findById(ctx.scanId).lean();
      expect(finalScan?.isActive).toBe(false);
      expect(finalScan?.lease).toBeNull();

      if (finalScan?.status === ScanLifecycleStatusValue.CANCELLED) {
        expect(workerOutcome).toEqual({ status: 'CANCELLED', scanId: ctx.scanId });
      } else {
        expect(finalScan?.status).toBe(ScanLifecycleStatusValue.FAILED);
        expect(finalScan?.failureCode).toBe(ScanFailureCodeValue.PROJECT_ARCHIVED);
        expect(workerOutcome).toBeInstanceOf(UnrecoverableError);
        expect(cancelOutcome.status).toBe('ALREADY_TERMINAL');
      }

      const outbox = await ScanDispatchOutboxModel.findOne({ scanId: ctx.scanId }).lean();
      expect(outbox?.state).toBe(OutboxDispatchStateValue.SUPPRESSED);
    });
  }
);
