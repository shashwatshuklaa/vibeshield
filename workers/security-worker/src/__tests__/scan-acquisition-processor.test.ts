import {
  chmod,
  mkdtemp,
  mkdir,
  readdir,
  readFile,
  rm,
  stat,
  symlink,
  utimes,
  writeFile,
} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { EnvValidationError } from '@vibeshield/env';
import {
  UnrecoverableError,
  type Job,
  type ManagedWorkerHandle,
  type ScanQueueJobPayload,
} from '@vibeshield/queue';
import {
  ScanFailureCodeValue,
  ScanLifecycleStatusValue,
  type PublicScanRecord,
} from '@vibeshield/types';
import {
  acquireWorkerWorkspaceLease,
  ArchiveExtractionError,
  buildValidatedScanProcessor,
  cleanupOrphanedWorkspaces,
  createScanAcquisitionProcessor,
  createSecurityWorkerRuntime,
  createWorkerLogger,
  InternalAcquisitionError,
  loadWorkerConfig,
  WORKER_LEASE_FILE_SUFFIX,
  WORKER_LEASE_TMP_INFIX,
  WORKER_WORKSPACE_ROOT_PREFIX,
  type AcquiredRepositoryArchive,
  type ExtractedWorkspaceHandle,
  type ScanAcquisitionLifecycleDeps,
  type ScanAcquisitionProcessorResult,
  type WorkerConfig,
  type WorkerDatabaseManagerLike,
} from '../index.js';

const SCAN_ID = '507f1f77bcf86cd799439011';
const ORG_ID = '507f1f77bcf86cd799439012';
const PROJECT_ID = '507f1f77bcf86cd799439013';
const CONN_ID = '507f1f77bcf86cd799439014';
const LEASE_TOKEN = 'lease-secret-token-0123456789abcdef0123456789abcdef';
const COMMIT_SHA = 'a'.repeat(40);
const WORKER_SECRET = 'SuperSecretInternalWorkerAuthKey_AtLeast32Chars!';

function makeConfig(overrides: Partial<WorkerConfig> = {}): WorkerConfig {
  return {
    nodeEnv: 'test',
    logLevel: 'silent',
    mongodbUri: 'mongodb://127.0.0.1:27017/vibeshield_test?replicaSet=rs0',
    mongodbConnectTimeoutMs: 5000,
    redisUrl: 'redis://default:RedisSecretPass99!@127.0.0.1:6379/0',
    redisConnectTimeoutMs: 5000,
    redisMaxReconnectAttempts: 3,
    concurrency: 2,
    lockDuration: 75_000,
    stalledInterval: 30_000,
    maxStalledCount: 2,
    maxStartedAttempts: 5,
    leaseDurationMs: 60_000,
    heartbeatIntervalMs: 20_000,
    shutdownGraceMs: 5_000,
    queuePrefix: 'vibeshield',
    internalApiBaseUrl: 'http://127.0.0.1:4100',
    internalWorkerAuthSecret: WORKER_SECRET,
    ...overrides,
  };
}

function makeFakeJob(
  scanId = SCAN_ID
): Job<ScanQueueJobPayload, ScanAcquisitionProcessorResult, 'scan'> {
  return {
    id: `scan-${scanId}-1`,
    name: 'scan',
    data: { scanId },
    attemptsMade: 0,
  } as unknown as Job<ScanQueueJobPayload, ScanAcquisitionProcessorResult, 'scan'>;
}

function makePublicScan(overrides: Partial<PublicScanRecord> = {}): PublicScanRecord {
  const now = new Date();
  return {
    id: SCAN_ID,
    organizationId: ORG_ID,
    projectId: PROJECT_ID,
    repositoryConnectionId: CONN_ID,
    githubInstallationId: 101,
    githubRepositoryId: 202,
    requestedRef: 'main',
    requestedCommitHash: null,
    resolvedCommitSha: COMMIT_SHA,
    status: ScanLifecycleStatusValue.ACQUIRING,
    isActive: true,
    triggerSource: 'manual',
    createdByUserId: '507f1f77bcf86cd799439015',
    correlationId: null,
    attemptCount: 1,
    maxAttempts: 3,
    lease: {
      workerId: 'worker-test-1',
      acquiredAt: now,
      heartbeatAt: now,
      expiresAt: new Date(now.getTime() + 60_000),
    },
    cancellation: {
      requestedAt: null,
      requestedByUserId: null,
      reason: null,
    },
    acquisition: null,
    failureCode: null,
    failureMessage: null,
    queuedAt: now,
    startedAt: now,
    acquiringAt: now,
    preparedAt: null,
    inProgressAt: null,
    completedAt: null,
    failedAt: null,
    cancelledAt: null,
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

function makeLifecycleMocks(
  overrides: Partial<ScanAcquisitionLifecycleDeps> = {}
): ScanAcquisitionLifecycleDeps {
  return {
    loadScanExecutionTarget: vi.fn(async () => ({
      status: 'EXECUTABLE' as const,
      target: {
        scanId: SCAN_ID,
        organizationId: ORG_ID,
        projectId: PROJECT_ID,
        repositoryConnectionId: CONN_ID,
        githubInstallationId: 101,
        githubRepositoryId: 202,
        repositoryOwner: 'acme',
        repositoryName: 'app',
        requestedRef: 'main',
        requestedCommitHash: null,
        resolvedCommitSha: null,
        status: ScanLifecycleStatusValue.QUEUED,
        isActive: true,
        triggerSource: 'manual' as const,
        attemptCount: 0,
        maxAttempts: 3,
        cancellationRequestedAt: null,
        lease: null,
        queuedAt: new Date(),
        startedAt: null,
      },
    })),
    claimQueuedScanForAcquisition: vi.fn(async () => ({
      status: 'CLAIMED' as const,
      scan: makePublicScan({ resolvedCommitSha: null }),
      leaseToken: LEASE_TOKEN,
    })),
    renewScanWorkerLease: vi.fn(async () => ({
      status: 'UPDATED' as const,
      scan: makePublicScan(),
    })),
    completeAcquisitionPreparedWithLease: vi.fn(async () => ({
      status: 'PREPARED' as const,
      scan: makePublicScan({
        status: ScanLifecycleStatusValue.PREPARED,
        isActive: false,
        preparedAt: new Date(),
        completedAt: null,
        lease: null,
      }),
    })),
    failScanWithLease: vi.fn(async () => ({
      status: 'UPDATED' as const,
      scan: makePublicScan({ status: ScanLifecycleStatusValue.FAILED, isActive: false }),
    })),
    cancelScanWithLease: vi.fn(async () => ({
      status: 'UPDATED' as const,
      scan: makePublicScan({ status: ScanLifecycleStatusValue.CANCELLED, isActive: false }),
    })),
    releaseScanLeaseForRetry: vi.fn(async () => ({
      status: 'RELEASED' as const,
      scan: makePublicScan({ status: ScanLifecycleStatusValue.QUEUED, lease: null }),
    })),
    ...overrides,
  };
}

function makeFakeArchive(): AcquiredRepositoryArchive {
  return {
    scanId: SCAN_ID,
    contentType: 'application/gzip',
    declaredContentLength: 128,
    maxArchiveBytes: 1024 * 1024,
    stream: Readable.from([Buffer.from('fake-tar-gz')]),
    bytesReceived: () => 11,
    abort: vi.fn(),
  };
}

function makeFakeWorkspaceHandle(
  cleanupSpy = vi.fn(async () => ({ cleaned: true as const, alreadyCleaned: false }))
): ExtractedWorkspaceHandle {
  return {
    workspaceId: 'vs-ws-test123',
    workspacePath: '/tmp/vibeshield-workspaces/vs-ws-test123',
    workspaceParentDir: '/tmp/vibeshield-workspaces',
    metadata: {
      scanId: SCAN_ID,
      rootDirectoryName: 'acme-app-abc',
      compressedBytes: 128,
      decompressedBytes: 512,
      fileBytes: 512,
      fileCount: 4,
      directoryCount: 1,
      entryCount: 5,
    },
    isCleanedUp: () => cleanupSpy.mock.calls.length > 0,
    cleanup: cleanupSpy,
  };
}

describe('Scan Acquisition & Heartbeat Processor Unit Tests', () => {
  const tempDirs: string[] = [];

  afterEach(async () => {
    for (const dir of tempDirs.splice(0)) {
      await rm(dir, { recursive: true, force: true }).catch(() => undefined);
    }
  });

  describe('Environment lock/lease/heartbeat alignment & orphan cleanup', () => {
    it('rejects misaligned WORKER_LOCK_DURATION <= WORKER_LEASE_DURATION_MS and excessive heartbeat intervals', () => {
      expect(() =>
        loadWorkerConfig({
          MONGODB_URI: 'mongodb://127.0.0.1:27017/vibeshield',
          REDIS_URL: 'redis://127.0.0.1:6379/0',
          WORKER_LOCK_DURATION: '60000',
          WORKER_LEASE_DURATION_MS: '60000',
        })
      ).toThrowError(EnvValidationError);

      expect(() =>
        loadWorkerConfig({
          MONGODB_URI: 'mongodb://127.0.0.1:27017/vibeshield',
          REDIS_URL: 'redis://127.0.0.1:6379/0',
          WORKER_LOCK_DURATION: '75000',
          WORKER_LEASE_DURATION_MS: '60000',
          WORKER_HEARTBEAT_INTERVAL_MS: '30000',
        })
      ).toThrowError(EnvValidationError);

      const valid = loadWorkerConfig({
        MONGODB_URI: 'mongodb://127.0.0.1:27017/vibeshield',
        REDIS_URL: 'redis://127.0.0.1:6379/0',
        WORKER_LOCK_DURATION: '75000',
        WORKER_LEASE_DURATION_MS: '60000',
        WORKER_HEARTBEAT_INTERVAL_MS: '15000',
      });
      expect(valid.heartbeatIntervalMs).toBe(15_000);
    });

    it('cleans up orphaned vs-ws-* directories while preserving unrelated directories and rejecting symlinks', async () => {
      const rootDir = await mkdtemp(path.join(os.tmpdir(), 'vs-orphan-test-'));
      tempDirs.push(rootDir);

      const orphanWs = path.join(rootDir, 'vs-ws-old-123');
      const unrelatedDir = path.join(rootDir, 'keep-me');
      const outsideTarget = await mkdtemp(path.join(os.tmpdir(), 'vs-outside-'));
      tempDirs.push(outsideTarget);
      const symlinkWs = path.join(rootDir, 'vs-ws-symlink');

      await mkdir(orphanWs);
      await writeFile(path.join(orphanWs, 'file.txt'), 'leftover');
      await mkdir(unrelatedDir);
      await symlink(outsideTarget, symlinkWs);

      const result = await cleanupOrphanedWorkspaces({
        workspaceParentDir: rootDir,
        orphanGraceMs: 0,
        hasActiveScanLeaseInDb: async () => false,
      });
      expect(result.removedCount).toBe(1);
      expect(result.failedCount).toBe(1);

      await expect(stat(orphanWs)).rejects.toThrow();
      await expect(stat(unrelatedDir)).resolves.toBeDefined();
      await expect(stat(outsideTarget)).resolves.toBeDefined();
    });

    it('keeps lease files atomic during concurrent renew() and cleanupOrphanedWorkspaces() without zero-byte races (REAUDIT-WRK-001)', async () => {
      const rootDir = await mkdtemp(path.join(os.tmpdir(), 'vs-atomic-renew-'));
      tempDirs.push(rootDir);

      const handle = await acquireWorkerWorkspaceLease({
        workerId: 'worker-atomic-1',
        workspaceParentDir: rootDir,
        leaseDurationMs: 10_000,
        heartbeatIntervalMs: 3_000,
      });
      const activeSubdir = path.join(handle.workerWorkspaceDir, `vs-ws-${SCAN_ID}-live`);
      await mkdir(activeSubdir, { mode: 0o700 });
      await writeFile(path.join(activeSubdir, 'code.ts'), 'export const ok = true;');

      // Backdate directory mtime so ONLY the atomic lease file protects it under orphanGraceMs: 0
      const oldTime = new Date(Date.now() - 120_000);
      await utimes(handle.workerWorkspaceDir, oldTime, oldTime);

      try {
        const renewTasks = Array.from({ length: 20 }, () => handle.renew());
        const cleanupTasks = Array.from({ length: 10 }, () =>
          cleanupOrphanedWorkspaces({
            workspaceParentDir: rootDir,
            currentWorkerId: 'worker-sibling-cleanup',
            orphanGraceMs: 0,
            hasActiveWorkerLeaseInDb: async () => false,
            hasActiveScanLeaseInDb: async () => false,
          })
        );

        const outcomes = await Promise.all([...renewTasks, ...cleanupTasks]);
        for (const outcome of outcomes.slice(20)) {
          const summary = outcome as Awaited<ReturnType<typeof cleanupOrphanedWorkspaces>>;
          expect(summary.removedCount).toBe(0);
          expect(summary.failedCount).toBe(0);
          expect(summary.skippedActiveCount).toBeGreaterThanOrEqual(1);
        }

        // Active workspace, lease file, and zero leftover staging files
        await expect(stat(activeSubdir)).resolves.toBeDefined();
        const rawLease = await readFile(handle.leaseFilePath, 'utf8');
        expect(() => JSON.parse(rawLease)).not.toThrow();
        const entries = await readdir(rootDir);
        expect(entries.some((e) => e.includes(WORKER_LEASE_TMP_INFIX))).toBe(false);
      } finally {
        await handle.release();
      }
    });

    it('handles staging files and corrupt lease records safely under orphanGraceMs (REAUDIT-WRK-001)', async () => {
      const rootDir = await mkdtemp(path.join(os.tmpdir(), 'vs-staging-corrupt-'));
      tempDirs.push(rootDir);

      const freshTmp = path.join(
        rootDir,
        `${WORKER_WORKSPACE_ROOT_PREFIX}w1${WORKER_LEASE_TMP_INFIX}fresh`
      );
      const staleTmp = path.join(
        rootDir,
        `${WORKER_WORKSPACE_ROOT_PREFIX}w2${WORKER_LEASE_TMP_INFIX}stale`
      );
      await writeFile(freshTmp, '{"partial":');
      await writeFile(staleTmp, '{"partial":');
      const oldTime = new Date(Date.now() - 120_000);
      await utimes(staleTmp, oldTime, oldTime);

      // Corrupt lease file within grace window -> preserve worker dir; corrupt outside grace -> clean
      const freshCorruptDir = path.join(rootDir, `${WORKER_WORKSPACE_ROOT_PREFIX}corrupt-fresh`);
      const freshCorruptLease = path.join(
        rootDir,
        `${WORKER_WORKSPACE_ROOT_PREFIX}corrupt-fresh${WORKER_LEASE_FILE_SUFFIX}`
      );
      await mkdir(freshCorruptDir, { mode: 0o700 });
      await writeFile(freshCorruptLease, '{bad-json');

      const staleCorruptDir = path.join(rootDir, `${WORKER_WORKSPACE_ROOT_PREFIX}corrupt-stale`);
      const staleCorruptScan = path.join(staleCorruptDir, 'vs-ws-oldcorrupt');
      const staleCorruptLease = path.join(
        rootDir,
        `${WORKER_WORKSPACE_ROOT_PREFIX}corrupt-stale${WORKER_LEASE_FILE_SUFFIX}`
      );
      await mkdir(staleCorruptScan, { recursive: true, mode: 0o700 });
      await writeFile(staleCorruptLease, '{bad-json');
      await utimes(staleCorruptLease, oldTime, oldTime);

      const result = await cleanupOrphanedWorkspaces({
        workspaceParentDir: rootDir,
        orphanGraceMs: 30_000,
        hasActiveWorkerLeaseInDb: async () => false,
        hasActiveScanLeaseInDb: async () => false,
      });

      expect(result.removedCount).toBe(1);
      expect(result.skippedActiveCount).toBeGreaterThanOrEqual(2);
      await expect(stat(freshTmp)).resolves.toBeDefined();
      await expect(stat(staleTmp)).rejects.toThrow();
      await expect(stat(freshCorruptDir)).resolves.toBeDefined();
      await expect(stat(staleCorruptDir)).rejects.toThrow();
    });

    it('fails closed when MongoDB is disconnected or lease verification throws, and enforces Pass C orphanGraceMs (REAUDIT-WRK-003)', async () => {
      const rootDir = await mkdtemp(path.join(os.tmpdir(), 'vs-fail-closed-'));
      tempDirs.push(rootDir);

      // Direct Pass C scan dir (older than grace) + expired worker dir
      const directScanDir = path.join(rootDir, `vs-ws-${SCAN_ID}-direct`);
      await mkdir(directScanDir, { mode: 0o700 });
      const oldTime = new Date(Date.now() - 120_000);
      await utimes(directScanDir, oldTime, oldTime);

      const expiredWorkerDir = path.join(rootDir, `${WORKER_WORKSPACE_ROOT_PREFIX}expired-1`);
      const expiredScanDir = path.join(expiredWorkerDir, 'vs-ws-expired-scan');
      const expiredLease = path.join(
        rootDir,
        `${WORKER_WORKSPACE_ROOT_PREFIX}expired-1${WORKER_LEASE_FILE_SUFFIX}`
      );
      await mkdir(expiredScanDir, { recursive: true, mode: 0o700 });
      await writeFile(
        expiredLease,
        JSON.stringify({
          workerId: 'expired-1',
          leaseTokenNonce: 'n1',
          acquiredAt: new Date(Date.now() - 120_000).toISOString(),
          heartbeatAt: new Date(Date.now() - 90_000).toISOString(),
          expiresAt: new Date(Date.now() - 30_000).toISOString(),
        })
      );

      // 1. Default verifiers while Mongoose is disconnected -> MUST fail closed and skip both
      const disconnectedRes = await cleanupOrphanedWorkspaces({
        workspaceParentDir: rootDir,
        orphanGraceMs: 10_000,
      });
      expect(disconnectedRes.removedCount).toBe(0);
      expect(disconnectedRes.failedCount).toBe(2);
      await expect(stat(directScanDir)).resolves.toBeDefined();
      await expect(stat(expiredScanDir)).resolves.toBeDefined();

      // 2. Explicit DB verifier throwing -> MUST fail closed and skip both
      const queryErrorRes = await cleanupOrphanedWorkspaces({
        workspaceParentDir: rootDir,
        orphanGraceMs: 10_000,
        hasActiveWorkerLeaseInDb: async () => {
          throw new Error('Replica set unreachable');
        },
        hasActiveScanLeaseInDb: async () => {
          throw new Error('Replica set unreachable');
        },
      });
      expect(queryErrorRes.removedCount).toBe(0);
      expect(queryErrorRes.failedCount).toBe(2);

      // 3. Pass C fresh directory inside orphanGraceMs is skipped even when DB says no active lease
      const freshDirectDir = path.join(rootDir, `vs-ws-${SCAN_ID}-fresh`);
      await mkdir(freshDirectDir, { mode: 0o700 });
      const graceRes = await cleanupOrphanedWorkspaces({
        workspaceParentDir: rootDir,
        orphanGraceMs: 30_000,
        hasActiveWorkerLeaseInDb: async () => false,
        hasActiveScanLeaseInDb: async () => false,
      });
      expect(graceRes.removedCount).toBe(2); // expiredScanDir + old directScanDir
      expect(graceRes.skippedActiveCount).toBe(1); // freshDirectDir preserved
      await expect(stat(freshDirectDir)).resolves.toBeDefined();
    });

    it('renews ownership lease automatically via timer past initial leaseDurationMs and logs safely on renewal failure (REAUDIT-WRK-004)', async () => {
      const rootDir = await mkdtemp(path.join(os.tmpdir(), 'vs-timer-renew-'));
      tempDirs.push(rootDir);

      const warnings: string[] = [];
      const logger = {
        info: () => undefined,
        warn: (msg: string) => {
          warnings.push(msg);
        },
        error: () => undefined,
      };

      const handle = await acquireWorkerWorkspaceLease({
        workerId: 'worker-timer-1',
        workspaceParentDir: rootDir,
        leaseDurationMs: 1_200,
        heartbeatIntervalMs: 500,
        logger,
      });

      try {
        const initialLease = JSON.parse(await readFile(handle.leaseFilePath, 'utf8')) as {
          expiresAt: string;
        };

        // Wait past 1.25s (> initial leaseDurationMs); timer renewal (every 500ms) keeps it alive
        await new Promise((resolve) => setTimeout(resolve, 1_300));

        const renewedLease = JSON.parse(await readFile(handle.leaseFilePath, 'utf8')) as {
          expiresAt: string;
        };
        expect(Date.parse(renewedLease.expiresAt)).toBeGreaterThan(
          Date.parse(initialLease.expiresAt)
        );
        expect(Date.parse(renewedLease.expiresAt)).toBeGreaterThan(Date.now());

        // Induce renewal failure (read-only parent dir) -> logs safe warning without crashing
        await chmod(rootDir, 0o500);
        await new Promise((resolve) => setTimeout(resolve, 600));
        expect(
          warnings.some((w) => w.includes('Failed to renew worker workspace ownership lease'))
        ).toBe(true);
      } finally {
        await chmod(rootDir, 0o700).catch(() => undefined);
        await handle.release();
      }
    });

    it('protects active sibling worker workspaces from startup cleanup while removing crashed expired worker workspaces and refusing symlinks', async () => {
      const rootDir = await mkdtemp(path.join(os.tmpdir(), 'vs-shared-ws-'));
      tempDirs.push(rootDir);

      // Worker 1 holds a live ownership lease on the shared root
      const worker1Lease = await acquireWorkerWorkspaceLease({
        workerId: 'worker-live-1',
        workspaceParentDir: rootDir,
        leaseDurationMs: 30_000,
        heartbeatIntervalMs: 10_000,
      });
      const worker1ActiveScanDir = path.join(
        worker1Lease.workerWorkspaceDir,
        `vs-ws-${SCAN_ID}-active`
      );
      await mkdir(worker1ActiveScanDir);
      await writeFile(path.join(worker1ActiveScanDir, 'repo.txt'), 'active-work');

      // Crashed worker left an expired lease file + workspace
      const crashedDir = path.join(rootDir, `${WORKER_WORKSPACE_ROOT_PREFIX}worker-crashed-2`);
      const crashedScanDir = path.join(crashedDir, `vs-ws-${SCAN_ID}-crashed`);
      const crashedLeasePath = path.join(
        rootDir,
        `${WORKER_WORKSPACE_ROOT_PREFIX}worker-crashed-2${WORKER_LEASE_FILE_SUFFIX}`
      );
      await mkdir(crashedScanDir, { recursive: true, mode: 0o700 });
      await writeFile(path.join(crashedScanDir, 'stale.txt'), 'stale-data');
      await writeFile(
        crashedLeasePath,
        JSON.stringify({
          workerId: 'worker-crashed-2',
          leaseTokenNonce: 'nonce-1',
          acquiredAt: new Date(Date.now() - 120_000).toISOString(),
          heartbeatAt: new Date(Date.now() - 90_000).toISOString(),
          expiresAt: new Date(Date.now() - 30_000).toISOString(),
        })
      );

      // Attacker symlink planted in shared root
      const outsideTarget = await mkdtemp(path.join(os.tmpdir(), 'vs-outside-worker-'));
      tempDirs.push(outsideTarget);
      await writeFile(path.join(outsideTarget, 'secret.txt'), 'preserve');
      await symlink(outsideTarget, path.join(rootDir, `${WORKER_WORKSPACE_ROOT_PREFIX}evil-sym`));

      try {
        const result = await cleanupOrphanedWorkspaces({
          workspaceParentDir: rootDir,
          currentWorkerId: 'worker-booting-3',
          hasActiveWorkerLeaseInDb: async () => false,
          hasActiveScanLeaseInDb: async () => false,
        });

        expect(result.removedCount).toBe(1);
        expect(result.skippedActiveCount).toBe(1);
        expect(result.failedCount).toBe(1);

        // Live sibling worker workspace MUST remain untouched
        await expect(stat(worker1ActiveScanDir)).resolves.toBeDefined();
        // Crashed worker workspace and lease marker MUST be removed
        await expect(stat(crashedDir)).rejects.toThrow();
        await expect(stat(crashedLeasePath)).rejects.toThrow();
        // Outside symlink target MUST remain untouched
        await expect(stat(path.join(outsideTarget, 'secret.txt'))).resolves.toBeDefined();
      } finally {
        await worker1Lease.release();
      }
    });
  });

  describe('Happy path, payload validation, and duplicate delivery', () => {
    it('executes acquisition lifecycle (claim -> acquire -> extract -> PREPARED) without marking unscanned scan COMPLETED or leaking secrets', async () => {
      const logMessages: string[] = [];
      const logger = createWorkerLogger('debug', [WORKER_SECRET, 'RedisSecretPass99!'], {
        info: (msg) => logMessages.push(msg),
        warn: (msg) => logMessages.push(msg),
        error: (msg) => logMessages.push(msg),
        debug: (msg) => logMessages.push(msg),
      });

      const cleanupSpy = vi.fn(async () => ({ cleaned: true as const, alreadyCleaned: false }));
      const lifecycle = makeLifecycleMocks();
      const processor = createScanAcquisitionProcessor({
        config: makeConfig(),
        workerId: 'worker-unit-1',
        logger,
        acquisitionClient: {
          acquireRepositoryArchive: vi.fn(async () => makeFakeArchive()),
        },
        extractArchive: vi.fn(async () => makeFakeWorkspaceHandle(cleanupSpy)),
        lifecycle,
      });

      const result = await processor({ scanId: SCAN_ID }, makeFakeJob());
      expect(result).toMatchObject({
        status: 'PREPARED',
        scanId: SCAN_ID,
        resolvedCommitSha: COMMIT_SHA,
      });
      expect(lifecycle.claimQueuedScanForAcquisition).toHaveBeenCalledTimes(1);
      expect(lifecycle.completeAcquisitionPreparedWithLease).toHaveBeenCalledTimes(1);
      expect(cleanupSpy).toHaveBeenCalledTimes(1);
      expect(logMessages.join('\n')).not.toContain(LEASE_TOKEN);
      expect(logMessages.join('\n')).not.toContain(WORKER_SECRET);
    });

    it('rejects untrusted extra queue payload fields via buildValidatedScanProcessor with UnrecoverableError', async () => {
      const processor = createScanAcquisitionProcessor({
        config: makeConfig(),
        acquisitionClient: { acquireRepositoryArchive: vi.fn(async () => makeFakeArchive()) },
        lifecycle: makeLifecycleMocks(),
      });
      const validated = buildValidatedScanProcessor(processor);

      await expect(
        validated({
          id: 'job-1',
          name: 'scan',
          data: { scanId: SCAN_ID, organizationId: ORG_ID, repositoryUrl: 'https://evil.example' },
          attemptsMade: 0,
        } as unknown as Job<ScanQueueJobPayload, ScanAcquisitionProcessorResult, 'scan'>)
      ).rejects.toBeInstanceOf(UnrecoverableError);
    });

    it('skips terminal, not-claimable, and pre-cancelled scans cleanly without acquiring repository', async () => {
      const acquireSpy = vi.fn(async () => makeFakeArchive());

      const terminalProcessor = createScanAcquisitionProcessor({
        config: makeConfig(),
        acquisitionClient: { acquireRepositoryArchive: acquireSpy },
        lifecycle: makeLifecycleMocks({
          loadScanExecutionTarget: vi.fn(async () => ({
            status: 'TERMINAL' as const,
            scanId: SCAN_ID,
            organizationId: ORG_ID,
            projectId: PROJECT_ID,
            currentStatus: ScanLifecycleStatusValue.COMPLETED,
          })),
        }),
      });
      expect(await terminalProcessor({ scanId: SCAN_ID }, makeFakeJob())).toEqual({
        status: 'SKIPPED_TERMINAL',
        scanId: SCAN_ID,
        currentStatus: ScanLifecycleStatusValue.COMPLETED,
      });
      expect(acquireSpy).not.toHaveBeenCalled();

      const duplicateProcessor = createScanAcquisitionProcessor({
        config: makeConfig(),
        acquisitionClient: { acquireRepositoryArchive: acquireSpy },
        lifecycle: makeLifecycleMocks({
          claimQueuedScanForAcquisition: vi.fn(async () => ({
            status: 'NOT_CLAIMABLE' as const,
            currentStatus: ScanLifecycleStatusValue.ACQUIRING,
            scan: makePublicScan(),
          })),
        }),
      });
      expect(await duplicateProcessor({ scanId: SCAN_ID }, makeFakeJob())).toEqual({
        status: 'SKIPPED_NOT_CLAIMABLE',
        scanId: SCAN_ID,
        currentStatus: ScanLifecycleStatusValue.ACQUIRING,
      });
      expect(acquireSpy).not.toHaveBeenCalled();
    });
  });

  describe('Heartbeat, lease loss, and cancellation races', () => {
    it('renews lease during acquisition and aborts immediately on lease loss without calling complete/fail', async () => {
      const cleanupSpy = vi.fn(async () => ({ cleaned: true as const, alreadyCleaned: false }));
      const renewSpy = vi
        .fn()
        .mockResolvedValueOnce({ status: 'UPDATED' as const, scan: makePublicScan() })
        .mockResolvedValueOnce({ status: 'STALE_OR_CONFLICT' as const, scan: null });

      const lifecycle = makeLifecycleMocks({ renewScanWorkerLease: renewSpy });

      const processor = createScanAcquisitionProcessor({
        config: makeConfig({ heartbeatIntervalMs: 25, leaseDurationMs: 5_000 }),
        acquisitionClient: {
          acquireRepositoryArchive: vi.fn(
            ({ signal }) =>
              new Promise((_resolve, reject) => {
                signal?.addEventListener('abort', () => {
                  reject(
                    new InternalAcquisitionError(
                      'ACQUISITION_CANCELLED',
                      'Aborted due to lease loss'
                    )
                  );
                });
              })
          ),
        },
        extractArchive: vi.fn(async () => makeFakeWorkspaceHandle(cleanupSpy)),
        lifecycle,
      });

      const result = await processor({ scanId: SCAN_ID }, makeFakeJob());
      expect(result).toEqual({ status: 'LEASE_LOST', scanId: SCAN_ID });
      expect(renewSpy).toHaveBeenCalledTimes(2);
      expect(lifecycle.completeAcquisitionPreparedWithLease).not.toHaveBeenCalled();
      expect(lifecycle.failScanWithLease).not.toHaveBeenCalled();
      expect(lifecycle.cancelScanWithLease).not.toHaveBeenCalled();
    });

    it('treats heartbeat DB failure as fatal to the attempt rather than assuming renewal succeeded', async () => {
      const lifecycle = makeLifecycleMocks({
        renewScanWorkerLease: vi.fn(async () => {
          throw new Error('MongoDB primary stepdown');
        }),
      });

      const processor = createScanAcquisitionProcessor({
        config: makeConfig({ heartbeatIntervalMs: 20, leaseDurationMs: 5_000 }),
        acquisitionClient: {
          acquireRepositoryArchive: vi.fn(
            ({ signal }) =>
              new Promise((_resolve, reject) => {
                signal?.addEventListener('abort', () => {
                  reject(new Error('Aborted after heartbeat failure'));
                });
              })
          ),
        },
        lifecycle,
      });

      await expect(processor({ scanId: SCAN_ID }, makeFakeJob())).rejects.toThrow(
        'Scan worker lease heartbeat failed during execution.'
      );
      expect(lifecycle.releaseScanLeaseForRetry).toHaveBeenCalledTimes(1);
      expect(lifecycle.completeAcquisitionPreparedWithLease).not.toHaveBeenCalled();
    });

    it('detects cancellation via heartbeat and transitions to CANCELLED without overwriting', async () => {
      const lifecycle = makeLifecycleMocks({
        renewScanWorkerLease: vi.fn(async () => ({
          status: 'CANCEL_REQUESTED' as const,
          scan: makePublicScan({
            cancellation: { requestedAt: new Date(), requestedByUserId: null, reason: null },
          }),
        })),
      });

      const processor = createScanAcquisitionProcessor({
        config: makeConfig({ heartbeatIntervalMs: 20, leaseDurationMs: 5_000 }),
        acquisitionClient: {
          acquireRepositoryArchive: vi.fn(
            ({ signal }) =>
              new Promise((_resolve, reject) => {
                signal?.addEventListener('abort', () => {
                  reject(new InternalAcquisitionError('ACQUISITION_CANCELLED', 'Cancelled'));
                });
              })
          ),
        },
        lifecycle,
      });

      const result = await processor({ scanId: SCAN_ID }, makeFakeJob());
      expect(result).toEqual({ status: 'CANCELLED', scanId: SCAN_ID });
      expect(lifecycle.cancelScanWithLease).toHaveBeenCalledTimes(1);
      expect(lifecycle.completeAcquisitionPreparedWithLease).not.toHaveBeenCalled();
      expect(lifecycle.failScanWithLease).not.toHaveBeenCalled();
    });

    it('honors CANCEL_REQUESTED returned by completeAcquisitionPreparedWithLease and cleans up workspace', async () => {
      const cleanupSpy = vi.fn(async () => ({ cleaned: true as const, alreadyCleaned: false }));
      const lifecycle = makeLifecycleMocks({
        completeAcquisitionPreparedWithLease: vi.fn(async () => ({
          status: 'CANCEL_REQUESTED' as const,
          scan: makePublicScan(),
        })),
      });

      const processor = createScanAcquisitionProcessor({
        config: makeConfig(),
        acquisitionClient: { acquireRepositoryArchive: vi.fn(async () => makeFakeArchive()) },
        extractArchive: vi.fn(async () => makeFakeWorkspaceHandle(cleanupSpy)),
        lifecycle,
      });

      const result = await processor({ scanId: SCAN_ID }, makeFakeJob());
      expect(result).toEqual({ status: 'CANCELLED', scanId: SCAN_ID });
      expect(lifecycle.cancelScanWithLease).toHaveBeenCalledTimes(1);
      expect(cleanupSpy).toHaveBeenCalledTimes(1);
    });

    it('honors CANCEL_REQUESTED during INVALID_BINDING pre-claim failure without overwriting cancellation (WRK-004)', async () => {
      const lifecycle = makeLifecycleMocks({
        loadScanExecutionTarget: vi.fn(async () => ({
          status: 'INVALID_BINDING' as const,
          scanId: SCAN_ID,
          organizationId: ORG_ID,
          projectId: PROJECT_ID,
          currentStatus: ScanLifecycleStatusValue.QUEUED,
          reason: 'PROJECT_ARCHIVED' as const,
          failureCode: ScanFailureCodeValue.PROJECT_ARCHIVED,
          message: 'Parent project is archived.',
        })),
        failScanWithLease: vi.fn(async () => ({
          status: 'CANCEL_REQUESTED' as const,
          scan: makePublicScan(),
        })),
      });

      const processor = createScanAcquisitionProcessor({
        config: makeConfig(),
        acquisitionClient: { acquireRepositoryArchive: vi.fn(async () => makeFakeArchive()) },
        lifecycle,
      });

      const result = await processor({ scanId: SCAN_ID }, makeFakeJob());
      expect(result).toEqual({ status: 'CANCELLED', scanId: SCAN_ID });
      expect(lifecycle.failScanWithLease).toHaveBeenCalledTimes(1);
      expect(lifecycle.cancelScanWithLease).toHaveBeenCalledTimes(1);
    });
  });

  describe('Retryable vs permanent failure classification & graceful shutdown', () => {
    it('releases lease for retry on transient errors when attempts remain, and fails permanently on final attempt', async () => {
      const retryLifecycle = makeLifecycleMocks();
      const retryProcessor = createScanAcquisitionProcessor({
        config: makeConfig(),
        acquisitionClient: {
          acquireRepositoryArchive: vi.fn(async () => {
            throw new InternalAcquisitionError('ACQUISITION_TIMEOUT', 'Timed out waiting for API', {
              timeoutPhase: 'headers',
            });
          }),
        },
        lifecycle: retryLifecycle,
      });

      const retryErr = await retryProcessor({ scanId: SCAN_ID }, makeFakeJob()).catch((e) => e);
      expect(retryErr).toBeInstanceOf(Error);
      expect(retryErr).not.toBeInstanceOf(UnrecoverableError);
      expect(retryLifecycle.releaseScanLeaseForRetry).toHaveBeenCalledTimes(1);
      expect(retryLifecycle.failScanWithLease).not.toHaveBeenCalled();

      const exhaustedLifecycle = makeLifecycleMocks({
        claimQueuedScanForAcquisition: vi.fn(async () => ({
          status: 'CLAIMED' as const,
          scan: makePublicScan({ attemptCount: 3, maxAttempts: 3 }),
          leaseToken: LEASE_TOKEN,
        })),
      });
      const exhaustedProcessor = createScanAcquisitionProcessor({
        config: makeConfig(),
        acquisitionClient: {
          acquireRepositoryArchive: vi.fn(async () => {
            throw new InternalAcquisitionError('UNEXPECTED_HTTP_STATUS', 'Rate limited', {
              httpStatus: 429,
            });
          }),
        },
        lifecycle: exhaustedLifecycle,
      });

      await expect(exhaustedProcessor({ scanId: SCAN_ID }, makeFakeJob())).rejects.toBeInstanceOf(
        UnrecoverableError
      );
      expect(exhaustedLifecycle.releaseScanLeaseForRetry).not.toHaveBeenCalled();
      expect(exhaustedLifecycle.failScanWithLease).toHaveBeenCalledWith(
        expect.objectContaining({
          failureCode: ScanFailureCodeValue.GITHUB_RATE_LIMITED,
        })
      );
    });

    it('fails permanently without retry on ArchiveExtractionError security violations, aborts unconsumed stream (WRK-003), and preserves failure cause', async () => {
      const archive = makeFakeArchive();
      const lifecycle = makeLifecycleMocks();
      const processor = createScanAcquisitionProcessor({
        config: makeConfig(),
        acquisitionClient: { acquireRepositoryArchive: vi.fn(async () => archive) },
        extractArchive: vi.fn(async () => {
          throw new ArchiveExtractionError('INVALID_ARCHIVE_PATH', 'Path traversal ../etc/passwd');
        }),
        lifecycle,
      });

      const err = await processor({ scanId: SCAN_ID }, makeFakeJob()).catch((caught) => caught);
      expect(err).toBeInstanceOf(UnrecoverableError);
      expect((err as Error).message).toContain('Path traversal');
      expect(archive.abort).toHaveBeenCalledTimes(1);
      expect(lifecycle.releaseScanLeaseForRetry).not.toHaveBeenCalled();
      expect(lifecycle.failScanWithLease).toHaveBeenCalledWith(
        expect.objectContaining({
          failureCode: ScanFailureCodeValue.ARCHIVE_SECURITY_VIOLATION,
        })
      );
    });

    it('aborts active acquisition on worker runtime shutdownSignal and releases lease for retry', async () => {
      const shutdownController = new AbortController();
      const lifecycle = makeLifecycleMocks();

      const processor = createScanAcquisitionProcessor({
        config: makeConfig(),
        shutdownSignal: shutdownController.signal,
        acquisitionClient: {
          acquireRepositoryArchive: vi.fn(
            ({ shutdownSignal }) =>
              new Promise((_resolve, reject) => {
                shutdownSignal?.addEventListener('abort', () => {
                  reject(new InternalAcquisitionError('WORKER_SHUTDOWN', 'Worker stopping'));
                });
              })
          ),
        },
        lifecycle,
      });

      const pending = processor({ scanId: SCAN_ID }, makeFakeJob());
      setTimeout(() => shutdownController.abort('worker_shutdown'), 15);

      const err = await pending.catch((e) => e);
      expect(err).toBeInstanceOf(Error);
      expect(err).not.toBeInstanceOf(UnrecoverableError);
      expect(lifecycle.releaseScanLeaseForRetry).toHaveBeenCalledTimes(1);
    });

    it('wires runtime.stop() shutdownSignal into processorFactory', async () => {
      let observedSignal: AbortSignal | null = null;
      const dbManager: WorkerDatabaseManagerLike = {
        async connect() {},
        async disconnect() {},
        isConnected: () => true,
        getStatus: () => ({ state: 'connected', readyState: 1, isConnected: true }),
      };

      const runtime = createSecurityWorkerRuntime({
        config: makeConfig(),
        cleanupOrphanedWorkspacesOnStart: false,
        databaseManager: dbManager,
        processorFactory: ({ shutdownSignal }) => {
          observedSignal = shutdownSignal;
          return async () => undefined;
        },
        workerFactory: (_proc, opts) => ({
          name: 'vibeshield-v1-scan-jobs',
          concurrency: opts.concurrency ?? 2,
          worker: {
            on: () => undefined,
            waitUntilReady: async () => undefined,
            isRunning: () => true,
            close: async () => undefined,
          } as unknown as ManagedWorkerHandle<ScanQueueJobPayload, unknown, 'scan'>['worker'],
          close: async () => undefined,
        }),
      });

      await runtime.start();
      expect(observedSignal).not.toBeNull();
      expect(observedSignal!.aborted).toBe(false);
      await runtime.stop();
      expect(observedSignal!.aborted).toBe(true);
    });

    it('initializes workspaceOwnership BEFORE calling custom processorFactory so workerWorkspaceDir is concrete (REAUDIT-WRK-002)', async () => {
      const rootDir = await mkdtemp(path.join(os.tmpdir(), 'vs-factory-order-'));
      tempDirs.push(rootDir);

      let receivedWorkerId: string | undefined;
      let receivedWorkspaceDir: string | undefined;

      const dbManager: WorkerDatabaseManagerLike = {
        async connect() {},
        async disconnect() {},
        isConnected: () => true,
        getStatus: () => ({ state: 'connected', readyState: 1, isConnected: true }),
      };

      const runtime = createSecurityWorkerRuntime({
        config: makeConfig({ workspaceParentDir: rootDir }),
        workerId: 'worker-order-1',
        databaseManager: dbManager,
        processorFactory: ({ workerId, workerWorkspaceDir }) => {
          receivedWorkerId = workerId;
          receivedWorkspaceDir = workerWorkspaceDir;
          return async () => undefined;
        },
        workerFactory: (_proc, opts) => ({
          name: 'vibeshield-v1-scan-jobs',
          concurrency: opts.concurrency ?? 2,
          worker: {
            on: () => undefined,
            waitUntilReady: async () => undefined,
            isRunning: () => true,
            close: async () => undefined,
          } as unknown as ManagedWorkerHandle<ScanQueueJobPayload, unknown, 'scan'>['worker'],
          close: async () => undefined,
        }),
      });

      await runtime.start();
      expect(receivedWorkerId).toBe('worker-order-1');
      expect(receivedWorkspaceDir).toBeDefined();
      expect(path.basename(receivedWorkspaceDir!)).toBe(
        `${WORKER_WORKSPACE_ROOT_PREFIX}worker-order-1`
      );
      await expect(stat(receivedWorkspaceDir!)).resolves.toBeDefined();
      await runtime.stop();
    });
  });
});
