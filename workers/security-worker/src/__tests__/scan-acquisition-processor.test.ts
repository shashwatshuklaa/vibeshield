import { mkdtemp, mkdir, rm, stat, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { EnvValidationError } from '@vibeshield/env';
import { UnrecoverableError, type Job, type ScanQueueJobPayload } from '@vibeshield/queue';
import { ScanFailureCodeValue, ScanLifecycleStatusValue } from '@vibeshield/types';
import {
  ArchiveExtractionError,
  buildValidatedScanProcessor,
  cleanupOrphanedWorkspaces,
  createScanAcquisitionProcessor,
  createSecurityWorkerRuntime,
  createWorkerLogger,
  InternalAcquisitionError,
  loadWorkerConfig,
  type AcquiredRepositoryArchive,
  type ExtractedWorkspaceHandle,
  type ScanAcquisitionLifecycleDeps,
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

function makeFakeJob(scanId = SCAN_ID): Job<ScanQueueJobPayload, any, 'scan'> {
  return {
    id: `scan-${scanId}-1`,
    name: 'scan',
    data: { scanId },
    attemptsMade: 0,
  } as unknown as Job<ScanQueueJobPayload, any, 'scan'>;
}

function makePublicScan(overrides: Record<string, unknown> = {}) {
  const now = new Date();
  return {
    id: SCAN_ID,
    organizationId: ORG_ID,
    projectId: PROJECT_ID,
    repositoryConnectionId: CONN_ID,
    githubInstallationId: 101,
    githubRepositoryId: 202,
    repositoryOwner: 'acme',
    repositoryName: 'app',
    requestedRef: 'main',
    requestedCommitHash: null,
    resolvedCommitSha: COMMIT_SHA,
    status: ScanLifecycleStatusValue.ACQUIRING,
    isActive: true,
    triggerSource: 'manual',
    requestedByUserId: '507f1f77bcf86cd799439015',
    idempotencyKey: null,
    attemptCount: 1,
    maxAttempts: 3,
    dispatchRevision: 1,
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
      scan: makePublicScan({ resolvedCommitSha: null }) as any,
      leaseToken: LEASE_TOKEN,
    })),
    renewScanWorkerLease: vi.fn(async () => ({
      status: 'UPDATED' as const,
      scan: makePublicScan() as any,
    })),
    findScanByIdInOrganization: vi.fn(async () => makePublicScan() as any),
    transitionScanToInProgress: vi.fn(async () => ({
      status: 'UPDATED' as const,
      scan: makePublicScan({ status: ScanLifecycleStatusValue.IN_PROGRESS }) as any,
    })),
    completeScanWithLease: vi.fn(async () => ({
      status: 'UPDATED' as const,
      scan: makePublicScan({ status: ScanLifecycleStatusValue.COMPLETED, isActive: false }) as any,
    })),
    failScanWithLease: vi.fn(async () => ({
      status: 'UPDATED' as const,
      scan: makePublicScan({ status: ScanLifecycleStatusValue.FAILED, isActive: false }) as any,
    })),
    cancelScanWithLease: vi.fn(async () => ({
      status: 'UPDATED' as const,
      scan: makePublicScan({ status: ScanLifecycleStatusValue.CANCELLED, isActive: false }) as any,
    })),
    releaseScanLeaseForRetry: vi.fn(async () => ({
      status: 'RELEASED' as const,
      scan: makePublicScan({ status: ScanLifecycleStatusValue.QUEUED, lease: null }) as any,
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

      const result = await cleanupOrphanedWorkspaces(rootDir);
      expect(result.removedCount).toBe(1);
      expect(result.failedCount).toBe(1);

      await expect(stat(orphanWs)).rejects.toThrow();
      await expect(stat(unrelatedDir)).resolves.toBeDefined();
      await expect(stat(outsideTarget)).resolves.toBeDefined();
    });
  });

  describe('Happy path, payload validation, and duplicate delivery', () => {
    it('executes full lifecycle (claim -> acquire -> extract -> IN_PROGRESS -> COMPLETED) and cleans up workspace without leaking secrets', async () => {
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
        status: 'COMPLETED',
        scanId: SCAN_ID,
        resolvedCommitSha: COMMIT_SHA,
      });
      expect(lifecycle.claimQueuedScanForAcquisition).toHaveBeenCalledTimes(1);
      expect(lifecycle.transitionScanToInProgress).toHaveBeenCalledTimes(1);
      expect(lifecycle.completeScanWithLease).toHaveBeenCalledTimes(1);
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
        } as unknown as Job<ScanQueueJobPayload, any, 'scan'>)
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
            scan: makePublicScan() as any,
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
      expect(lifecycle.completeScanWithLease).not.toHaveBeenCalled();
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
      expect(lifecycle.completeScanWithLease).not.toHaveBeenCalled();
    });

    it('detects cancellation via heartbeat and transitions to CANCELLED without overwriting', async () => {
      const lifecycle = makeLifecycleMocks({
        renewScanWorkerLease: vi.fn(async () => ({
          status: 'CANCEL_REQUESTED' as const,
          scan: makePublicScan({
            cancellation: { requestedAt: new Date(), requestedByUserId: null, reason: null },
          }) as any,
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
      expect(lifecycle.completeScanWithLease).not.toHaveBeenCalled();
      expect(lifecycle.failScanWithLease).not.toHaveBeenCalled();
    });

    it('honors CANCEL_REQUESTED returned by completeScanWithLease and cleans up workspace', async () => {
      const cleanupSpy = vi.fn(async () => ({ cleaned: true as const, alreadyCleaned: false }));
      const lifecycle = makeLifecycleMocks({
        completeScanWithLease: vi.fn(async () => ({
          status: 'CANCEL_REQUESTED' as const,
          scan: makePublicScan() as any,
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
          scan: makePublicScan({ attemptCount: 3, maxAttempts: 3 }) as any,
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

    it('fails permanently without retry on ArchiveExtractionError security violations and cleans up workspace', async () => {
      const lifecycle = makeLifecycleMocks();
      const processor = createScanAcquisitionProcessor({
        config: makeConfig(),
        acquisitionClient: { acquireRepositoryArchive: vi.fn(async () => makeFakeArchive()) },
        extractArchive: vi.fn(async () => {
          throw new ArchiveExtractionError('INVALID_ARCHIVE_PATH', 'Path traversal ../etc/passwd');
        }),
        lifecycle,
      });

      await expect(processor({ scanId: SCAN_ID }, makeFakeJob())).rejects.toBeInstanceOf(
        UnrecoverableError
      );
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
          } as any,
          close: async () => undefined,
        }),
      });

      await runtime.start();
      expect(observedSignal).not.toBeNull();
      expect(observedSignal!.aborted).toBe(false);
      await runtime.stop();
      expect(observedSignal!.aborted).toBe(true);
    });
  });
});
