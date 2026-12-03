import { randomBytes } from 'node:crypto';
import { afterAll, afterEach, describe, expect, it, vi } from 'vitest';
import {
  buildScanDispatchJobOptions,
  closeQueueResources,
  createBullWorker,
  createScanJobsQueue,
  QUEUE_NAMES,
  RedisConnectionManager,
  UnrecoverableError,
  type ManagedQueueHandle,
  type ScanQueueJobPayload,
} from '@vibeshield/queue';
import type { PublicScanDispatchOutboxRecord } from '@vibeshield/database';
import { createScanReconciler } from '../modules/scans/scan-reconciler.js';

const REDIS_URI = process.env.REDIS_INTEGRATION_URI;

function makeScanId(): string {
  return randomBytes(12).toString('hex');
}

function makeDispatchedOutbox(
  scanId: string,
  dispatchGeneration = 1,
  dispatchedAt = new Date('2026-12-03T10:00:00.000Z')
): PublicScanDispatchOutboxRecord {
  return {
    id: randomBytes(12).toString('hex'),
    scanId,
    organizationId: randomBytes(12).toString('hex'),
    projectId: randomBytes(12).toString('hex'),
    state: 'DISPATCHED',
    attempts: 1,
    dispatchGeneration,
    jobId: `scan-${scanId}-${dispatchGeneration}`,
    nextAttemptAt: dispatchedAt,
    lastError: null,
    dispatchedAt,
    suppressedAt: null,
    exhaustedAt: null,
    createdAt: dispatchedAt,
    updatedAt: dispatchedAt,
  };
}

describe.skipIf(!REDIS_URI)('Scan Reconciler Real Redis + BullMQ Integration Tests', () => {
  let redisManager: RedisConnectionManager | null = null;
  let queueHandle: ManagedQueueHandle<ScanQueueJobPayload, 'scan'> | null = null;

  afterEach(async () => {
    if (queueHandle) {
      await queueHandle.queue.obliterate({ force: true }).catch(() => undefined);
    }
  });

  afterAll(async () => {
    if (redisManager) {
      await closeQueueResources([queueHandle], redisManager);
      queueHandle = null;
      redisManager = null;
    }
  });

  it('preserves live waiting/delayed BullMQ jobs and re-arms missing or failed deterministic jobs', async () => {
    redisManager = new RedisConnectionManager();
    await redisManager.connect({
      url: REDIS_URI!,
      connectTimeoutMs: 5_000,
      commandTimeoutMs: 5_000,
    });
    queueHandle = createScanJobsQueue(redisManager);

    const liveScanId = makeScanId();
    const missingScanId = makeScanId();
    const failedScanId = makeScanId();

    const liveOpts = buildScanDispatchJobOptions({
      scanId: liveScanId,
      dispatchGeneration: 1,
      maxAttempts: 3,
      delay: 30_000,
    });
    await queueHandle.queue.add('scan', { scanId: liveScanId }, liveOpts);

    // Enqueue and fail deterministic job for failedScanId
    const failedOpts = buildScanDispatchJobOptions({
      scanId: failedScanId,
      dispatchGeneration: 1,
      maxAttempts: 1,
    });
    await queueHandle.queue.add('scan', { scanId: failedScanId }, failedOpts);
    const worker = createBullWorker(
      QUEUE_NAMES.SCAN_JOBS,
      async () => {
        throw new UnrecoverableError('Simulated worker crash');
      },
      {
        redis: {
          url: REDIS_URI!,
          connectTimeoutMs: 5_000,
          commandTimeoutMs: 5_000,
        },
        concurrency: 1,
      }
    );
    await new Promise<void>((resolve) => {
      worker.worker.once('failed', () => resolve());
    });
    await worker.close();

    const rearmedScanIds: string[] = [];
    const t0 = new Date('2026-12-03T10:00:00.000Z');
    const tLater = new Date(t0.getTime() + 30_000);

    const reconciler = createScanReconciler({
      queue: queueHandle.queue,
      config: { pollIntervalMs: 5_000, batchSize: 20, missingJobMinAgeMs: 15_000, jitterMaxMs: 0 },
      isQueueReady: () => redisManager?.isConnected() ?? false,
      findExpiredClaimedCandidates: async () => [],
      findExpiredMaxAttemptCandidates: async () => [],
      findExhaustedCandidates: async () => [],
      findExpiredLeaseCandidates: async () => [],
      findActivePendingOutboxCandidates: async () => [],
      findAttemptedPendingCandidates: async () => [],
      findDispatchedCandidates: async () => [
        {
          outbox: makeDispatchedOutbox(liveScanId, 1, t0),
          scan: {
            status: 'QUEUED',
            isActive: true,
            cancellationRequestedAt: null,
            hasLease: false,
            attemptCount: 0,
            maxAttempts: 3,
          },
        },
        {
          outbox: makeDispatchedOutbox(missingScanId, 1, t0),
          scan: {
            status: 'QUEUED',
            isActive: true,
            cancellationRequestedAt: null,
            hasLease: false,
            attemptCount: 0,
            maxAttempts: 3,
          },
        },
        {
          outbox: makeDispatchedOutbox(failedScanId, 1, t0),
          scan: {
            status: 'QUEUED',
            isActive: true,
            cancellationRequestedAt: null,
            hasLease: false,
            attemptCount: 0,
            maxAttempts: 3,
          },
        },
      ],
      rearmOutbox: vi.fn(async ({ scanId }) => {
        rearmedScanIds.push(scanId);
        return {
          status: 'REARMED' as const,
          outbox: makeDispatchedOutbox(scanId, 2, tLater),
          jobId: `scan-${scanId}-2`,
        };
      }),
      now: () => tLater,
    });

    const summary = await reconciler.reconcileOnce();
    expect(summary.outcome).toBe('completed');
    expect(summary.missingJobsRearmed).toBe(2);
    expect(rearmedScanIds).toEqual([missingScanId, failedScanId]);
    expect(rearmedScanIds).not.toContain(liveScanId);
  });

  it('skips missing-job checks during Redis outage without re-arming', async () => {
    const rearmOutbox = vi.fn();
    const reconciler = createScanReconciler({
      queue: queueHandle?.queue ?? null,
      config: { pollIntervalMs: 5_000, batchSize: 20, missingJobMinAgeMs: 15_000, jitterMaxMs: 0 },
      isQueueReady: () => false,
      findExpiredClaimedCandidates: async () => [],
      findExpiredMaxAttemptCandidates: async () => [],
      findExhaustedCandidates: async () => [],
      findExpiredLeaseCandidates: async () => [],
      findActivePendingOutboxCandidates: async () => [],
      findDispatchedCandidates: vi.fn(async () => []),
      rearmOutbox,
    });

    const summary = await reconciler.reconcileOnce();
    expect(summary.outcome).toBe('completed');
    expect(summary.missingJobCheckSkippedQueueUnavailable).toBe(true);
    expect(rearmOutbox).not.toHaveBeenCalled();
  });

  it('REC-006 & REC-007: recovers completed deterministic BullMQ jobs on DISPATCHED and attempted PENDING outboxes while recovering from transient Redis outage', async () => {
    if (!redisManager) {
      redisManager = new RedisConnectionManager();
      await redisManager.connect({
        url: REDIS_URI!,
        connectTimeoutMs: 5_000,
        commandTimeoutMs: 5_000,
      });
    }
    if (!queueHandle) {
      queueHandle = createScanJobsQueue(redisManager);
    }

    const completedDispatchedId = makeScanId();
    const completedPendingId = makeScanId();
    const notYetEnqueuedPendingId = makeScanId();

    await queueHandle.queue.add(
      'scan',
      { scanId: completedDispatchedId },
      buildScanDispatchJobOptions({
        scanId: completedDispatchedId,
        dispatchGeneration: 1,
        maxAttempts: 3,
      })
    );
    await queueHandle.queue.add(
      'scan',
      { scanId: completedPendingId },
      buildScanDispatchJobOptions({
        scanId: completedPendingId,
        dispatchGeneration: 1,
        maxAttempts: 3,
      })
    );

    const worker = createBullWorker(QUEUE_NAMES.SCAN_JOBS, async () => ({ ok: true }), {
      redis: { url: REDIS_URI!, connectTimeoutMs: 5_000, commandTimeoutMs: 5_000 },
      concurrency: 2,
    });
    let completedCount = 0;
    await new Promise<void>((resolve) => {
      worker.worker.on('completed', () => {
        completedCount += 1;
        if (completedCount >= 2) resolve();
      });
    });
    await worker.close();

    let queueAvailable = false;
    const rearmedIds: string[] = [];
    const t0 = new Date('2026-12-03T10:00:00.000Z');
    const tLater = new Date(t0.getTime() + 30_000);

    const reconciler = createScanReconciler({
      queue: queueHandle.queue,
      config: { pollIntervalMs: 5_000, batchSize: 20, missingJobMinAgeMs: 15_000, jitterMaxMs: 0 },
      isQueueReady: () => queueAvailable,
      findExpiredClaimedCandidates: async () => [],
      findExpiredMaxAttemptCandidates: async () => [],
      findExhaustedCandidates: async () => [],
      findExpiredLeaseCandidates: async () => [],
      findActivePendingOutboxCandidates: async () => [],
      findAttemptedPendingCandidates: async () => [],
      findDispatchedCandidates: async () => [
        {
          outbox: makeDispatchedOutbox(completedDispatchedId, 1, t0),
          scan: {
            status: 'QUEUED',
            isActive: true,
            cancellationRequestedAt: null,
            hasLease: false,
            attemptCount: 0,
            maxAttempts: 3,
          },
        },
      ],
      findAttemptedPendingCandidates: async () => [
        {
          outbox: {
            ...makeDispatchedOutbox(completedPendingId, 1, t0),
            state: 'PENDING',
            dispatchedAt: null,
          },
          scan: {
            status: 'QUEUED',
            isActive: true,
            cancellationRequestedAt: null,
            hasLease: false,
            attemptCount: 0,
            maxAttempts: 3,
          },
        },
        {
          outbox: {
            ...makeDispatchedOutbox(notYetEnqueuedPendingId, 1, t0),
            state: 'PENDING',
            dispatchedAt: null,
          },
          scan: {
            status: 'QUEUED',
            isActive: true,
            cancellationRequestedAt: null,
            hasLease: false,
            attemptCount: 0,
            maxAttempts: 3,
          },
        },
      ],
      rearmOrExhaustMissingJob: vi.fn(async ({ scanId }) => {
        rearmedIds.push(scanId);
        return {
          status: 'REARMED' as const,
          outbox: makeDispatchedOutbox(scanId, 2, tLater),
          jobId: `scan-${scanId}-2`,
        };
      }),
      now: () => tLater,
    });

    // Outage sweep skips Pass E cleanly
    const sOutage = await reconciler.reconcileOnce();
    expect(sOutage.missingJobCheckSkippedQueueUnavailable).toBe(true);
    expect(rearmedIds).toEqual([]);

    // Recovery sweep re-arms both completed jobs (DISPATCHED + PENDING), ignores null PENDING
    queueAvailable = true;
    const sRecovered = await reconciler.reconcileOnce();
    expect(sRecovered.missingJobCheckSkippedQueueUnavailable).toBe(false);
    expect(sRecovered.missingJobsRearmed).toBe(2);
    expect(rearmedIds).toEqual([completedDispatchedId, completedPendingId]);
    expect(rearmedIds).not.toContain(notYetEnqueuedPendingId);
  });
});
