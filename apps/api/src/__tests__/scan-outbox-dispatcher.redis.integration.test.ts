import { randomBytes } from 'node:crypto';
import { afterAll, afterEach, describe, expect, it } from 'vitest';
import {
  closeQueueResources,
  createBullWorker,
  createScanJobsQueue,
  RedisConnectionManager,
  UnrecoverableError,
  type ManagedQueueHandle,
  type ScanQueueJobPayload,
} from '@vibeshield/queue';
import type { PublicScanDispatchOutboxRecord } from '@vibeshield/database';
import { createScanOutboxDispatcher } from '../modules/scans/scan-outbox-dispatcher.js';

const REDIS_URI = process.env.REDIS_INTEGRATION_URI;

function makeScanId(): string {
  return randomBytes(12).toString('hex');
}

function makeOutboxRecord(
  scanId: string,
  dispatchGeneration = 1,
  attempts = 0
): PublicScanDispatchOutboxRecord {
  const now = new Date();
  return {
    id: randomBytes(12).toString('hex'),
    scanId,
    organizationId: randomBytes(12).toString('hex'),
    projectId: randomBytes(12).toString('hex'),
    state: 'PENDING',
    attempts,
    dispatchGeneration,
    jobId: `scan-${scanId}-${dispatchGeneration}`,
    nextAttemptAt: now,
    lastError: null,
    dispatchedAt: null,
    suppressedAt: null,
    exhaustedAt: null,
    createdAt: now,
    updatedAt: now,
  };
}

describe.skipIf(!REDIS_URI)('Scan Outbox Dispatcher Real Redis + BullMQ Integration Tests', () => {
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

  it('enqueues deterministic jobId with minimal { scanId } payload, deduplicates live re-claims, and rejects dead failed duplicate jobs', async () => {
    redisManager = new RedisConnectionManager();
    await redisManager.connect({
      url: REDIS_URI!,
      connectTimeoutMs: 5_000,
      commandTimeoutMs: 5_000,
    });
    queueHandle = createScanJobsQueue(redisManager);

    const scanId = makeScanId();
    const jobId = `scan-${scanId}-1`;
    const claimToken1 = randomBytes(24).toString('hex');

    // 1. Initial claim + real BullMQ enqueue + DISPATCHED finalization
    let outboxState: 'PENDING' | 'DISPATCHED' = 'PENDING';
    const dispatcher = createScanOutboxDispatcher({
      queue: queueHandle.queue,
      config: {
        pollIntervalMs: 1_000,
        batchSize: 10,
        claimWindowMs: 30_000,
        retryBaseDelayMs: 500,
        retryMaxDelayMs: 5_000,
        backoffDelayMs: 1_000,
        jitterMaxMs: 0,
      },
      isQueueReady: () => redisManager?.isConnected() ?? false,
      findPendingCandidates: async () =>
        outboxState === 'PENDING' ? [makeOutboxRecord(scanId, 1, 0)] : [],
      claimPendingDispatch: async () => ({
        status: 'CLAIMED',
        outbox: makeOutboxRecord(scanId, 1, 1),
        jobId,
        claimToken: claimToken1,
        scanMaxAttempts: 4,
      }),
      markDispatchSucceeded: async () => {
        outboxState = 'DISPATCHED';
        return {
          status: 'DISPATCHED',
          outbox: {
            ...makeOutboxRecord(scanId, 1, 1),
            state: 'DISPATCHED',
            dispatchedAt: new Date(),
          },
        };
      },
    });

    const summary1 = await dispatcher.pollOnce();
    expect(summary1.dispatchedCount).toBe(1);
    expect(outboxState).toBe('DISPATCHED');

    const realJob = await queueHandle.queue.getJob(jobId);
    expect(realJob).toBeDefined();
    expect(realJob?.id).toBe(jobId);
    expect(realJob?.name).toBe('scan');
    expect(realJob?.data).toEqual({ scanId });
    expect(realJob?.opts.attempts).toBe(4);
    expect(await realJob?.getState()).toBe('waiting');

    // 2. Post-enqueue crash recovery (attempts > 1) when job is still live in Redis -> finalizes DISPATCHED cleanly
    const claimToken2 = randomBytes(24).toString('hex');
    let recovered = false;
    const recoveryDispatcher = createScanOutboxDispatcher({
      queue: queueHandle.queue,
      config: {
        pollIntervalMs: 1_000,
        batchSize: 10,
        claimWindowMs: 30_000,
        retryBaseDelayMs: 500,
        retryMaxDelayMs: 5_000,
        backoffDelayMs: 1_000,
        jitterMaxMs: 0,
      },
      isQueueReady: () => redisManager?.isConnected() ?? false,
      findPendingCandidates: async () => [makeOutboxRecord(scanId, 1, 1)],
      claimPendingDispatch: async () => ({
        status: 'CLAIMED',
        outbox: makeOutboxRecord(scanId, 1, 2),
        jobId,
        claimToken: claimToken2,
        scanMaxAttempts: 4,
      }),
      markDispatchSucceeded: async () => {
        recovered = true;
        return {
          status: 'DISPATCHED',
          outbox: {
            ...makeOutboxRecord(scanId, 1, 2),
            state: 'DISPATCHED',
            dispatchedAt: new Date(),
          },
        };
      },
    });

    const summary2 = await recoveryDispatcher.pollOnce();
    expect(summary2.dispatchedCount).toBe(1);
    expect(recovered).toBe(true);

    // 3. Dead job in Redis ('failed' state) with same deterministic jobId -> must NOT mark DISPATCHED; records failure instead
    const deadScanId = makeScanId();
    const deadJobId = `scan-${deadScanId}-1`;
    const failWorker = createBullWorker<ScanQueueJobPayload, void, 'scan'>(
      queueHandle.name,
      async (job) => {
        if (job.id === deadJobId) {
          throw new UnrecoverableError('Simulated terminal job failure');
        }
      },
      {
        redis: { url: REDIS_URI!, connectTimeoutMs: 5_000 },
        concurrency: 1,
        autorun: false,
      }
    );
    const failedEventPromise = new Promise<void>((resolve, reject) => {
      const timeout = setTimeout(
        () => reject(new Error('Timed out waiting for job failure')),
        10_000
      );
      failWorker.worker.on('failed', (failedJob) => {
        if (failedJob?.id === deadJobId) {
          clearTimeout(timeout);
          resolve();
        }
      });
    });
    const seededDeadJob = await queueHandle.queue.add(
      'scan',
      { scanId: deadScanId },
      { jobId: deadJobId, attempts: 1 }
    );
    void failWorker.worker.run();
    await failedEventPromise;
    await failWorker.close();
    expect(await seededDeadJob.getState()).toBe('failed');

    let recordedFailureError = '';
    const deadJobDispatcher = createScanOutboxDispatcher({
      queue: queueHandle.queue,
      config: {
        pollIntervalMs: 1_000,
        batchSize: 10,
        claimWindowMs: 30_000,
        retryBaseDelayMs: 500,
        retryMaxDelayMs: 5_000,
        backoffDelayMs: 1_000,
        jitterMaxMs: 0,
      },
      isQueueReady: () => redisManager?.isConnected() ?? false,
      findPendingCandidates: async () => [makeOutboxRecord(deadScanId, 1, 1)],
      claimPendingDispatch: async () => ({
        status: 'CLAIMED',
        outbox: makeOutboxRecord(deadScanId, 1, 2),
        jobId: deadJobId,
        claimToken: randomBytes(24).toString('hex'),
        scanMaxAttempts: 3,
      }),
      markDispatchSucceeded: async () => {
        throw new Error('markDispatchSucceeded must not be called for a failed Redis job');
      },
      recordDispatchFailure: async (input) => {
        recordedFailureError = input.errorMessage;
        return {
          status: 'SCHEDULED_RETRY',
          outbox: makeOutboxRecord(deadScanId, 1, 2),
        };
      },
    });

    const summary3 = await deadJobDispatcher.pollOnce();
    expect(summary3.dispatchedCount).toBe(0);
    expect(summary3.retriedCount).toBe(1);
    expect(recordedFailureError).toContain('failed');
  });
});
