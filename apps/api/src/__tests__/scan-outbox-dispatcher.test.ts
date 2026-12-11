import { afterEach, describe, expect, it, vi } from 'vitest';
import type { PublicScanDispatchOutboxRecord } from '@vibeshield/database';
import {
  computeOutboxRetryDelayMs,
  createScanOutboxDispatcher,
  type ScanDispatcherLogger,
  type ScanDispatcherQueueLike,
  type ScanOutboxDispatcherConfig,
} from '../modules/scans/scan-outbox-dispatcher.js';

const SCAN_ID_1 = '65f100000000000000000001';
const SCAN_ID_2 = '65f100000000000000000002';
const ORG_ID = '65f200000000000000000001';
const PROJECT_ID = '65f300000000000000000001';

const DEFAULT_CONFIG: ScanOutboxDispatcherConfig = {
  pollIntervalMs: 1_000,
  batchSize: 10,
  claimWindowMs: 30_000,
  retryBaseDelayMs: 2_000,
  retryMaxDelayMs: 60_000,
  backoffDelayMs: 1_500,
  jitterMaxMs: 0,
};

function makeLogger(): Required<ScanDispatcherLogger> {
  return {
    info: vi.fn(),
    warn: vi.fn(),
    error: vi.fn(),
  };
}

function makeOutboxRecord(
  overrides: Partial<PublicScanDispatchOutboxRecord> = {}
): PublicScanDispatchOutboxRecord {
  const now = new Date('2026-12-03T00:00:00.000Z');
  const scanId = overrides.scanId ?? SCAN_ID_1;
  const dispatchGeneration = overrides.dispatchGeneration ?? 1;
  return {
    id: '65f400000000000000000001',
    scanId,
    organizationId: ORG_ID,
    projectId: PROJECT_ID,
    state: 'PENDING',
    attempts: 0,
    dispatchGeneration,
    jobId: `scan-${scanId}-${dispatchGeneration}`,
    nextAttemptAt: now,
    lastError: null,
    dispatchedAt: null,
    suppressedAt: null,
    exhaustedAt: null,
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

function makeQueue(overrides: Partial<ScanDispatcherQueueLike> = {}): ScanDispatcherQueueLike & {
  add: ReturnType<typeof vi.fn>;
} {
  return {
    add: vi.fn(async () => ({ id: `scan-${SCAN_ID_1}-1` })),
    ...overrides,
  } as ScanDispatcherQueueLike & { add: ReturnType<typeof vi.fn> };
}

describe('Scan Outbox Dispatcher Unit Tests', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('claims pending outbox record, enqueues deterministic jobId and minimal { scanId } payload, and finalizes DISPATCHED', async () => {
    const logger = makeLogger();
    const queue = makeQueue();
    const fixedNow = new Date('2026-12-03T00:00:00.000Z');
    const claimToken = 'secret_claim_token_0123456789abcdef0123456789abcdef';

    const candidate = makeOutboxRecord({ scanId: SCAN_ID_1, dispatchGeneration: 2, attempts: 0 });
    const claimedOutbox = makeOutboxRecord({
      scanId: SCAN_ID_1,
      dispatchGeneration: 2,
      attempts: 1,
    });

    const findPendingCandidates = vi.fn(async () => [candidate]);
    const claimPendingDispatch = vi.fn(async () => ({
      status: 'CLAIMED' as const,
      outbox: claimedOutbox,
      jobId: claimedOutbox.jobId,
      claimToken,
      scanMaxAttempts: 5,
    }));
    const markDispatchSucceeded = vi.fn(async () => ({
      status: 'DISPATCHED' as const,
      outbox: { ...claimedOutbox, state: 'DISPATCHED' as const, dispatchedAt: fixedNow },
    }));
    const recordDispatchFailure = vi.fn();

    const dispatcher = createScanOutboxDispatcher({
      queue,
      config: DEFAULT_CONFIG,
      findPendingCandidates,
      claimPendingDispatch,
      markDispatchSucceeded,
      recordDispatchFailure,
      now: () => fixedNow,
      logger,
    });

    expect(dispatcher.getStatus().state).toBe('idle');
    const summary = await dispatcher.pollOnce();

    expect(summary).toEqual({
      outcome: 'completed',
      candidatesFound: 1,
      claimedCount: 1,
      dispatchedCount: 1,
      suppressedCount: 0,
      exhaustedCount: 0,
      retriedCount: 0,
      staleCount: 0,
    });

    expect(findPendingCandidates).toHaveBeenCalledWith({ limit: 10, now: fixedNow });
    expect(claimPendingDispatch).toHaveBeenCalledWith({
      scanId: SCAN_ID_1,
      dispatchGeneration: 2,
      claimWindowMs: 30_000,
      now: fixedNow,
    });
    expect(queue.add).toHaveBeenCalledTimes(1);
    expect(queue.add).toHaveBeenCalledWith(
      'scan',
      { scanId: SCAN_ID_1 },
      expect.objectContaining({
        jobId: `scan-${SCAN_ID_1}-2`,
        attempts: 5,
        backoff: { type: 'exponential', delay: 1_500 },
      })
    );
    expect(markDispatchSucceeded).toHaveBeenCalledWith({
      scanId: SCAN_ID_1,
      dispatchGeneration: 2,
      claimToken,
      now: fixedNow,
    });
    expect(recordDispatchFailure).not.toHaveBeenCalled();

    const allLogs = [
      ...logger.info.mock.calls,
      ...logger.warn.mock.calls,
      ...logger.error.mock.calls,
    ]
      .flat()
      .join('\n');
    expect(allLogs).not.toContain(claimToken);
  });

  it('records sanitized failure with exponential backoff + jitter when queue.add fails, never leaking secrets', async () => {
    const logger = makeLogger();
    const claimToken = 'claim_token_secret_abcdef0123456789abcdef0123456789';
    const queue = makeQueue({
      add: vi.fn(async () => {
        throw new Error(
          'ECONNREFUSED rediss://default:SuperSecretRedisPW@redis.internal:6380/0 ghp_SecretToken123456'
        );
      }),
    });

    const claimedOutbox = makeOutboxRecord({ attempts: 3, dispatchGeneration: 1 });
    const recordDispatchFailure = vi.fn(async () => ({
      status: 'SCHEDULED_RETRY' as const,
      outbox: claimedOutbox,
    }));
    const markDispatchSucceeded = vi.fn();

    const dispatcher = createScanOutboxDispatcher({
      queue,
      config: DEFAULT_CONFIG,
      findPendingCandidates: vi.fn(async () => [makeOutboxRecord({ attempts: 2 })]),
      claimPendingDispatch: vi.fn(async () => ({
        status: 'CLAIMED' as const,
        outbox: claimedOutbox,
        jobId: claimedOutbox.jobId,
        claimToken,
        scanMaxAttempts: 3,
      })),
      markDispatchSucceeded,
      recordDispatchFailure,
      random: () => 0.5,
      logger,
    });

    const summary = await dispatcher.pollOnce();
    expect(summary.retriedCount).toBe(1);
    expect(summary.dispatchedCount).toBe(0);
    expect(markDispatchSucceeded).not.toHaveBeenCalled();

    const expectedDelay = computeOutboxRetryDelayMs(3, 2_000, 60_000, () => 0.5);
    expect(expectedDelay).toBeGreaterThanOrEqual(8_000);
    expect(expectedDelay).toBeLessThanOrEqual(9_600);

    expect(recordDispatchFailure).toHaveBeenCalledWith(
      expect.objectContaining({
        scanId: SCAN_ID_1,
        dispatchGeneration: 1,
        claimToken,
        retryDelayMs: expectedDelay,
      })
    );
    const recordedMessage = recordDispatchFailure.mock.calls[0]?.[0]?.errorMessage ?? '';
    expect(recordedMessage).not.toContain('SuperSecretRedisPW');
    expect(recordedMessage).not.toContain('ghp_SecretToken123456');

    const allLogs = [
      ...logger.info.mock.calls,
      ...logger.warn.mock.calls,
      ...logger.error.mock.calls,
    ]
      .flat()
      .join('\n');
    expect(allLogs).not.toContain('SuperSecretRedisPW');
    expect(allLogs).not.toContain('ghp_SecretToken123456');
    expect(allLogs).not.toContain(claimToken);
  });

  it('skips polling safely without claiming or burning attempts when Redis queue is unavailable', async () => {
    const logger = makeLogger();
    const findPendingCandidates = vi.fn();
    const claimPendingDispatch = vi.fn();
    const queue = makeQueue();

    const dispatcher = createScanOutboxDispatcher({
      queue,
      config: DEFAULT_CONFIG,
      isQueueReady: () => false,
      findPendingCandidates,
      claimPendingDispatch,
      logger,
    });

    const summary1 = await dispatcher.pollOnce();
    const summary2 = await dispatcher.pollOnce();

    expect(summary1.outcome).toBe('skipped_queue_unavailable');
    expect(summary2.outcome).toBe('skipped_queue_unavailable');
    expect(findPendingCandidates).not.toHaveBeenCalled();
    expect(claimPendingDispatch).not.toHaveBeenCalled();
    expect(queue.add).not.toHaveBeenCalled();
    expect(logger.warn).toHaveBeenCalledTimes(1);
  });

  it('rejects stale claim and generation mismatch finalizations cleanly without counting as dispatched', async () => {
    const logger = makeLogger();
    const queue = makeQueue();

    for (const staleStatus of ['STALE_CLAIM', 'STALE_GENERATION', 'NOT_FOUND'] as const) {
      const dispatcher = createScanOutboxDispatcher({
        queue,
        config: DEFAULT_CONFIG,
        findPendingCandidates: vi.fn(async () => [makeOutboxRecord()]),
        claimPendingDispatch: vi.fn(async () => ({
          status: 'CLAIMED' as const,
          outbox: makeOutboxRecord({ attempts: 1 }),
          jobId: `scan-${SCAN_ID_1}-1`,
          claimToken: 'claim_token_0123456789abcdef0123456789abcdef01',
          scanMaxAttempts: 3,
        })),
        markDispatchSucceeded: vi.fn(async () => ({ status: staleStatus })),
        logger,
      });

      const summary = await dispatcher.pollOnce();
      expect(summary.claimedCount).toBe(1);
      expect(summary.dispatchedCount).toBe(0);
      expect(summary.staleCount).toBe(1);
    }
  });

  it('handles duplicate dispatch claims, live existing BullMQ jobs, and dead failed/completed existing BullMQ jobs safely', async () => {
    const logger = makeLogger();

    // 1. Claim conflict (another dispatcher already holds claim) -> does not enqueue
    const queueConflict = makeQueue();
    const conflictDispatcher = createScanOutboxDispatcher({
      queue: queueConflict,
      config: DEFAULT_CONFIG,
      findPendingCandidates: vi.fn(async () => [makeOutboxRecord()]),
      claimPendingDispatch: vi.fn(async () => ({ status: 'STALE_OR_CONFLICT' as const })),
      logger,
    });
    const conflictSummary = await conflictDispatcher.pollOnce();
    expect(conflictSummary.staleCount).toBe(1);
    expect(queueConflict.add).not.toHaveBeenCalled();

    // 2. Re-claim (attempts > 1) where deterministic job already exists in Redis in 'waiting' state -> finalize without duplicate add
    const queueLiveDup = makeQueue({
      getJob: vi.fn(async () => ({ getState: async () => 'waiting' })),
    });
    const markLive = vi.fn(async () => ({
      status: 'DISPATCHED' as const,
      outbox: makeOutboxRecord({ state: 'DISPATCHED', attempts: 2 }),
    }));
    const liveDupDispatcher = createScanOutboxDispatcher({
      queue: queueLiveDup,
      config: DEFAULT_CONFIG,
      findPendingCandidates: vi.fn(async () => [makeOutboxRecord({ attempts: 1 })]),
      claimPendingDispatch: vi.fn(async () => ({
        status: 'CLAIMED' as const,
        outbox: makeOutboxRecord({ attempts: 2 }),
        jobId: `scan-${SCAN_ID_1}-1`,
        claimToken: 'claim_token_live_dup_0123456789abcdef0123456789',
        scanMaxAttempts: 3,
      })),
      markDispatchSucceeded: markLive,
      logger,
    });
    const liveSummary = await liveDupDispatcher.pollOnce();
    expect(liveSummary.dispatchedCount).toBe(1);
    expect(queueLiveDup.add).not.toHaveBeenCalled();
    expect(markLive).toHaveBeenCalledTimes(1);

    // 3. Re-claim (attempts > 1) where deterministic job already exists in Redis in 'failed' state -> do NOT mark DISPATCHED; record failure
    const queueDeadDup = makeQueue({
      getJob: vi.fn(async () => ({ getState: async () => 'failed' })),
    });
    const markDead = vi.fn();
    const failDead = vi.fn(async () => ({
      status: 'SCHEDULED_RETRY' as const,
      outbox: makeOutboxRecord({ attempts: 2 }),
    }));
    const deadDupDispatcher = createScanOutboxDispatcher({
      queue: queueDeadDup,
      config: DEFAULT_CONFIG,
      findPendingCandidates: vi.fn(async () => [makeOutboxRecord({ attempts: 1 })]),
      claimPendingDispatch: vi.fn(async () => ({
        status: 'CLAIMED' as const,
        outbox: makeOutboxRecord({ attempts: 2 }),
        jobId: `scan-${SCAN_ID_1}-1`,
        claimToken: 'claim_token_dead_dup_0123456789abcdef0123456789',
        scanMaxAttempts: 3,
      })),
      markDispatchSucceeded: markDead,
      recordDispatchFailure: failDead,
      logger,
    });
    const deadSummary = await deadDupDispatcher.pollOnce();
    expect(deadSummary.dispatchedCount).toBe(0);
    expect(deadSummary.retriedCount).toBe(1);
    expect(queueDeadDup.add).not.toHaveBeenCalled();
    expect(markDead).not.toHaveBeenCalled();
    expect(failDead).toHaveBeenCalledTimes(1);
  });

  it('respects cancelled/terminal scans auto-suppressed during claim and processes bounded batches sequentially', async () => {
    const logger = makeLogger();
    const queue = makeQueue();
    const candidates = [
      makeOutboxRecord({ scanId: SCAN_ID_1 }),
      makeOutboxRecord({ scanId: SCAN_ID_2 }),
    ];

    const findPendingCandidates = vi.fn(async () => candidates);
    const claimPendingDispatch = vi
      .fn()
      .mockResolvedValueOnce({
        status: 'SUPPRESSED' as const,
        outbox: makeOutboxRecord({ scanId: SCAN_ID_1, state: 'SUPPRESSED' }),
      })
      .mockResolvedValueOnce({
        status: 'CLAIMED' as const,
        outbox: makeOutboxRecord({ scanId: SCAN_ID_2, attempts: 1 }),
        jobId: `scan-${SCAN_ID_2}-1`,
        claimToken: 'claim_token_seq_0123456789abcdef0123456789abcdef',
        scanMaxAttempts: 3,
      });

    const dispatcher = createScanOutboxDispatcher({
      queue,
      config: { ...DEFAULT_CONFIG, batchSize: 2 },
      findPendingCandidates,
      claimPendingDispatch,
      markDispatchSucceeded: vi.fn(async () => ({
        status: 'DISPATCHED' as const,
        outbox: makeOutboxRecord({ scanId: SCAN_ID_2, state: 'DISPATCHED' }),
      })),
      logger,
    });

    const summary = await dispatcher.pollOnce();
    expect(findPendingCandidates).toHaveBeenCalledWith({
      limit: 2,
      now: expect.any(Date),
    });
    expect(summary.suppressedCount).toBe(1);
    expect(summary.dispatchedCount).toBe(1);
    expect(queue.add).toHaveBeenCalledTimes(1);
    expect(queue.add).toHaveBeenCalledWith(
      'scan',
      { scanId: SCAN_ID_2 },
      expect.objectContaining({ jobId: `scan-${SCAN_ID_2}-1` })
    );
  });

  it('coalesces overlapping pollOnce calls onto a single in-flight execution', async () => {
    let resolveCandidates!: (value: PublicScanDispatchOutboxRecord[]) => void;
    const findPendingCandidates = vi.fn(
      () =>
        new Promise<PublicScanDispatchOutboxRecord[]>((resolve) => {
          resolveCandidates = resolve;
        })
    );

    const dispatcher = createScanOutboxDispatcher({
      queue: makeQueue(),
      config: DEFAULT_CONFIG,
      findPendingCandidates,
      logger: makeLogger(),
    });

    const p1 = dispatcher.pollOnce();
    const p2 = dispatcher.pollOnce();
    expect(dispatcher.getStatus().inFlightPoll).toBe(true);
    expect(findPendingCandidates).toHaveBeenCalledTimes(1);

    resolveCandidates([]);
    const [r1, r2] = await Promise.all([p1, p2]);
    expect(r1).toEqual(r2);
    expect(dispatcher.getStatus().inFlightPoll).toBe(false);
  });

  it('makes start() idempotent and stop() halts polling while awaiting in-flight work', async () => {
    vi.useFakeTimers();
    let resolveAdd!: () => void;
    const queue = makeQueue({
      add: vi.fn(
        () =>
          new Promise<void>((resolve) => {
            resolveAdd = resolve;
          })
      ),
    });
    const markDispatchSucceeded = vi.fn(async () => ({
      status: 'DISPATCHED' as const,
      outbox: makeOutboxRecord({ state: 'DISPATCHED', attempts: 1 }),
    }));
    const claimPendingDispatch = vi.fn(async () => ({
      status: 'CLAIMED' as const,
      outbox: makeOutboxRecord({ attempts: 1 }),
      jobId: `scan-${SCAN_ID_1}-1`,
      claimToken: 'claim_token_stop_0123456789abcdef0123456789abcd',
      scanMaxAttempts: 3,
    }));

    const dispatcher = createScanOutboxDispatcher({
      queue,
      config: DEFAULT_CONFIG,
      findPendingCandidates: vi.fn(async () => [
        makeOutboxRecord({ scanId: SCAN_ID_1 }),
        makeOutboxRecord({ scanId: SCAN_ID_2 }),
      ]),
      claimPendingDispatch,
      markDispatchSucceeded,
      logger: makeLogger(),
    });

    dispatcher.start();
    dispatcher.start(); // idempotent duplicate start
    expect(dispatcher.getStatus().state).toBe('running');

    await vi.advanceTimersByTimeAsync(0);
    expect(claimPendingDispatch).toHaveBeenCalledTimes(1);
    expect(queue.add).toHaveBeenCalledTimes(1);

    // Stop while first item's queue.add is in flight: should wait for first item to finalize, and NOT claim second item
    let stopResolved = false;
    const stopPromise = dispatcher.stop().then(() => {
      stopResolved = true;
    });
    expect(dispatcher.getStatus().state).toBe('stopping');
    expect(stopResolved).toBe(false);

    resolveAdd();
    await stopPromise;

    expect(stopResolved).toBe(true);
    expect(dispatcher.getStatus().state).toBe('stopped');
    expect(markDispatchSucceeded).toHaveBeenCalledTimes(1);
    expect(claimPendingDispatch).toHaveBeenCalledTimes(1);

    // Advancing timers after stop must not trigger additional polls
    await vi.advanceTimersByTimeAsync(10_000);
    expect(claimPendingDispatch).toHaveBeenCalledTimes(1);
  });

  it('redacts boundary-fusion ANSI/invisible secrets and strips controls in sanitizeDispatcherError', async () => {
    vi.useRealTimers();
    const logger = makeLogger();
    const recordDispatchFailure = vi.fn(async () => makeOutboxRecord({ attempts: 2 }));
    const dispatcher = createScanOutboxDispatcher({
      queue: makeQueue({
        add: vi.fn(async () => {
          throw new Error(
            'customlabel\x1b[31mghp_1234567890abcdef\nhdr\x1b[31mBearer secret_tok123\nconn\u200bAccountKey=supersecretkey123'
          );
        }),
      }),
      config: DEFAULT_CONFIG,
      findPendingCandidates: vi.fn(async () => [makeOutboxRecord({ scanId: SCAN_ID_1 })]),
      claimPendingDispatch: vi.fn(async () => ({
        status: 'CLAIMED' as const,
        outbox: makeOutboxRecord({ attempts: 1 }),
        jobId: `scan-${SCAN_ID_1}-1`,
        claimToken: 'claim_token_err_0123456789abcdef0123456789abcdef',
        scanMaxAttempts: 3,
      })),
      recordDispatchFailure,
      logger,
    });

    await dispatcher.pollOnce();

    expect(recordDispatchFailure).toHaveBeenCalledTimes(1);
    const recordedErr = String(
      (recordDispatchFailure as ReturnType<typeof vi.fn>).mock.calls[0]?.[0]?.errorMessage
    );
    const warned = String((logger.warn as ReturnType<typeof vi.fn>).mock.calls[0]?.[0]);
    for (const out of [recordedErr, warned]) {
      expect(out).not.toContain('\n');
      expect(out).not.toContain('\x1b');
      expect(out).not.toContain('\u200b');
      expect(out).not.toContain('1234567890abcdef');
      expect(out).not.toContain('secret_tok123');
      expect(out).not.toContain('supersecretkey123');
    }
  });
});
