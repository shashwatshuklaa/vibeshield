import { afterEach, describe, expect, it, vi } from 'vitest';
import type { PublicScanDispatchOutboxRecord } from '@vibeshield/database';
import {
  createScanReconciler,
  type ScanReconcilerConfig,
  type ScanReconcilerDependencies,
  type ScanReconcilerLogger,
  type ScanReconcilerQueueLike,
} from '../modules/scans/scan-reconciler.js';

const SCAN_ID_1 = '65f100000000000000000001';
const SCAN_ID_2 = '65f100000000000000000002';
const ORG_ID = '65f200000000000000000001';
const PROJECT_ID = '65f300000000000000000001';

const DEFAULT_CONFIG: ScanReconcilerConfig = {
  pollIntervalMs: 10_000,
  batchSize: 10,
  missingJobMinAgeMs: 15_000,
  jitterMaxMs: 0,
};

function makeLogger(): Required<ScanReconcilerLogger> {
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
    attempts: 1,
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

function makeBaseDeps(
  overrides: Partial<ScanReconcilerDependencies> = {}
): ScanReconcilerDependencies {
  return {
    queue: { getJob: vi.fn(async () => null) },
    config: DEFAULT_CONFIG,
    isDatabaseReady: () => true,
    isQueueReady: () => true,
    findExpiredClaimedCandidates: vi.fn(async () => []),
    recoverExpiredClaim: vi.fn(async () => ({ status: 'STALE_OR_CONFLICT' as const })),
    findExpiredMaxAttemptCandidates: vi.fn(async () => []),
    finalizeExpiredMaxAttempt: vi.fn(async () => ({ status: 'NOT_FOUND' as const })),
    findExhaustedCandidates: vi.fn(async () => []),
    failExhaustedScan: vi.fn(async () => ({ status: 'NOT_FOUND' as const })),
    findExpiredLeaseCandidates: vi.fn(async () => []),
    recoverExpiredLease: vi.fn(async () => ({
      status: 'ALREADY_HANDLED' as const,
      scan: null,
      outbox: null,
    })),
    findActivePendingOutboxCandidates: vi.fn(async () => []),
    reconcileActivePendingOutbox: vi.fn(async () => ({ status: 'NOT_FOUND' as const })),
    findDispatchedCandidates: vi.fn(async () => []),
    findAttemptedPendingCandidates: vi.fn(async () => []),
    suppressOutbox: vi.fn(async () => ({ status: 'NOT_FOUND' as const })),
    rearmOutbox: vi.fn(async () => ({ status: 'NOT_FOUND' as const })),
    logger: makeLogger(),
    ...overrides,
  };
}

describe('Scan Reconciler Unit Tests', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('does not start timers on construction and supports idempotent start/stop', async () => {
    vi.useFakeTimers();
    const findExpiredClaimedCandidates = vi.fn(async () => []);
    const reconciler = createScanReconciler(makeBaseDeps({ findExpiredClaimedCandidates }));

    expect(reconciler.getStatus().state).toBe('idle');
    expect(findExpiredClaimedCandidates).not.toHaveBeenCalled();

    reconciler.start();
    reconciler.start();
    expect(reconciler.getStatus().state).toBe('running');

    await vi.advanceTimersByTimeAsync(1);
    expect(findExpiredClaimedCandidates).toHaveBeenCalledTimes(1);

    await reconciler.stop();
    await reconciler.stop();
    expect(reconciler.getStatus().state).toBe('stopped');

    await vi.advanceTimersByTimeAsync(30_000);
    expect(findExpiredClaimedCandidates).toHaveBeenCalledTimes(1);
  });

  it('prevents overlapping sweeps when reconcileOnce is called concurrently', async () => {
    let releaseFirstSweep!: () => void;
    const firstSweepGate = new Promise<void>((resolve) => {
      releaseFirstSweep = resolve;
    });

    const findExpiredClaimedCandidates = vi.fn(async () => {
      await firstSweepGate;
      return [];
    });

    const reconciler = createScanReconciler(makeBaseDeps({ findExpiredClaimedCandidates }));

    const p1 = reconciler.reconcileOnce();
    const p2 = reconciler.reconcileOnce();

    expect(reconciler.getStatus().inFlightSweep).toBe(true);
    releaseFirstSweep();

    const [r1, r2] = await Promise.all([p1, p2]);
    expect(r1).toBe(r2);
    expect(findExpiredClaimedCandidates).toHaveBeenCalledTimes(1);
    expect(reconciler.getStatus().inFlightSweep).toBe(false);
  });

  it('awaits an in-flight reconciliation cycle on stop() and prevents new scheduled ticks', async () => {
    vi.useFakeTimers();
    let releaseSweep!: () => void;
    const sweepGate = new Promise<void>((resolve) => {
      releaseSweep = resolve;
    });

    const findExpiredClaimedCandidates = vi.fn(async () => {
      await sweepGate;
      return [];
    });

    const reconciler = createScanReconciler(makeBaseDeps({ findExpiredClaimedCandidates }));
    reconciler.start();
    await vi.advanceTimersByTimeAsync(0);

    let stopResolved = false;
    const stopPromise = reconciler.stop().then(() => {
      stopResolved = true;
    });

    await Promise.resolve();
    expect(stopResolved).toBe(false);
    expect(reconciler.getStatus().state).toBe('stopping');

    releaseSweep();
    await stopPromise;

    expect(stopResolved).toBe(true);
    expect(reconciler.getStatus().state).toBe('stopped');

    await vi.advanceTimersByTimeAsync(30_000);
    expect(findExpiredClaimedCandidates).toHaveBeenCalledTimes(1);
  });

  it('enforces bounded batch sizes on all candidate queries', async () => {
    const deps = makeBaseDeps({
      config: { pollIntervalMs: 5_000, batchSize: 500, missingJobMinAgeMs: 10_000, jitterMaxMs: 0 },
    });
    const reconciler = createScanReconciler(deps);

    await reconciler.reconcileOnce();

    expect(deps.findExpiredClaimedCandidates).toHaveBeenCalledWith(
      expect.objectContaining({ limit: 100 })
    );
    expect(deps.findExpiredMaxAttemptCandidates).toHaveBeenCalledWith(
      expect.objectContaining({ limit: 100 })
    );
    expect(deps.findExhaustedCandidates).toHaveBeenCalledWith({ limit: 100 });
    expect(deps.findExpiredLeaseCandidates).toHaveBeenCalledWith(
      expect.objectContaining({ limit: 100 })
    );
    expect(deps.findActivePendingOutboxCandidates).toHaveBeenCalledWith(
      expect.objectContaining({ limit: 100 })
    );
    expect(deps.findDispatchedCandidates).toHaveBeenCalledWith(
      expect.objectContaining({ limit: 100 })
    );
  });

  it('skips the entire sweep without burning attempts when database is unavailable', async () => {
    const deps = makeBaseDeps({
      isDatabaseReady: () => false,
    });
    const reconciler = createScanReconciler(deps);

    const summary = await reconciler.reconcileOnce();

    expect(summary.outcome).toBe('skipped_db_unavailable');
    expect(deps.findExpiredClaimedCandidates).not.toHaveBeenCalled();
    expect(deps.findExpiredLeaseCandidates).not.toHaveBeenCalled();
    expect(deps.findDispatchedCandidates).not.toHaveBeenCalled();
  });

  it('skips BullMQ missing-job checks when queue is unavailable while still running MongoDB recovery passes', async () => {
    const expiredClaim = makeOutboxRecord({ scanId: SCAN_ID_1, dispatchGeneration: 1 });
    const deps = makeBaseDeps({
      isQueueReady: () => false,
      findExpiredClaimedCandidates: vi.fn(async () => [expiredClaim]),
      recoverExpiredClaim: vi.fn(async () => ({
        status: 'RECOVERED_CLAIM' as const,
        outbox: expiredClaim,
      })),
    });
    const reconciler = createScanReconciler(deps);

    const summary = await reconciler.reconcileOnce();

    expect(summary.outcome).toBe('completed');
    expect(summary.expiredClaimsRecovered).toBe(1);
    expect(summary.missingJobCheckSkippedQueueUnavailable).toBe(true);
    expect(deps.findDispatchedCandidates).not.toHaveBeenCalled();
  });

  it('recovers expired claims, finalizes exhausted outboxes/scans, recovers expired leases, and reconciles active scans', async () => {
    const expiredClaim = makeOutboxRecord({ scanId: SCAN_ID_1, dispatchGeneration: 1 });
    const maxAttemptOutbox = makeOutboxRecord({
      scanId: SCAN_ID_2,
      dispatchGeneration: 1,
      attempts: 25,
    });
    const exhaustedOutbox = makeOutboxRecord({
      scanId: SCAN_ID_2,
      dispatchGeneration: 1,
      state: 'EXHAUSTED',
      attempts: 25,
      exhaustedAt: new Date('2026-12-03T00:00:00.000Z'),
    });
    const activePendingOutbox = makeOutboxRecord({ scanId: SCAN_ID_1, dispatchGeneration: 2 });

    const deps = makeBaseDeps({
      findExpiredClaimedCandidates: vi.fn(async () => [expiredClaim]),
      recoverExpiredClaim: vi.fn(async () => ({
        status: 'RECOVERED_CLAIM' as const,
        outbox: expiredClaim,
      })),
      findExpiredMaxAttemptCandidates: vi.fn(async () => [maxAttemptOutbox]),
      finalizeExpiredMaxAttempt: vi.fn(async () => ({
        status: 'FINALIZED_EXHAUSTED' as const,
        outbox: exhaustedOutbox,
      })),
      findExhaustedCandidates: vi.fn(async () => [exhaustedOutbox]),
      failExhaustedScan: vi.fn(async () => ({
        status: 'FAILED_EXHAUSTED' as const,
        scan: {} as never,
        outbox: { ...exhaustedOutbox, state: 'SUPPRESSED' },
      })),
      findExpiredLeaseCandidates: vi.fn(async () => [
        {
          scanId: SCAN_ID_1,
          organizationId: ORG_ID,
          projectId: PROJECT_ID,
          status: 'IN_PROGRESS',
          attemptCount: 1,
          maxAttempts: 3,
          cancellationRequestedAt: null,
          leaseWorkerId: 'worker-1',
          leaseExpiresAt: new Date('2026-12-02T23:59:00.000Z'),
        },
      ]),
      recoverExpiredLease: vi.fn(async () => ({
        status: 'REQUEUED_AND_REARMED' as const,
        scan: {} as never,
        outbox: activePendingOutbox,
        jobId: activePendingOutbox.jobId,
      })),
      findActivePendingOutboxCandidates: vi.fn(async () => [activePendingOutbox]),
      reconcileActivePendingOutbox: vi.fn(async () => ({
        status: 'RECONCILED_DISPATCHED' as const,
        scan: {} as never,
        outbox: { ...activePendingOutbox, state: 'DISPATCHED' },
      })),
    });

    const reconciler = createScanReconciler(deps);
    const summary = await reconciler.reconcileOnce();

    expect(summary).toEqual({
      outcome: 'completed',
      expiredClaimsRecovered: 1,
      exhaustedOutboxesFinalized: 1,
      exhaustedScansFinalized: 1,
      expiredLeasesRecovered: 1,
      expiredLeasesTerminated: 0,
      activeOutboxesReconciled: 1,
      missingJobsRearmed: 0,
      missingJobsExhaustedFailed: 0,
      terminalOutboxesSuppressed: 0,
      staleOrConflictCount: 0,
      passErrorCount: 0,
      missingJobCheckSkippedQueueUnavailable: false,
    });
  });

  it('re-arms missing or dead BullMQ jobs while preserving live jobs and suppressing terminal scans', async () => {
    const missingOutbox = makeOutboxRecord({
      scanId: SCAN_ID_1,
      dispatchGeneration: 1,
      state: 'DISPATCHED',
      dispatchedAt: new Date('2026-12-03T00:00:00.000Z'),
    });
    const liveOutbox = makeOutboxRecord({
      scanId: SCAN_ID_2,
      dispatchGeneration: 3,
      state: 'DISPATCHED',
      dispatchedAt: new Date('2026-12-03T00:00:00.000Z'),
    });
    const failedJobOutbox = makeOutboxRecord({
      scanId: '65f100000000000000000003',
      dispatchGeneration: 1,
      state: 'DISPATCHED',
      dispatchedAt: new Date('2026-12-03T00:00:00.000Z'),
    });
    const terminalOutbox = makeOutboxRecord({
      scanId: '65f100000000000000000004',
      dispatchGeneration: 1,
      state: 'DISPATCHED',
      dispatchedAt: new Date('2026-12-03T00:00:00.000Z'),
    });

    const queue: ScanReconcilerQueueLike = {
      getJob: vi.fn(async (jobId: string) => {
        if (jobId === liveOutbox.jobId) {
          return { getState: async () => 'delayed' };
        }
        if (jobId === failedJobOutbox.jobId) {
          return { getState: async () => 'failed' };
        }
        return null;
      }),
    };

    const rearmOrExhaustMissingJob = vi.fn(async ({ scanId }: { scanId: string }) => ({
      status: 'REARMED' as const,
      outbox: makeOutboxRecord({ scanId, dispatchGeneration: 2 }),
      jobId: `scan-${scanId}-2`,
    }));
    const suppressOutbox = vi.fn(async () => ({
      status: 'SUPPRESSED' as const,
      outbox: { ...terminalOutbox, state: 'SUPPRESSED' as const },
    }));

    const deps = makeBaseDeps({
      queue,
      findDispatchedCandidates: vi.fn(async () => [
        {
          outbox: missingOutbox,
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
          outbox: liveOutbox,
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
          outbox: failedJobOutbox,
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
          outbox: terminalOutbox,
          scan: {
            status: 'CANCELLED',
            isActive: false,
            cancellationRequestedAt: new Date('2026-12-03T00:00:00.000Z'),
            hasLease: false,
            attemptCount: 0,
            maxAttempts: 3,
          },
        },
      ]),
      rearmOrExhaustMissingJob,
      suppressOutbox,
    });

    const reconciler = createScanReconciler(deps);
    const summary = await reconciler.reconcileOnce();

    expect(summary.missingJobsRearmed).toBe(2);
    expect(summary.terminalOutboxesSuppressed).toBe(1);
    expect(rearmOrExhaustMissingJob).toHaveBeenCalledTimes(2);
    expect(rearmOrExhaustMissingJob).not.toHaveBeenCalledWith(
      expect.objectContaining({ scanId: liveOutbox.scanId })
    );
    expect(suppressOutbox).toHaveBeenCalledTimes(1);
  });

  it('handles transient database errors without crashing and redacts secrets from logs', async () => {
    const logger = makeLogger();
    const deps = makeBaseDeps({
      logger,
      findExpiredClaimedCandidates: vi.fn(async () => {
        throw new Error(
          'connect failed mongodb://admin:supersecret@mongo.internal:27017/vibeshield rediss://:redispass@redis.internal:6379 ghp_secretToken1234567890'
        );
      }),
    });

    const reconciler = createScanReconciler(deps);
    const summary = await reconciler.reconcileOnce();

    expect(summary.outcome).toBe('error');
    expect(summary.passErrorCount).toBe(1);

    const logged = logger.error.mock.calls.map((c) => String(c[0])).join('\n');
    expect(logged).not.toContain('supersecret');
    expect(logged).not.toContain('redispass');
    expect(logged).not.toContain('ghp_secretToken1234567890');
  });

  it('advances Pass E keyset cursor across sweeps so healthy records never starve newer missing-job records', async () => {
    const t0 = new Date('2026-12-03T00:00:00.000Z');
    const t1 = new Date('2026-12-03T00:01:00.000Z');
    const healthy1 = makeOutboxRecord({
      id: '65f400000000000000000001',
      scanId: SCAN_ID_1,
      state: 'DISPATCHED',
      dispatchedAt: t0,
    });
    const healthy2 = makeOutboxRecord({
      id: '65f400000000000000000002',
      scanId: SCAN_ID_2,
      state: 'DISPATCHED',
      dispatchedAt: t0,
    });
    const missing3 = makeOutboxRecord({
      id: '65f400000000000000000003',
      scanId: '65f100000000000000000003',
      state: 'DISPATCHED',
      dispatchedAt: t1,
    });

    const findDispatchedCandidates = vi.fn(async (input?: { after?: { id: string } | null }) => {
      if (!input?.after) {
        return [
          {
            outbox: healthy1,
            scan: {
              status: 'IN_PROGRESS',
              isActive: true,
              cancellationRequestedAt: null,
              hasLease: true,
              attemptCount: 1,
              maxAttempts: 3,
            },
          },
          {
            outbox: healthy2,
            scan: {
              status: 'IN_PROGRESS',
              isActive: true,
              cancellationRequestedAt: null,
              hasLease: true,
              attemptCount: 1,
              maxAttempts: 3,
            },
          },
        ];
      }
      return [
        {
          outbox: missing3,
          scan: {
            status: 'QUEUED',
            isActive: true,
            cancellationRequestedAt: null,
            hasLease: false,
            attemptCount: 0,
            maxAttempts: 3,
          },
        },
      ];
    });

    const rearmOrExhaustMissingJob = vi.fn(async () => ({
      status: 'REARMED' as const,
      outbox: { ...missing3, dispatchGeneration: 2, state: 'PENDING' as const },
      jobId: `scan-${missing3.scanId}-2`,
    }));

    const reconciler = createScanReconciler(
      makeBaseDeps({
        config: {
          pollIntervalMs: 5_000,
          batchSize: 2,
          missingJobMinAgeMs: 15_000,
          jitterMaxMs: 0,
        },
        queue: { getJob: vi.fn(async () => null) },
        findDispatchedCandidates,
        rearmOrExhaustMissingJob,
      })
    );

    const s1 = await reconciler.reconcileOnce();
    expect(s1.missingJobsRearmed).toBe(0);

    const s2 = await reconciler.reconcileOnce();
    expect(s2.missingJobsRearmed).toBe(1);
    expect(rearmOrExhaustMissingJob).toHaveBeenCalledWith(
      expect.objectContaining({ scanId: missing3.scanId })
    );

    // Cursor wrapped back to null on sweep 2 (< batchSize), so sweep 3 starts from beginning
    await reconciler.reconcileOnce();
    expect(findDispatchedCandidates).toHaveBeenNthCalledWith(
      3,
      expect.not.objectContaining({ after: expect.anything() })
    );
  });

  it('advances Pass D keyset cursor across sweeps and records EXHAUSTED_FAILED when pre-lease recovery budget is exhausted', async () => {
    const logger = makeLogger();
    const pendingOutbox = makeOutboxRecord({ scanId: SCAN_ID_2, dispatchGeneration: 1 });
    let page = 0;

    const findActivePendingOutboxCandidates = vi.fn(
      async (input?: {
        onCursorAdvance?: (next: { leaseExpiresAt: Date; scanId: string } | null) => void;
      }) => {
        page += 1;
        if (page === 1) {
          input?.onCursorAdvance?.({
            leaseExpiresAt: new Date('2026-12-03T01:00:00.000Z'),
            scanId: SCAN_ID_1,
          });
          return [];
        }
        input?.onCursorAdvance?.(null);
        return [pendingOutbox];
      }
    );

    const reconcileActivePendingOutbox = vi.fn(async () => ({
      status: 'RECONCILED_DISPATCHED' as const,
      scan: {} as never,
      outbox: { ...pendingOutbox, state: 'DISPATCHED' as const },
    }));

    const exhaustedDispatched = makeOutboxRecord({
      scanId: SCAN_ID_1,
      dispatchGeneration: 6,
      state: 'DISPATCHED',
      dispatchedAt: new Date('2026-12-03T00:00:00.000Z'),
    });

    const rearmOrExhaustMissingJob = vi.fn(async () => ({
      status: 'EXHAUSTED_FAILED' as const,
      scan: {} as never,
      outbox: { ...exhaustedDispatched, state: 'SUPPRESSED' as const },
    }));

    const reconciler = createScanReconciler(
      makeBaseDeps({
        logger,
        config: {
          pollIntervalMs: 5_000,
          batchSize: 2,
          missingJobMinAgeMs: 15_000,
          maxMissingJobRecoveryAttempts: 5,
          jitterMaxMs: 0,
        },
        findActivePendingOutboxCandidates,
        reconcileActivePendingOutbox,
        findDispatchedCandidates: vi.fn(async () => [
          {
            outbox: exhaustedDispatched,
            scan: {
              status: 'QUEUED',
              isActive: true,
              cancellationRequestedAt: null,
              hasLease: false,
              attemptCount: 0,
              maxAttempts: 3,
            },
          },
        ]),
        rearmOrExhaustMissingJob,
      })
    );

    const s1 = await reconciler.reconcileOnce();
    expect(s1.activeOutboxesReconciled).toBe(0);
    expect(s1.missingJobsExhaustedFailed).toBe(1);
    expect(logger.error).toHaveBeenCalledWith(
      expect.stringContaining('exhausting pre-lease missing/dead job recovery budget')
    );

    const s2 = await reconciler.reconcileOnce();
    expect(s2.activeOutboxesReconciled).toBe(1);
  });

  it('REC-005: awaits an in-flight manual reconcileOnce() when stop() is called from idle state and handles start/stop races', async () => {
    vi.useFakeTimers();
    let releaseSweep!: () => void;
    const sweepGate = new Promise<void>((resolve) => {
      releaseSweep = resolve;
    });

    const reconciler = createScanReconciler(
      makeBaseDeps({
        findExpiredClaimedCandidates: vi.fn(async () => {
          await sweepGate;
          return [];
        }),
      })
    );

    const manualSweep = reconciler.reconcileOnce();
    expect(reconciler.getStatus().state).toBe('idle');
    expect(reconciler.getStatus().inFlightSweep).toBe(true);

    let stop1Resolved = false;
    let stop2Resolved = false;
    const stop1 = reconciler.stop().then(() => {
      stop1Resolved = true;
    });
    const stop2 = reconciler.stop().then(() => {
      stop2Resolved = true;
    });

    // start() while stopping must not schedule timers
    reconciler.start();
    await Promise.resolve();
    expect(stop1Resolved).toBe(false);
    expect(stop2Resolved).toBe(false);
    expect(reconciler.getStatus().state).toBe('stopping');

    releaseSweep();
    await Promise.all([manualSweep, stop1, stop2]);

    expect(stop1Resolved).toBe(true);
    expect(stop2Resolved).toBe(true);
    expect(reconciler.getStatus().state).toBe('stopped');

    await vi.advanceTimersByTimeAsync(30_000);
    expect(reconciler.getStatus().inFlightSweep).toBe(false);
  });

  it('REC-004 & REC-006: handles Redis outage/recovery, reconciles EXHAUSTED outbox for active leased scan, and recovers dead PENDING outbox', async () => {
    let queueReady = false;
    const exhaustedOutbox = makeOutboxRecord({
      scanId: SCAN_ID_1,
      state: 'EXHAUSTED',
      attempts: 25,
    });
    const pendingDeadOutbox = makeOutboxRecord({
      scanId: SCAN_ID_2,
      state: 'PENDING',
      attempts: 2,
    });
    const pendingNotEnqueuedOutbox = makeOutboxRecord({
      scanId: '65f100000000000000000003',
      state: 'PENDING',
      attempts: 1,
    });

    const reconcileActivePendingOutbox = vi.fn(async () => ({
      status: 'RECONCILED_DISPATCHED' as const,
      scan: {} as never,
      outbox: { ...exhaustedOutbox, state: 'DISPATCHED' as const },
    }));
    const rearmOrExhaustMissingJob = vi.fn(async ({ scanId }: { scanId: string }) => ({
      status: 'REARMED' as const,
      outbox: { ...pendingDeadOutbox, scanId, dispatchGeneration: 2 },
      jobId: `scan-${scanId}-2`,
    }));

    const reconciler = createScanReconciler(
      makeBaseDeps({
        isQueueReady: () => queueReady,
        queue: {
          getJob: vi.fn(async (jobId: string) => {
            if (jobId === pendingDeadOutbox.jobId) {
              return { getState: async () => 'completed' };
            }
            return null;
          }),
        },
        findExhaustedCandidates: vi.fn(async () => [exhaustedOutbox]),
        failExhaustedScan: vi.fn(async () => ({
          status: 'NOT_ELIGIBLE' as const,
          scan: {
            id: SCAN_ID_1,
            status: 'IN_PROGRESS',
            isActive: true,
            lease: {
              workerId: 'w1',
              acquiredAt: new Date(),
              heartbeatAt: new Date(),
              expiresAt: new Date(Date.now() + 60_000),
            },
          } as never,
          outbox: exhaustedOutbox,
        })),
        reconcileActivePendingOutbox,
        findAttemptedPendingCandidates: vi.fn(async () => [
          {
            outbox: pendingDeadOutbox,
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
            outbox: pendingNotEnqueuedOutbox,
            scan: {
              status: 'QUEUED',
              isActive: true,
              cancellationRequestedAt: null,
              hasLease: false,
              attemptCount: 0,
              maxAttempts: 3,
            },
          },
        ]),
        rearmOrExhaustMissingJob,
      })
    );

    // Sweep 1 (Redis down): MongoDB Pass B still reconciles active EXHAUSTED outbox; Pass E skipped
    const s1 = await reconciler.reconcileOnce();
    expect(s1.activeOutboxesReconciled).toBe(1);
    expect(s1.missingJobCheckSkippedQueueUnavailable).toBe(true);
    expect(rearmOrExhaustMissingJob).not.toHaveBeenCalled();

    // Sweep 2 (Redis recovered): Pass E re-arms dead 'completed' PENDING job, ignores missing null PENDING job
    queueReady = true;
    const s2 = await reconciler.reconcileOnce();
    expect(s2.missingJobCheckSkippedQueueUnavailable).toBe(false);
    expect(s2.missingJobsRearmed).toBe(1);
    expect(rearmOrExhaustMissingJob).toHaveBeenCalledTimes(1);
    expect(rearmOrExhaustMissingJob).toHaveBeenCalledWith(
      expect.objectContaining({ scanId: SCAN_ID_2, allowPendingWithAttempts: true })
    );
  });

  it('redacts boundary-fusion ANSI/invisible secrets and strips controls in sanitizeReconcilerError', async () => {
    vi.useRealTimers();
    const logger = makeLogger();
    const reconciler = createScanReconciler(
      makeBaseDeps({
        isQueueReady: () => false,
        findExpiredLeaseCandidates: vi.fn(async () => {
          throw new Error(
            'customlabel\x1b[31mghp_1234567890abcdef\nhdr\x1b[31mBearer secret_tok123\nconn\u200bAccountKey=supersecretkey123'
          );
        }),
        logger,
      })
    );

    await reconciler.reconcileOnce();

    expect(logger.error).toHaveBeenCalledTimes(1);
    const logged = String((logger.error as ReturnType<typeof vi.fn>).mock.calls[0]?.[0]);
    expect(logged).not.toContain('\n');
    expect(logged).not.toContain('\x1b');
    expect(logged).not.toContain('\u200b');
    expect(logged).not.toContain('1234567890abcdef');
    expect(logged).not.toContain('secret_tok123');
    expect(logged).not.toContain('supersecretkey123');
  });
});
