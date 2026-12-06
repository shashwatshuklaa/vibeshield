import {
  claimPendingScanDispatch,
  findPendingScanDispatchOutboxCandidates,
  formatSafeError,
  markScanDispatchSucceeded,
  recordScanDispatchFailure,
  redactGitHubSecrets,
  stripAnsiAndUnsafeControls,
} from '@vibeshield/database';
import {
  buildScanDispatchJobOptions,
  formatSafeRedisError,
  validateScanQueueJobPayload,
  type ScanDispatchJobOptions,
  type ScanQueueJobPayload,
} from '@vibeshield/queue';

export interface ScanDispatcherLogger {
  info?: (message: string) => void;
  warn?: (message: string) => void;
  error?: (message: string) => void;
}

export interface ScanDispatcherQueueJobLike {
  getState(): Promise<string>;
}

export interface ScanDispatcherQueueLike {
  add(name: 'scan', data: ScanQueueJobPayload, opts?: ScanDispatchJobOptions): Promise<unknown>;
  getJob?(jobId: string): Promise<ScanDispatcherQueueJobLike | null | undefined>;
}

export interface ScanOutboxDispatcherConfig {
  pollIntervalMs: number;
  batchSize: number;
  claimWindowMs: number;
  retryBaseDelayMs: number;
  retryMaxDelayMs: number;
  backoffDelayMs: number;
  jitterMaxMs?: number;
}

export interface ScanOutboxDispatcherDependencies {
  queue: ScanDispatcherQueueLike;
  config: ScanOutboxDispatcherConfig;
  isDatabaseReady?: () => boolean;
  isQueueReady?: () => boolean;
  findPendingCandidates?: typeof findPendingScanDispatchOutboxCandidates;
  claimPendingDispatch?: typeof claimPendingScanDispatch;
  markDispatchSucceeded?: typeof markScanDispatchSucceeded;
  recordDispatchFailure?: typeof recordScanDispatchFailure;
  now?: () => Date;
  random?: () => number;
  logger?: ScanDispatcherLogger;
}

export type ScanOutboxDispatcherState = 'idle' | 'running' | 'stopping' | 'stopped';

export interface ScanOutboxPollSummary {
  outcome:
    | 'completed'
    | 'skipped_db_unavailable'
    | 'skipped_queue_unavailable'
    | 'skipped_stopped'
    | 'error';
  candidatesFound: number;
  claimedCount: number;
  dispatchedCount: number;
  suppressedCount: number;
  exhaustedCount: number;
  retriedCount: number;
  staleCount: number;
}

export interface ScanOutboxDispatcherStatus {
  state: ScanOutboxDispatcherState;
  inFlightPoll: boolean;
  stopRequested: boolean;
  lastPollAt: Date | null;
}

export interface ScanOutboxDispatcher {
  start(): void;
  stop(): Promise<void>;
  pollOnce(): Promise<ScanOutboxPollSummary>;
  getStatus(): ScanOutboxDispatcherStatus;
}

const DEFAULT_POLL_JITTER_MS = 250;
const LIVE_DUPLICATE_JOB_STATES = new Set([
  'waiting',
  'active',
  'delayed',
  'prioritized',
  'waiting-children',
  'paused',
]);

const DEFAULT_LOGGER: Required<ScanDispatcherLogger> = {
  info: (message: string) => console.log(message),
  warn: (message: string) => console.warn(message),
  error: (message: string) => console.error(message),
};

function sanitizeDispatcherError(error: unknown): string {
  const raw = error instanceof Error ? error.message : typeof error === 'string' ? error : '';
  const cleanInput = raw ? stripAnsiAndUnsafeControls(raw, { allowNewlinesAndTabs: false }) : error;
  return stripAnsiAndUnsafeControls(
    redactGitHubSecrets(formatSafeRedisError(formatSafeError(cleanInput))),
    { allowNewlinesAndTabs: false }
  );
}

/**
 * Computes bounded exponential backoff with up to 20% positive jitter for failed enqueue attempts.
 */
export function computeOutboxRetryDelayMs(
  attempts: number,
  retryBaseDelayMs: number,
  retryMaxDelayMs: number,
  randomFn: () => number = Math.random
): number {
  const safeBase = Math.min(Math.max(Math.trunc(retryBaseDelayMs), 100), 300_000);
  const safeMax = Math.min(Math.max(Math.trunc(retryMaxDelayMs), safeBase), 3_600_000);
  const exponent = Math.min(Math.max(Math.trunc(attempts) - 1, 0), 10);
  const exponentialDelay = Math.min(safeBase * 2 ** exponent, safeMax);
  const jitterRange = Math.floor(exponentialDelay * 0.2);
  const clampedRandom = Math.min(Math.max(randomFn(), 0), 0.999999);
  const jitter = Math.floor(clampedRandom * (jitterRange + 1));
  return Math.min(exponentialDelay + jitter, safeMax);
}

/**
 * Creates a single-flight, bounded polling dispatcher for MongoDB `ScanDispatchOutbox` records.
 * Does not start background timers on instantiation; call `start()` explicitly.
 */
export function createScanOutboxDispatcher(
  dependencies: ScanOutboxDispatcherDependencies
): ScanOutboxDispatcher {
  const {
    queue,
    config,
    isDatabaseReady = () => true,
    isQueueReady = () => true,
    findPendingCandidates = findPendingScanDispatchOutboxCandidates,
    claimPendingDispatch = claimPendingScanDispatch,
    markDispatchSucceeded = markScanDispatchSucceeded,
    recordDispatchFailure = recordScanDispatchFailure,
    now = () => new Date(),
    random = Math.random,
    logger = DEFAULT_LOGGER,
  } = dependencies;

  const batchSize = Math.min(Math.max(Math.trunc(config.batchSize), 1), 100);
  const pollIntervalMs = Math.min(Math.max(Math.trunc(config.pollIntervalMs), 100), 60_000);
  const claimWindowMs = Math.min(Math.max(Math.trunc(config.claimWindowMs), 1_000), 300_000);
  const jitterMaxMs = Math.min(
    Math.max(Math.trunc(config.jitterMaxMs ?? DEFAULT_POLL_JITTER_MS), 0),
    1_000
  );

  let state: ScanOutboxDispatcherState = 'idle';
  let stopRequested = false;
  let pollTimer: ReturnType<typeof setTimeout> | null = null;
  let inFlightPollPromise: Promise<ScanOutboxPollSummary> | null = null;
  let stopPromise: Promise<void> | null = null;
  let lastPollAt: Date | null = null;
  let lastSkippedReason: 'db' | 'queue' | null = null;

  function clearScheduledTimer(): void {
    if (pollTimer !== null) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
  }

  function nextPollDelayMs(): number {
    if (jitterMaxMs <= 0) {
      return pollIntervalMs;
    }
    const clampedRandom = Math.min(Math.max(random(), 0), 0.999999);
    return pollIntervalMs + Math.floor(clampedRandom * (jitterMaxMs + 1));
  }

  function scheduleNextTick(delayMs: number): void {
    clearScheduledTimer();
    if (stopRequested || state !== 'running') {
      return;
    }
    pollTimer = setTimeout(() => {
      pollTimer = null;
      if (stopRequested || state !== 'running') {
        return;
      }
      void pollOnce().finally(() => {
        if (!stopRequested && state === 'running') {
          scheduleNextTick(nextPollDelayMs());
        }
      });
    }, delayMs);

    if (typeof pollTimer.unref === 'function') {
      pollTimer.unref();
    }
  }

  async function enqueueClaimedDispatch(input: {
    scanId: string;
    organizationId: string;
    projectId: string;
    dispatchGeneration: number;
    attempts: number;
    jobId: string;
    claimToken: string;
    scanMaxAttempts: number;
  }): Promise<'dispatched' | 'stale' | 'retried' | 'exhausted'> {
    const { scanId, organizationId, projectId, dispatchGeneration, attempts, jobId, claimToken } =
      input;

    try {
      const payload = validateScanQueueJobPayload({ scanId });
      const jobOptions = buildScanDispatchJobOptions({
        scanId,
        dispatchGeneration,
        maxAttempts: input.scanMaxAttempts,
        backoffDelayMs: config.backoffDelayMs,
      });

      // On re-claims within the same generation (post-enqueue crash), inspect any pre-existing
      // deterministic BullMQ job so dead failed/completed jobs are never treated as live enqueues.
      let alreadyLiveInQueue = false;
      if (attempts > 1 && typeof queue.getJob === 'function') {
        const existingJob = await queue.getJob(jobOptions.jobId);
        if (existingJob) {
          const existingState = await existingJob.getState();
          if (LIVE_DUPLICATE_JOB_STATES.has(existingState)) {
            alreadyLiveInQueue = true;
          } else {
            throw new Error(
              `Deterministic BullMQ job ${jobOptions.jobId} already exists in ${existingState} state`
            );
          }
        }
      }

      if (!alreadyLiveInQueue) {
        await queue.add('scan', payload, jobOptions);
      }
    } catch (enqueueError) {
      const safeError = sanitizeDispatcherError(enqueueError);
      const retryDelayMs = computeOutboxRetryDelayMs(
        attempts,
        config.retryBaseDelayMs,
        config.retryMaxDelayMs,
        random
      );

      try {
        const failureResult = await recordDispatchFailure({
          scanId,
          dispatchGeneration,
          claimToken,
          errorMessage: safeError,
          retryDelayMs,
          now: now(),
        });

        if (failureResult.status === 'EXHAUSTED') {
          logger.error?.(
            `[VibeShield OutboxDispatcher] Dispatch exhausted after ${attempts} attempts (scanId=${scanId}, organizationId=${organizationId}, projectId=${projectId}, generation=${dispatchGeneration}, jobId=${jobId}): ${safeError}`
          );
          return 'exhausted';
        }
        if (failureResult.status === 'SCHEDULED_RETRY') {
          logger.warn?.(
            `[VibeShield OutboxDispatcher] Enqueue failed; scheduled retry in ${retryDelayMs}ms (scanId=${scanId}, organizationId=${organizationId}, projectId=${projectId}, generation=${dispatchGeneration}, attempts=${attempts}, jobId=${jobId}): ${safeError}`
          );
          return 'retried';
        }
        logger.warn?.(
          `[VibeShield OutboxDispatcher] Ignored stale failure finalization (${failureResult.status}) for scanId=${scanId}, generation=${dispatchGeneration}, jobId=${jobId}`
        );
        return 'stale';
      } catch (recordError) {
        logger.error?.(
          `[VibeShield OutboxDispatcher] Failed to persist outbox failure for scanId=${scanId}, generation=${dispatchGeneration}: ${sanitizeDispatcherError(recordError)}`
        );
        return 'retried';
      }
    }

    try {
      const finalized = await markDispatchSucceeded({
        scanId,
        dispatchGeneration,
        claimToken,
        now: now(),
      });

      if (finalized.status === 'DISPATCHED') {
        logger.info?.(
          `[VibeShield OutboxDispatcher] Dispatched scan job (scanId=${scanId}, organizationId=${organizationId}, projectId=${projectId}, generation=${dispatchGeneration}, attempts=${attempts}, jobId=${jobId})`
        );
        return 'dispatched';
      }

      logger.warn?.(
        `[VibeShield OutboxDispatcher] Stale dispatch finalization rejected (${finalized.status}) after enqueue (scanId=${scanId}, generation=${dispatchGeneration}, jobId=${jobId})`
      );
      return 'stale';
    } catch (finalizeError) {
      logger.error?.(
        `[VibeShield OutboxDispatcher] Failed to mark outbox DISPATCHED for scanId=${scanId}, generation=${dispatchGeneration}, jobId=${jobId}: ${sanitizeDispatcherError(finalizeError)}`
      );
      return 'stale';
    }
  }

  async function executePollOnce(): Promise<ScanOutboxPollSummary> {
    const summary: ScanOutboxPollSummary = {
      outcome: 'completed',
      candidatesFound: 0,
      claimedCount: 0,
      dispatchedCount: 0,
      suppressedCount: 0,
      exhaustedCount: 0,
      retriedCount: 0,
      staleCount: 0,
    };

    if (stopRequested) {
      summary.outcome = 'skipped_stopped';
      return summary;
    }

    if (!isDatabaseReady()) {
      if (lastSkippedReason !== 'db') {
        logger.warn?.(
          '[VibeShield OutboxDispatcher] Skipping outbox poll while MongoDB connection is unavailable.'
        );
        lastSkippedReason = 'db';
      }
      summary.outcome = 'skipped_db_unavailable';
      return summary;
    }

    if (!isQueueReady()) {
      if (lastSkippedReason !== 'queue') {
        logger.warn?.(
          '[VibeShield OutboxDispatcher] Skipping outbox poll while Redis queue connection is unavailable.'
        );
        lastSkippedReason = 'queue';
      }
      summary.outcome = 'skipped_queue_unavailable';
      return summary;
    }

    lastSkippedReason = null;
    lastPollAt = now();

    let candidates;
    try {
      candidates = await findPendingCandidates({
        limit: batchSize,
        now: lastPollAt,
      });
    } catch (queryError) {
      logger.error?.(
        `[VibeShield OutboxDispatcher] Failed to query pending outbox candidates: ${sanitizeDispatcherError(queryError)}`
      );
      summary.outcome = 'error';
      return summary;
    }

    summary.candidatesFound = candidates.length;

    for (const candidate of candidates) {
      if (stopRequested) {
        break;
      }

      let claim;
      try {
        claim = await claimPendingDispatch({
          scanId: candidate.scanId,
          dispatchGeneration: candidate.dispatchGeneration,
          claimWindowMs,
          now: now(),
        });
      } catch (claimError) {
        logger.error?.(
          `[VibeShield OutboxDispatcher] Failed to claim outbox candidate (scanId=${candidate.scanId}, generation=${candidate.dispatchGeneration}): ${sanitizeDispatcherError(claimError)}`
        );
        continue;
      }

      if (claim.status === 'SUPPRESSED') {
        summary.suppressedCount += 1;
        logger.info?.(
          `[VibeShield OutboxDispatcher] Auto-suppressed outbox during claim (scanId=${candidate.scanId}, generation=${candidate.dispatchGeneration})`
        );
        continue;
      }
      if (claim.status === 'EXHAUSTED') {
        summary.exhaustedCount += 1;
        logger.warn?.(
          `[VibeShield OutboxDispatcher] Outbox reached EXHAUSTED during claim (scanId=${candidate.scanId}, generation=${candidate.dispatchGeneration})`
        );
        continue;
      }
      if (claim.status === 'STALE_OR_CONFLICT' || claim.status === 'NOT_FOUND') {
        summary.staleCount += 1;
        continue;
      }

      summary.claimedCount += 1;
      const outcome = await enqueueClaimedDispatch({
        scanId: claim.outbox.scanId,
        organizationId: claim.outbox.organizationId,
        projectId: claim.outbox.projectId,
        dispatchGeneration: claim.outbox.dispatchGeneration,
        attempts: claim.outbox.attempts,
        jobId: claim.jobId,
        claimToken: claim.claimToken,
        scanMaxAttempts: claim.scanMaxAttempts,
      });

      if (outcome === 'dispatched') {
        summary.dispatchedCount += 1;
      } else if (outcome === 'retried') {
        summary.retriedCount += 1;
      } else if (outcome === 'exhausted') {
        summary.exhaustedCount += 1;
      } else {
        summary.staleCount += 1;
      }
    }

    return summary;
  }

  async function pollOnce(): Promise<ScanOutboxPollSummary> {
    if (inFlightPollPromise) {
      return await inFlightPollPromise;
    }

    const currentPoll = executePollOnce().finally(() => {
      if (inFlightPollPromise === currentPoll) {
        inFlightPollPromise = null;
      }
    });
    inFlightPollPromise = currentPoll;
    return await currentPoll;
  }

  function start(): void {
    if (state === 'running' || state === 'stopping') {
      return;
    }
    stopRequested = false;
    stopPromise = null;
    state = 'running';
    scheduleNextTick(0);
  }

  async function stop(): Promise<void> {
    if (state === 'idle' || state === 'stopped') {
      state = 'stopped';
      return;
    }
    if (stopPromise) {
      return await stopPromise;
    }

    stopRequested = true;
    state = 'stopping';
    clearScheduledTimer();

    stopPromise = (async () => {
      if (inFlightPollPromise) {
        await inFlightPollPromise.catch(() => undefined);
      }
      state = 'stopped';
    })();

    return await stopPromise;
  }

  function getStatus(): ScanOutboxDispatcherStatus {
    return {
      state,
      inFlightPoll: inFlightPollPromise !== null,
      stopRequested,
      lastPollAt,
    };
  }

  return {
    start,
    stop,
    pollOnce,
    getStatus,
  };
}
