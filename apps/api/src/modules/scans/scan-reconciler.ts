import {
  failQueuedScanOnDispatchExhausted,
  finalizeExpiredMaxAttemptOutboxCandidate,
  findActiveLeasedScansWithPendingOutboxCandidates,
  findAttemptedPendingOutboxWithScanStatusCandidates,
  findDispatchedScanOutboxWithScanStatusCandidates,
  findExhaustedScanDispatchOutboxCandidates,
  findExpiredActiveScanLeaseCandidates,
  findExpiredClaimedScanDispatchOutboxCandidates,
  findExpiredMaxAttemptPendingOutboxCandidates,
  formatSafeError,
  MAX_MISSING_JOB_RECOVERY_ATTEMPTS,
  rearmOrExhaustMissingJobOutbox,
  rearmScanDispatchOutbox,
  reconcileActiveScanWithPendingOutbox,
  recoverExpiredPendingOutboxClaim,
  recoverExpiredScanLeaseAndOutbox,
  redactGitHubSecrets,
  stripAnsiAndUnsafeControls,
  suppressScanDispatchOutbox,
  type ActiveLeasedScanCursor,
  type DispatchedOutboxCursor,
} from '@vibeshield/database';
import { formatSafeRedisError } from '@vibeshield/queue';
import {
  isTerminalScanLifecycleStatus,
  ScanLifecycleStatusValue,
  type ScanLifecycleStatus,
} from '@vibeshield/types';
import type { ScanDispatcherLogger, ScanDispatcherQueueLike } from './scan-outbox-dispatcher.js';

export type ScanReconcilerLogger = ScanDispatcherLogger;

export type ScanReconcilerQueueLike = Pick<ScanDispatcherQueueLike, 'getJob'>;

export interface ScanReconcilerConfig {
  pollIntervalMs: number;
  batchSize: number;
  missingJobMinAgeMs: number;
  maxMissingJobRecoveryAttempts?: number;
  jitterMaxMs?: number;
}

export interface ScanReconcilerDependencies {
  queue?: ScanReconcilerQueueLike | null;
  config: ScanReconcilerConfig;
  isDatabaseReady?: () => boolean;
  isQueueReady?: () => boolean;
  findExpiredClaimedCandidates?: typeof findExpiredClaimedScanDispatchOutboxCandidates;
  recoverExpiredClaim?: typeof recoverExpiredPendingOutboxClaim;
  findExpiredMaxAttemptCandidates?: typeof findExpiredMaxAttemptPendingOutboxCandidates;
  finalizeExpiredMaxAttempt?: typeof finalizeExpiredMaxAttemptOutboxCandidate;
  findExhaustedCandidates?: typeof findExhaustedScanDispatchOutboxCandidates;
  failExhaustedScan?: typeof failQueuedScanOnDispatchExhausted;
  findExpiredLeaseCandidates?: typeof findExpiredActiveScanLeaseCandidates;
  recoverExpiredLease?: typeof recoverExpiredScanLeaseAndOutbox;
  findActivePendingOutboxCandidates?: typeof findActiveLeasedScansWithPendingOutboxCandidates;
  reconcileActivePendingOutbox?: typeof reconcileActiveScanWithPendingOutbox;
  findDispatchedCandidates?: typeof findDispatchedScanOutboxWithScanStatusCandidates;
  findAttemptedPendingCandidates?: typeof findAttemptedPendingOutboxWithScanStatusCandidates;
  suppressOutbox?: typeof suppressScanDispatchOutbox;
  rearmOutbox?: typeof rearmScanDispatchOutbox;
  rearmOrExhaustMissingJob?: typeof rearmOrExhaustMissingJobOutbox;
  now?: () => Date;
  random?: () => number;
  logger?: ScanReconcilerLogger;
}

export type ScanReconcilerState = 'idle' | 'running' | 'stopping' | 'stopped';

export interface ScanReconcileSummary {
  outcome: 'completed' | 'skipped_db_unavailable' | 'skipped_stopped' | 'error';
  expiredClaimsRecovered: number;
  exhaustedOutboxesFinalized: number;
  exhaustedScansFinalized: number;
  expiredLeasesRecovered: number;
  expiredLeasesTerminated: number;
  activeOutboxesReconciled: number;
  missingJobsRearmed: number;
  missingJobsExhaustedFailed: number;
  terminalOutboxesSuppressed: number;
  staleOrConflictCount: number;
  passErrorCount: number;
  missingJobCheckSkippedQueueUnavailable: boolean;
}

export interface ScanReconcilerStatus {
  state: ScanReconcilerState;
  inFlightSweep: boolean;
  stopRequested: boolean;
  lastSweepAt: Date | null;
}

export interface ScanReconciler {
  start(): void;
  stop(): Promise<void>;
  reconcileOnce(): Promise<ScanReconcileSummary>;
  getStatus(): ScanReconcilerStatus;
}

const DEFAULT_RECONCILER_JITTER_MS = 500;
const LIVE_BULLMQ_JOB_STATES = new Set([
  'waiting',
  'active',
  'delayed',
  'prioritized',
  'waiting-children',
  'paused',
]);

const DEFAULT_LOGGER: Required<ScanReconcilerLogger> = {
  info: (message: string) => console.log(message),
  warn: (message: string) => console.warn(message),
  error: (message: string) => console.error(message),
};

function sanitizeReconcilerError(error: unknown): string {
  const raw = error instanceof Error ? error.message : typeof error === 'string' ? error : '';
  const cleanInput = raw ? stripAnsiAndUnsafeControls(raw, { allowNewlinesAndTabs: false }) : error;
  return stripAnsiAndUnsafeControls(
    redactGitHubSecrets(formatSafeRedisError(formatSafeError(cleanInput))),
    { allowNewlinesAndTabs: false }
  );
}

/**
 * Creates a single-flight, bounded periodic recovery and reconciliation sweeper for VibeShield's
 * scan dispatch lifecycle. Does not start timers on instantiation; call `start()` explicitly.
 */
export function createScanReconciler(dependencies: ScanReconcilerDependencies): ScanReconciler {
  const {
    queue = null,
    config,
    isDatabaseReady = () => true,
    isQueueReady = () => true,
    findExpiredClaimedCandidates = findExpiredClaimedScanDispatchOutboxCandidates,
    recoverExpiredClaim = recoverExpiredPendingOutboxClaim,
    findExpiredMaxAttemptCandidates = findExpiredMaxAttemptPendingOutboxCandidates,
    finalizeExpiredMaxAttempt = finalizeExpiredMaxAttemptOutboxCandidate,
    findExhaustedCandidates = findExhaustedScanDispatchOutboxCandidates,
    failExhaustedScan = failQueuedScanOnDispatchExhausted,
    findExpiredLeaseCandidates = findExpiredActiveScanLeaseCandidates,
    recoverExpiredLease = recoverExpiredScanLeaseAndOutbox,
    findActivePendingOutboxCandidates = findActiveLeasedScansWithPendingOutboxCandidates,
    reconcileActivePendingOutbox = reconcileActiveScanWithPendingOutbox,
    findDispatchedCandidates = findDispatchedScanOutboxWithScanStatusCandidates,
    findAttemptedPendingCandidates = findAttemptedPendingOutboxWithScanStatusCandidates,
    suppressOutbox = suppressScanDispatchOutbox,
    rearmOutbox,
    rearmOrExhaustMissingJob: rearmOrExhaustMissingJobOverride,
    now = () => new Date(),
    random = Math.random,
    logger = DEFAULT_LOGGER,
  } = dependencies;

  const batchSize = Math.min(Math.max(Math.trunc(config.batchSize), 1), 100);
  const pollIntervalMs = Math.min(Math.max(Math.trunc(config.pollIntervalMs), 1_000), 300_000);
  const missingJobMinAgeMs = Math.min(
    Math.max(Math.trunc(config.missingJobMinAgeMs), 1_000),
    600_000
  );
  const maxMissingJobRecoveryAttempts = Math.min(
    Math.max(
      Math.trunc(config.maxMissingJobRecoveryAttempts ?? MAX_MISSING_JOB_RECOVERY_ATTEMPTS),
      1
    ),
    25
  );
  const jitterMaxMs = Math.min(
    Math.max(Math.trunc(config.jitterMaxMs ?? DEFAULT_RECONCILER_JITTER_MS), 0),
    5_000
  );

  const resolvedRearmOrExhaustMissingJob: typeof rearmOrExhaustMissingJobOutbox =
    rearmOrExhaustMissingJobOverride ??
    (rearmOutbox
      ? async (input) =>
          await rearmOutbox({
            scanId: input.scanId,
            expectedGeneration: input.expectedGeneration,
            ...(input.now !== undefined ? { now: input.now } : {}),
          })
      : rearmOrExhaustMissingJobOutbox);

  let state: ScanReconcilerState = 'idle';
  let stopRequested = false;
  let pollTimer: ReturnType<typeof setTimeout> | null = null;
  let inFlightSweepPromise: Promise<ScanReconcileSummary> | null = null;
  let stopPromise: Promise<void> | null = null;
  let lastSweepAt: Date | null = null;
  let lastSkippedDbLogged = false;
  let lastSkippedQueueLogged = false;
  let activePendingCursor: ActiveLeasedScanCursor | null = null;
  let missingJobsCursor: DispatchedOutboxCursor | null = null;
  let pendingDeadJobsAfterId: string | null = null;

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
      void reconcileOnce().finally(() => {
        if (!stopRequested && state === 'running') {
          scheduleNextTick(nextPollDelayMs());
        }
      });
    }, delayMs);

    if (typeof pollTimer.unref === 'function') {
      pollTimer.unref();
    }
  }

  async function runExpiredClaimsPass(
    summary: ScanReconcileSummary,
    sweepTime: Date
  ): Promise<void> {
    const candidates = await findExpiredClaimedCandidates({ limit: batchSize, now: sweepTime });
    for (const candidate of candidates) {
      if (stopRequested) {
        break;
      }
      try {
        const result = await recoverExpiredClaim({
          scanId: candidate.scanId,
          dispatchGeneration: candidate.dispatchGeneration,
          now: now(),
        });
        if (result.status === 'RECOVERED_CLAIM') {
          summary.expiredClaimsRecovered += 1;
          logger.info?.(
            `[VibeShield Reconciler] Recovered expired outbox claim (scanId=${candidate.scanId}, organizationId=${candidate.organizationId}, projectId=${candidate.projectId}, generation=${candidate.dispatchGeneration})`
          );
        } else if (result.status === 'RECONCILED_DISPATCHED') {
          summary.activeOutboxesReconciled += 1;
        } else if (result.status === 'SUPPRESSED') {
          summary.terminalOutboxesSuppressed += 1;
        } else if (result.status === 'STALE_OR_CONFLICT') {
          summary.staleOrConflictCount += 1;
        }
      } catch (error) {
        summary.passErrorCount += 1;
        logger.error?.(
          `[VibeShield Reconciler] Failed expired claim recovery (scanId=${candidate.scanId}, generation=${candidate.dispatchGeneration}): ${sanitizeReconcilerError(error)}`
        );
      }
    }
  }

  async function runExhaustedOutboxPass(
    summary: ScanReconcileSummary,
    sweepTime: Date
  ): Promise<void> {
    const expiredMaxCandidates = await findExpiredMaxAttemptCandidates({
      limit: batchSize,
      now: sweepTime,
    });
    for (const candidate of expiredMaxCandidates) {
      if (stopRequested) {
        break;
      }
      try {
        const result = await finalizeExpiredMaxAttempt({
          scanId: candidate.scanId,
          dispatchGeneration: candidate.dispatchGeneration,
          now: now(),
        });
        if (result.status === 'FINALIZED_EXHAUSTED') {
          summary.exhaustedOutboxesFinalized += 1;
        } else if (result.status === 'NOT_ELIGIBLE') {
          summary.staleOrConflictCount += 1;
        }
      } catch (error) {
        summary.passErrorCount += 1;
        logger.error?.(
          `[VibeShield Reconciler] Failed max-attempt outbox finalization (scanId=${candidate.scanId}, generation=${candidate.dispatchGeneration}): ${sanitizeReconcilerError(error)}`
        );
      }
    }

    if (stopRequested) {
      return;
    }

    const exhaustedCandidates = await findExhaustedCandidates({ limit: batchSize });
    for (const candidate of exhaustedCandidates) {
      if (stopRequested) {
        break;
      }
      try {
        const result = await failExhaustedScan({
          scanId: candidate.scanId,
          organizationId: candidate.organizationId,
          projectId: candidate.projectId,
          dispatchGeneration: candidate.dispatchGeneration,
          now: now(),
        });
        if (result.status === 'FAILED_EXHAUSTED' || result.status === 'CANCELLED') {
          summary.exhaustedScansFinalized += 1;
          logger.warn?.(
            `[VibeShield Reconciler] Finalized scan for exhausted outbox (${result.status}, scanId=${candidate.scanId}, organizationId=${candidate.organizationId}, projectId=${candidate.projectId}, generation=${candidate.dispatchGeneration})`
          );
        } else if (result.status === 'ALREADY_TERMINAL') {
          summary.terminalOutboxesSuppressed += 1;
        } else if (result.status === 'NOT_ELIGIBLE') {
          const isActivelyLeased =
            result.scan.isActive &&
            (result.scan.status === ScanLifecycleStatusValue.ACQUIRING ||
              result.scan.status === ScanLifecycleStatusValue.IN_PROGRESS) &&
            result.scan.lease !== null;
          if (isActivelyLeased) {
            const reconciled = await reconcileActivePendingOutbox({
              scanId: candidate.scanId,
              organizationId: candidate.organizationId,
              projectId: candidate.projectId,
              expectedGeneration: candidate.dispatchGeneration,
              now: now(),
            });
            if (reconciled.status === 'RECONCILED_DISPATCHED') {
              summary.activeOutboxesReconciled += 1;
              logger.info?.(
                `[VibeShield Reconciler] Reconciled EXHAUSTED outbox for actively leased scan to DISPATCHED (scanId=${candidate.scanId}, organizationId=${candidate.organizationId}, projectId=${candidate.projectId}, generation=${candidate.dispatchGeneration})`
              );
              continue;
            }
          }
          summary.staleOrConflictCount += 1;
        }
      } catch (error) {
        summary.passErrorCount += 1;
        logger.error?.(
          `[VibeShield Reconciler] Failed exhausted scan finalization (scanId=${candidate.scanId}, generation=${candidate.dispatchGeneration}): ${sanitizeReconcilerError(error)}`
        );
      }
    }
  }

  async function runExpiredLeasesPass(
    summary: ScanReconcileSummary,
    sweepTime: Date
  ): Promise<void> {
    const candidates = await findExpiredLeaseCandidates({
      limit: batchSize,
      now: sweepTime,
    });
    for (const candidate of candidates) {
      if (stopRequested) {
        break;
      }
      try {
        const result = await recoverExpiredLease({
          scanId: candidate.scanId,
          organizationId: candidate.organizationId,
          projectId: candidate.projectId,
          now: now(),
        });
        if (result.status === 'REQUEUED_AND_REARMED') {
          summary.expiredLeasesRecovered += 1;
          logger.warn?.(
            `[VibeShield Reconciler] Recovered expired scan lease and re-armed outbox (scanId=${candidate.scanId}, organizationId=${candidate.organizationId}, projectId=${candidate.projectId}, jobId=${result.jobId})`
          );
        } else if (
          result.status === 'FINALIZED_CANCELLED' ||
          result.status === 'FINALIZED_EXHAUSTED'
        ) {
          summary.expiredLeasesTerminated += 1;
          logger.info?.(
            `[VibeShield Reconciler] Finalized expired scan lease (${result.status}, scanId=${candidate.scanId}, organizationId=${candidate.organizationId}, projectId=${candidate.projectId})`
          );
        } else if (result.status === 'STALE_OR_CONFLICT' || result.status === 'ALREADY_HANDLED') {
          summary.staleOrConflictCount += 1;
        }
      } catch (error) {
        summary.passErrorCount += 1;
        logger.error?.(
          `[VibeShield Reconciler] Failed expired lease recovery (scanId=${candidate.scanId}, organizationId=${candidate.organizationId}): ${sanitizeReconcilerError(error)}`
        );
      }
    }
  }

  async function runActivePendingOutboxPass(
    summary: ScanReconcileSummary,
    sweepTime: Date
  ): Promise<void> {
    const candidates = await findActivePendingOutboxCandidates({
      limit: batchSize,
      now: sweepTime,
      ...(activePendingCursor ? { after: activePendingCursor } : {}),
      onCursorAdvance: (nextCursor) => {
        activePendingCursor = nextCursor;
      },
    });
    for (const candidate of candidates) {
      if (stopRequested) {
        break;
      }
      try {
        const result = await reconcileActivePendingOutbox({
          scanId: candidate.scanId,
          organizationId: candidate.organizationId,
          projectId: candidate.projectId,
          expectedGeneration: candidate.dispatchGeneration,
          now: now(),
        });
        if (result.status === 'RECONCILED_DISPATCHED') {
          summary.activeOutboxesReconciled += 1;
          logger.info?.(
            `[VibeShield Reconciler] Reconciled active scan with pending outbox (scanId=${candidate.scanId}, organizationId=${candidate.organizationId}, projectId=${candidate.projectId}, generation=${candidate.dispatchGeneration})`
          );
        } else if (
          result.status === 'STALE_CLAIM' ||
          result.status === 'STALE_GENERATION' ||
          result.status === 'NOT_ELIGIBLE'
        ) {
          summary.staleOrConflictCount += 1;
        }
      } catch (error) {
        summary.passErrorCount += 1;
        logger.error?.(
          `[VibeShield Reconciler] Failed active-scan outbox reconciliation (scanId=${candidate.scanId}, generation=${candidate.dispatchGeneration}): ${sanitizeReconcilerError(error)}`
        );
      }
    }
  }

  async function runMissingJobsPass(summary: ScanReconcileSummary, sweepTime: Date): Promise<void> {
    if (!isQueueReady() || !queue || typeof queue.getJob !== 'function') {
      summary.missingJobCheckSkippedQueueUnavailable = true;
      if (!lastSkippedQueueLogged) {
        logger.warn?.(
          '[VibeShield Reconciler] Skipping BullMQ missing-job check while Redis queue is unavailable.'
        );
        lastSkippedQueueLogged = true;
      }
      return;
    }
    lastSkippedQueueLogged = false;

    const dispatchedBefore = new Date(sweepTime.getTime() - missingJobMinAgeMs);
    const candidates = await findDispatchedCandidates({
      limit: batchSize,
      dispatchedBefore,
      ...(missingJobsCursor ? { after: missingJobsCursor } : {}),
    });

    let lastProcessedCursor: DispatchedOutboxCursor | null = null;
    let interrupted = false;

    for (const { outbox, scan } of candidates) {
      if (stopRequested) {
        interrupted = true;
        break;
      }

      if (outbox.dispatchedAt instanceof Date) {
        lastProcessedCursor = { dispatchedAt: outbox.dispatchedAt, id: outbox.id };
      }

      if (
        !scan ||
        !scan.isActive ||
        isTerminalScanLifecycleStatus(scan.status as ScanLifecycleStatus) ||
        scan.cancellationRequestedAt !== null
      ) {
        try {
          const suppressed = await suppressOutbox({
            scanId: outbox.scanId,
            dispatchGeneration: outbox.dispatchGeneration,
            now: now(),
          });
          if (suppressed.status === 'SUPPRESSED') {
            summary.terminalOutboxesSuppressed += 1;
          } else {
            summary.staleOrConflictCount += 1;
          }
        } catch (error) {
          summary.passErrorCount += 1;
          logger.error?.(
            `[VibeShield Reconciler] Failed terminal outbox suppression (scanId=${outbox.scanId}, generation=${outbox.dispatchGeneration}): ${sanitizeReconcilerError(error)}`
          );
        }
        continue;
      }

      if (
        scan.status !== ScanLifecycleStatusValue.QUEUED ||
        scan.hasLease ||
        scan.attemptCount >= scan.maxAttempts
      ) {
        continue;
      }

      let missingOrDeadReason: string | null = null;
      try {
        const existingJob = await queue.getJob(outbox.jobId);
        if (!existingJob) {
          missingOrDeadReason = `BullMQ job ${outbox.jobId} missing from Redis before worker lease acquisition`;
        } else {
          const jobState = await existingJob.getState();
          if (!LIVE_BULLMQ_JOB_STATES.has(jobState)) {
            missingOrDeadReason = `BullMQ job ${outbox.jobId} entered ${jobState} state before worker lease acquisition`;
          }
        }
      } catch (queueError) {
        summary.passErrorCount += 1;
        logger.warn?.(
          `[VibeShield Reconciler] Failed BullMQ job inspection for jobId=${outbox.jobId}: ${sanitizeReconcilerError(queueError)}`
        );
        continue;
      }

      if (!missingOrDeadReason) {
        continue;
      }
      if (stopRequested) {
        interrupted = true;
        break;
      }

      try {
        const recovered = await resolvedRearmOrExhaustMissingJob({
          scanId: outbox.scanId,
          expectedGeneration: outbox.dispatchGeneration,
          maxRecoveryAttempts: maxMissingJobRecoveryAttempts,
          reason: missingOrDeadReason,
          now: now(),
        });
        if (recovered.status === 'REARMED') {
          summary.missingJobsRearmed += 1;
          logger.warn?.(
            `[VibeShield Reconciler] Re-armed missing/dead BullMQ job (scanId=${outbox.scanId}, organizationId=${outbox.organizationId}, projectId=${outbox.projectId}, previousJobId=${outbox.jobId}, newJobId=${recovered.jobId}, recoveryAttempts=${recovered.outbox.recoveryAttempts ?? 1}/${maxMissingJobRecoveryAttempts})`
          );
        } else if (recovered.status === 'EXHAUSTED_FAILED') {
          summary.missingJobsExhaustedFailed += 1;
          logger.error?.(
            `[VibeShield Reconciler] Failed scan after exhausting pre-lease missing/dead job recovery budget (scanId=${outbox.scanId}, organizationId=${outbox.organizationId}, projectId=${outbox.projectId}, generation=${outbox.dispatchGeneration}, maxRecoveryAttempts=${maxMissingJobRecoveryAttempts})`
          );
        } else if (recovered.status === 'SUPPRESSED_TERMINAL') {
          summary.terminalOutboxesSuppressed += 1;
        } else if (recovered.status === 'STALE_OR_CONFLICT') {
          summary.staleOrConflictCount += 1;
        }
      } catch (error) {
        summary.passErrorCount += 1;
        logger.error?.(
          `[VibeShield Reconciler] Failed missing-job recovery (scanId=${outbox.scanId}, generation=${outbox.dispatchGeneration}): ${sanitizeReconcilerError(error)}`
        );
      }
    }

    if (interrupted) {
      if (lastProcessedCursor) {
        missingJobsCursor = lastProcessedCursor;
      }
      return;
    }
    if (candidates.length < batchSize) {
      missingJobsCursor = null;
    } else {
      missingJobsCursor = lastProcessedCursor;
    }

    // Inspect attempted PENDING outboxes for dead (failed/completed) deterministic BullMQ jobs
    // so we do not waste 25 dispatch retries when Redis already proves the job cannot execute.
    const pendingCandidates = await findAttemptedPendingCandidates({
      limit: batchSize,
      ...(pendingDeadJobsAfterId ? { afterId: pendingDeadJobsAfterId } : {}),
    });

    let lastPendingId: string | null = null;
    let pendingInterrupted = false;
    for (const { outbox, scan } of pendingCandidates) {
      if (stopRequested) {
        pendingInterrupted = true;
        break;
      }
      lastPendingId = outbox.id;

      if (
        !scan ||
        !scan.isActive ||
        isTerminalScanLifecycleStatus(scan.status as ScanLifecycleStatus) ||
        scan.cancellationRequestedAt !== null
      ) {
        continue;
      }
      if (
        scan.status !== ScanLifecycleStatusValue.QUEUED ||
        scan.hasLease ||
        scan.attemptCount >= scan.maxAttempts
      ) {
        continue;
      }

      let deadReason: string | null = null;
      try {
        const existingJob = await queue.getJob(outbox.jobId);
        if (existingJob) {
          const jobState = await existingJob.getState();
          if (!LIVE_BULLMQ_JOB_STATES.has(jobState)) {
            deadReason = `Deterministic BullMQ job ${outbox.jobId} entered ${jobState} state while outbox remained PENDING`;
          }
        }
      } catch (queueError) {
        summary.passErrorCount += 1;
        logger.warn?.(
          `[VibeShield Reconciler] Failed BullMQ job inspection for pending jobId=${outbox.jobId}: ${sanitizeReconcilerError(queueError)}`
        );
        continue;
      }

      if (!deadReason) {
        continue;
      }
      if (stopRequested) {
        pendingInterrupted = true;
        break;
      }

      try {
        const recovered = await resolvedRearmOrExhaustMissingJob({
          scanId: outbox.scanId,
          expectedGeneration: outbox.dispatchGeneration,
          maxRecoveryAttempts: maxMissingJobRecoveryAttempts,
          allowPendingWithAttempts: true,
          reason: deadReason,
          now: now(),
        });
        if (recovered.status === 'REARMED') {
          summary.missingJobsRearmed += 1;
          logger.warn?.(
            `[VibeShield Reconciler] Re-armed PENDING outbox with dead BullMQ job (scanId=${outbox.scanId}, organizationId=${outbox.organizationId}, projectId=${outbox.projectId}, previousJobId=${outbox.jobId}, newJobId=${recovered.jobId}, recoveryAttempts=${recovered.outbox.recoveryAttempts ?? 1}/${maxMissingJobRecoveryAttempts})`
          );
        } else if (recovered.status === 'EXHAUSTED_FAILED') {
          summary.missingJobsExhaustedFailed += 1;
          logger.error?.(
            `[VibeShield Reconciler] Failed scan after exhausting recovery budget on PENDING dead BullMQ job (scanId=${outbox.scanId}, organizationId=${outbox.organizationId}, projectId=${outbox.projectId}, generation=${outbox.dispatchGeneration})`
          );
        } else if (recovered.status === 'SUPPRESSED_TERMINAL') {
          summary.terminalOutboxesSuppressed += 1;
        } else if (recovered.status === 'STALE_OR_CONFLICT') {
          summary.staleOrConflictCount += 1;
        }
      } catch (error) {
        summary.passErrorCount += 1;
        logger.error?.(
          `[VibeShield Reconciler] Failed PENDING dead-job recovery (scanId=${outbox.scanId}, generation=${outbox.dispatchGeneration}): ${sanitizeReconcilerError(error)}`
        );
      }
    }

    if (pendingInterrupted) {
      if (lastPendingId) {
        pendingDeadJobsAfterId = lastPendingId;
      }
    } else if (pendingCandidates.length < batchSize) {
      pendingDeadJobsAfterId = null;
    } else {
      pendingDeadJobsAfterId = lastPendingId;
    }
  }

  async function executeReconcileOnce(): Promise<ScanReconcileSummary> {
    const summary: ScanReconcileSummary = {
      outcome: 'completed',
      expiredClaimsRecovered: 0,
      exhaustedOutboxesFinalized: 0,
      exhaustedScansFinalized: 0,
      expiredLeasesRecovered: 0,
      expiredLeasesTerminated: 0,
      activeOutboxesReconciled: 0,
      missingJobsRearmed: 0,
      missingJobsExhaustedFailed: 0,
      terminalOutboxesSuppressed: 0,
      staleOrConflictCount: 0,
      passErrorCount: 0,
      missingJobCheckSkippedQueueUnavailable: false,
    };

    if (stopRequested) {
      summary.outcome = 'skipped_stopped';
      return summary;
    }

    if (!isDatabaseReady()) {
      if (!lastSkippedDbLogged) {
        logger.warn?.(
          '[VibeShield Reconciler] Skipping reconciliation sweep while MongoDB connection is unavailable.'
        );
        lastSkippedDbLogged = true;
      }
      summary.outcome = 'skipped_db_unavailable';
      return summary;
    }

    lastSkippedDbLogged = false;
    const sweepTime = now();
    lastSweepAt = sweepTime;

    const passes: Array<{ name: string; run: () => Promise<void> }> = [
      { name: 'expired_claims', run: () => runExpiredClaimsPass(summary, sweepTime) },
      { name: 'exhausted_outbox', run: () => runExhaustedOutboxPass(summary, sweepTime) },
      { name: 'expired_leases', run: () => runExpiredLeasesPass(summary, sweepTime) },
      { name: 'active_pending_outbox', run: () => runActivePendingOutboxPass(summary, sweepTime) },
      { name: 'missing_jobs', run: () => runMissingJobsPass(summary, sweepTime) },
    ];

    for (const pass of passes) {
      if (stopRequested) {
        break;
      }
      try {
        await pass.run();
      } catch (error) {
        summary.passErrorCount += 1;
        logger.error?.(
          `[VibeShield Reconciler] Reconciliation pass "${pass.name}" failed: ${sanitizeReconcilerError(error)}`
        );
      }
    }

    if (summary.passErrorCount > 0) {
      summary.outcome = 'error';
    }

    return summary;
  }

  function reconcileOnce(): Promise<ScanReconcileSummary> {
    if (inFlightSweepPromise) {
      return inFlightSweepPromise;
    }
    const promise = executeReconcileOnce().finally(() => {
      if (inFlightSweepPromise === promise) {
        inFlightSweepPromise = null;
      }
    });
    inFlightSweepPromise = promise;
    return promise;
  }

  function start(): void {
    if (state === 'running') {
      return;
    }
    if (state === 'stopping') {
      return;
    }
    stopRequested = false;
    state = 'running';
    scheduleNextTick(0);
  }

  async function stop(): Promise<void> {
    if (stopPromise) {
      return stopPromise;
    }

    stopRequested = true;
    clearScheduledTimer();

    if (!inFlightSweepPromise) {
      state = 'stopped';
      return;
    }

    state = 'stopping';
    stopPromise = (async () => {
      if (inFlightSweepPromise) {
        await inFlightSweepPromise.catch(() => undefined);
      }
      state = 'stopped';
      stopPromise = null;
    })();

    return stopPromise;
  }

  function getStatus(): ScanReconcilerStatus {
    return {
      state,
      inFlightSweep: inFlightSweepPromise !== null,
      stopRequested,
      lastSweepAt,
    };
  }

  return {
    start,
    stop,
    reconcileOnce,
    getStatus,
  };
}
