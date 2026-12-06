import type { ClientSession } from 'mongoose';
import {
  isTerminalScanLifecycleStatus,
  ScanFailureCodeValue,
  ScanLifecycleStatusValue,
  type PublicScanRecord,
} from '@vibeshield/types';
import { redactMongoUri, runInTransaction } from '../connection.js';
import {
  OutboxDispatchStateValue,
  ScanDispatchOutboxModel,
} from '../models/scan-dispatch-outbox.model.js';
import { MAX_SCAN_MAX_ATTEMPTS, MIN_SCAN_MAX_ATTEMPTS, ScanModel } from '../models/scan.model.js';
import { isValidObjectId } from '../utils/normalization.js';
import { redactAndBoundText, stripAnsiAndUnsafeControls } from '../utils/redaction.js';
import {
  createQueuedScan,
  findScanByIdInOrganization,
  recoverExpiredScanLeaseCandidate,
  toPublicScanRecord,
  type CreateQueuedScanInput,
} from './scan-lifecycle.js';
import {
  applyOptionalSession,
  assertValidGeneration,
  constantTimeTokenMatch,
  formatScanDispatchJobId,
  generateOutboxClaimToken,
  MAX_DISPATCH_GENERATION,
  MAX_MISSING_JOB_RECOVERY_ATTEMPTS,
  MAX_OUTBOX_ATTEMPTS,
  ScanLifecycleError,
  suppressScanDispatchOutboxInSession,
  toPublicScanDispatchOutboxRecord,
  type PublicScanDispatchOutboxRecord,
  type SuppressScanDispatchOutboxResult,
} from './scan-shared.js';

export {
  formatScanDispatchJobId,
  MAX_DISPATCH_GENERATION,
  MAX_MISSING_JOB_RECOVERY_ATTEMPTS,
  MAX_OUTBOX_ATTEMPTS,
  toPublicScanDispatchOutboxRecord,
  type PublicScanDispatchOutboxRecord,
  type SuppressScanDispatchOutboxResult,
};

const MIN_OUTBOX_CLAIM_TOKEN_LENGTH = 16;
const MAX_OUTBOX_CLAIM_TOKEN_LENGTH = 128;

function sanitizeErrorSummary(message: string): string {
  const clean = stripAnsiAndUnsafeControls(message.trim(), { allowNewlinesAndTabs: false });
  return redactAndBoundText(redactMongoUri(clean), 500);
}

function assertValidClaimToken(claimToken: string): string {
  if (typeof claimToken !== 'string') {
    throw new ScanLifecycleError(
      'Invalid outbox claim fencing token',
      'INVALID_OUTBOX_CLAIM_TOKEN'
    );
  }
  const trimmed = claimToken.trim();
  if (
    trimmed.length < MIN_OUTBOX_CLAIM_TOKEN_LENGTH ||
    claimToken.length > MAX_OUTBOX_CLAIM_TOKEN_LENGTH
  ) {
    throw new ScanLifecycleError(
      'Invalid outbox claim fencing token',
      'INVALID_OUTBOX_CLAIM_TOKEN'
    );
  }
  return claimToken;
}

function buildDispatchExhaustedFailureMessage(lastError: string | null | undefined): string {
  const safeLastError =
    typeof lastError === 'string' && lastError.trim().length > 0
      ? sanitizeErrorSummary(lastError)
      : '';
  if (safeLastError.length === 0) {
    return 'Scan dispatch exhausted maximum delivery attempts';
  }
  return sanitizeErrorSummary(
    `Scan dispatch exhausted maximum delivery attempts: ${safeLastError}`
  );
}

function assertOptionalTenantFilters(input: { organizationId?: string; projectId?: string }): void {
  if (input.organizationId !== undefined && !isValidObjectId(input.organizationId)) {
    throw new ScanLifecycleError(
      'Invalid tenant or scan ObjectId identifier',
      'INVALID_SCAN_IDENTIFIER'
    );
  }
  if (input.projectId !== undefined && !isValidObjectId(input.projectId)) {
    throw new ScanLifecycleError(
      'Invalid tenant or scan ObjectId identifier',
      'INVALID_SCAN_IDENTIFIER'
    );
  }
}

function matchesTenantScope(
  doc: { organizationId: { toString(): string }; projectId: { toString(): string } },
  input: { organizationId?: string; projectId?: string }
): boolean {
  if (
    input.organizationId !== undefined &&
    doc.organizationId.toString() !== input.organizationId
  ) {
    return false;
  }
  if (input.projectId !== undefined && doc.projectId.toString() !== input.projectId) {
    return false;
  }
  return true;
}

function selectClaimTokenQuery<TQuery>(query: TQuery): TQuery {
  if (query && typeof (query as { select?: unknown }).select === 'function') {
    return (query as unknown as { select(fields: string): TQuery }).select('+claimToken');
  }
  return query;
}

class TransactionConflictRollback extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TransactionConflictRollback';
  }
}

export interface CreateQueuedScanWithOutboxResult {
  scan: PublicScanRecord;
  outbox: PublicScanDispatchOutboxRecord;
  jobId: string;
}

/**
 * Atomically creates both a `QUEUED` persistent scan and its initial `PENDING` dispatch outbox
 * record (`dispatchGeneration: 1`) inside one MongoDB transaction so neither can commit alone.
 */
export async function createQueuedScanWithOutbox(
  input: CreateQueuedScanInput,
  externalSession?: ClientSession
): Promise<CreateQueuedScanWithOutboxResult> {
  const execute = async (session: ClientSession): Promise<CreateQueuedScanWithOutboxResult> => {
    const now = input.now ?? new Date();
    const scan = await createQueuedScan({ ...input, now }, session);

    const [outboxDoc] = await ScanDispatchOutboxModel.create(
      [
        {
          scanId: scan.id,
          organizationId: scan.organizationId,
          projectId: scan.projectId,
          state: OutboxDispatchStateValue.PENDING,
          attempts: 0,
          recoveryAttempts: 0,
          dispatchGeneration: 1,
          claimToken: null,
          nextAttemptAt: now,
          lastError: null,
          dispatchedAt: null,
          suppressedAt: null,
          exhaustedAt: null,
        },
      ],
      { session }
    );

    if (!outboxDoc) {
      throw new ScanLifecycleError(
        'Failed to create scan dispatch outbox record',
        'OUTBOX_CREATE_FAILED'
      );
    }

    const outbox = toPublicScanDispatchOutboxRecord(outboxDoc);
    return {
      scan,
      outbox,
      jobId: outbox.jobId,
    };
  };

  if (externalSession) {
    return await execute(externalSession);
  }

  return await runInTransaction(execute);
}

/**
 * Queries bounded pending/retryable outbox entries whose `nextAttemptAt <= now` and
 * `attempts < MAX_OUTBOX_ATTEMPTS`, never returning exhausted records or exposing `claimToken`.
 */
export async function findPendingScanDispatchOutboxCandidates(
  input: {
    limit?: number;
    now?: Date;
  } = {}
): Promise<PublicScanDispatchOutboxRecord[]> {
  const limit = Math.min(Math.max(Math.trunc(input.limit ?? 50), 1), 100);
  const now = input.now ?? new Date();

  const docs = await ScanDispatchOutboxModel.find({
    state: OutboxDispatchStateValue.PENDING,
    nextAttemptAt: { $lte: now },
    attempts: { $lt: MAX_OUTBOX_ATTEMPTS },
  })
    .sort({ nextAttemptAt: 1 })
    .limit(limit);

  return docs.map(toPublicScanDispatchOutboxRecord);
}

/**
 * Queries bounded outbox entries that have reached `EXHAUSTED` state so future reconcilers or
 * operators can inspect and fail or explicitly recover permanently failing dispatches.
 */
export async function findExhaustedScanDispatchOutboxCandidates(
  input: {
    limit?: number;
  } = {}
): Promise<PublicScanDispatchOutboxRecord[]> {
  const limit = Math.min(Math.max(Math.trunc(input.limit ?? 50), 1), 100);

  const docs = await ScanDispatchOutboxModel.find({
    state: OutboxDispatchStateValue.EXHAUSTED,
  })
    .sort({ exhaustedAt: 1 })
    .limit(limit);

  return docs.map(toPublicScanDispatchOutboxRecord);
}

/**
 * Queries bounded `PENDING` outbox entries whose `attempts >= MAX_OUTBOX_ATTEMPTS` and whose
 * claim window has expired (`nextAttemptAt <= now`), e.g. when a dispatcher crashed on its final
 * attempt before recording failure.
 */
export async function findExpiredMaxAttemptPendingOutboxCandidates(
  input: {
    limit?: number;
    now?: Date;
  } = {}
): Promise<PublicScanDispatchOutboxRecord[]> {
  const limit = Math.min(Math.max(Math.trunc(input.limit ?? 50), 1), 100);
  const now = input.now ?? new Date();

  const docs = await ScanDispatchOutboxModel.find({
    state: OutboxDispatchStateValue.PENDING,
    nextAttemptAt: { $lte: now },
    attempts: { $gte: MAX_OUTBOX_ATTEMPTS },
  })
    .sort({ nextAttemptAt: 1 })
    .limit(limit);

  return docs.map(toPublicScanDispatchOutboxRecord);
}

export type FinalizeExpiredMaxAttemptOutboxResult =
  | { status: 'FINALIZED_EXHAUSTED'; outbox: PublicScanDispatchOutboxRecord }
  | { status: 'NOT_ELIGIBLE'; outbox: PublicScanDispatchOutboxRecord }
  | { status: 'NOT_FOUND' };

/**
 * Atomically finalizes an abandoned `PENDING` outbox record whose `attempts >= MAX_OUTBOX_ATTEMPTS`
 * and whose claim window has expired (`nextAttemptAt <= now`) into `EXHAUSTED`, clearing any stale
 * `claimToken` while preserving existing sanitized diagnostics and refusing to modify unexpired,
 * sub-maximum, dispatched, suppressed, or generation-mismatched records.
 */
export async function finalizeExpiredMaxAttemptOutboxCandidate(
  input: {
    scanId: string;
    dispatchGeneration?: number;
    now?: Date;
  },
  session?: ClientSession
): Promise<FinalizeExpiredMaxAttemptOutboxResult> {
  if (!isValidObjectId(input.scanId)) {
    throw new ScanLifecycleError('Invalid scan ObjectId identifier', 'INVALID_SCAN_IDENTIFIER');
  }
  const now = input.now ?? new Date();
  const filter: Record<string, unknown> = {
    scanId: input.scanId,
    state: OutboxDispatchStateValue.PENDING,
    attempts: { $gte: MAX_OUTBOX_ATTEMPTS },
    nextAttemptAt: { $lte: now },
  };
  if (input.dispatchGeneration !== undefined) {
    filter.dispatchGeneration = assertValidGeneration(input.dispatchGeneration);
  }

  const finalized = await ScanDispatchOutboxModel.findOneAndUpdate(
    filter,
    {
      $set: {
        state: OutboxDispatchStateValue.EXHAUSTED,
        exhaustedAt: now,
        dispatchedAt: null,
        suppressedAt: null,
        claimToken: null,
      },
    },
    {
      returnDocument: 'after',
      runValidators: true,
      ...(session ? { session } : {}),
    }
  );

  if (finalized) {
    return {
      status: 'FINALIZED_EXHAUSTED',
      outbox: toPublicScanDispatchOutboxRecord(finalized),
    };
  }

  const existing = await applyOptionalSession(
    ScanDispatchOutboxModel.findOne({ scanId: input.scanId }),
    session
  );
  if (!existing) {
    return { status: 'NOT_FOUND' };
  }
  return {
    status: 'NOT_ELIGIBLE',
    outbox: toPublicScanDispatchOutboxRecord(existing),
  };
}

export type ClaimPendingScanDispatchResult =
  | {
      status: 'CLAIMED';
      outbox: PublicScanDispatchOutboxRecord;
      jobId: string;
      claimToken: string;
      scanMaxAttempts: number;
    }
  | { status: 'SUPPRESSED'; outbox: PublicScanDispatchOutboxRecord }
  | { status: 'EXHAUSTED'; outbox: PublicScanDispatchOutboxRecord }
  | { status: 'STALE_OR_CONFLICT' }
  | { status: 'NOT_FOUND' };

/**
 * Atomically claims a `PENDING` outbox record for dispatch in a given `dispatchGeneration` inside a
 * MongoDB transaction:
 * - Only authorizes enqueueing when the authoritative `Scan` is `QUEUED`, `isActive: true`,
 *   uncancelled, and `attemptCount < maxAttempts` (never dispatching while `ACQUIRING`/`IN_PROGRESS`).
 * - Fences against concurrent `Scan` transitions using `$inc: { dispatchRevision: 1 }` on `ScanModel`,
 *   forcing MongoDB `WriteConflict` retries under snapshot isolation instead of write skew.
 * - Never increments `attempts` when the scan is cancelled, terminal, ineligible, or already exhausted.
 * - Mints a fresh per-claim secret `claimToken` (`select: false`), bumping `nextAttemptAt` by
 *   `claimWindowMs` and incrementing `attempts` only while `attempts < MAX_OUTBOX_ATTEMPTS`.
 * - Returns `scanMaxAttempts` directly from the locked authoritative `Scan` record.
 */
export async function claimPendingScanDispatch(
  input: {
    scanId: string;
    dispatchGeneration: number;
    claimWindowMs?: number;
    now?: Date;
  },
  externalSession?: ClientSession
): Promise<ClaimPendingScanDispatchResult> {
  if (!isValidObjectId(input.scanId)) {
    throw new ScanLifecycleError('Invalid scan ObjectId identifier', 'INVALID_SCAN_IDENTIFIER');
  }
  const generation = assertValidGeneration(input.dispatchGeneration);
  const claimWindowMs = Math.min(
    Math.max(Math.trunc(input.claimWindowMs ?? 30_000), 1_000),
    300_000
  );
  const now = input.now ?? new Date();
  const nextClaimExpiry = new Date(now.getTime() + claimWindowMs);

  const execute = async (session: ClientSession): Promise<ClaimPendingScanDispatchResult> => {
    const existingOutbox = await applyOptionalSession(
      ScanDispatchOutboxModel.findOne({ scanId: input.scanId }),
      session
    );
    if (!existingOutbox) {
      return { status: 'NOT_FOUND' };
    }

    if (
      existingOutbox.state === OutboxDispatchStateValue.EXHAUSTED &&
      existingOutbox.dispatchGeneration === generation
    ) {
      return {
        status: 'EXHAUSTED',
        outbox: toPublicScanDispatchOutboxRecord(existingOutbox),
      };
    }

    if (
      existingOutbox.state !== OutboxDispatchStateValue.PENDING ||
      existingOutbox.dispatchGeneration !== generation ||
      existingOutbox.nextAttemptAt.getTime() > now.getTime()
    ) {
      return { status: 'STALE_OR_CONFLICT' };
    }

    const scanQuery = ScanModel.findOne({
      _id: input.scanId,
      organizationId: existingOutbox.organizationId,
      projectId: existingOutbox.projectId,
    });
    const scanSelected =
      scanQuery && typeof (scanQuery as { select?: unknown }).select === 'function'
        ? (scanQuery as { select(fields: string): typeof scanQuery }).select(
            '_id status isActive cancellation.requestedAt attemptCount maxAttempts'
          )
        : scanQuery;
    const scan = await applyOptionalSession(scanSelected, session);

    if (
      !scan ||
      !scan.isActive ||
      isTerminalScanLifecycleStatus(scan.status) ||
      (scan.cancellation?.requestedAt !== null && scan.cancellation?.requestedAt !== undefined)
    ) {
      const suppressed = await suppressScanDispatchOutboxInSession(
        {
          scanId: input.scanId,
          dispatchGeneration: generation,
          now,
        },
        session
      );
      if (suppressed.status === 'SUPPRESSED') {
        return { status: 'SUPPRESSED', outbox: suppressed.outbox };
      }
      return { status: 'STALE_OR_CONFLICT' };
    }

    if (scan.status !== ScanLifecycleStatusValue.QUEUED || scan.attemptCount >= scan.maxAttempts) {
      return { status: 'STALE_OR_CONFLICT' };
    }

    if (existingOutbox.attempts >= MAX_OUTBOX_ATTEMPTS) {
      const exhausted = await ScanDispatchOutboxModel.findOneAndUpdate(
        {
          scanId: input.scanId,
          state: OutboxDispatchStateValue.PENDING,
          dispatchGeneration: generation,
          attempts: { $gte: MAX_OUTBOX_ATTEMPTS },
        },
        {
          $set: {
            state: OutboxDispatchStateValue.EXHAUSTED,
            exhaustedAt: now,
            dispatchedAt: null,
            suppressedAt: null,
            claimToken: null,
          },
        },
        {
          returnDocument: 'after',
          runValidators: true,
          session,
        }
      );

      if (exhausted) {
        return {
          status: 'EXHAUSTED',
          outbox: toPublicScanDispatchOutboxRecord(exhausted),
        };
      }
      return { status: 'STALE_OR_CONFLICT' };
    }

    // Write-fence the QUEUED scan inside the transaction so concurrent claims or cancellations
    // trigger MongoDB WriteConflict rather than committing stale snapshot reads.
    const fencedScan = await ScanModel.findOneAndUpdate(
      {
        _id: input.scanId,
        organizationId: existingOutbox.organizationId,
        projectId: existingOutbox.projectId,
        status: ScanLifecycleStatusValue.QUEUED,
        isActive: true,
        'cancellation.requestedAt': null,
        $expr: { $lt: ['$attemptCount', '$maxAttempts'] },
      },
      {
        $inc: {
          dispatchRevision: 1,
        },
      },
      {
        returnDocument: 'after',
        session,
      }
    );

    if (!fencedScan) {
      return { status: 'STALE_OR_CONFLICT' };
    }

    if (
      typeof fencedScan.maxAttempts !== 'number' ||
      !Number.isInteger(fencedScan.maxAttempts) ||
      fencedScan.maxAttempts < MIN_SCAN_MAX_ATTEMPTS ||
      fencedScan.maxAttempts > MAX_SCAN_MAX_ATTEMPTS
    ) {
      throw new ScanLifecycleError(
        `Authoritative scan maxAttempts configuration is invalid (must be an integer between ${MIN_SCAN_MAX_ATTEMPTS} and ${MAX_SCAN_MAX_ATTEMPTS})`,
        'INVALID_SCAN_CONFIGURATION'
      );
    }

    const claimToken = generateOutboxClaimToken();
    const claimed = await ScanDispatchOutboxModel.findOneAndUpdate(
      {
        scanId: input.scanId,
        state: OutboxDispatchStateValue.PENDING,
        dispatchGeneration: generation,
        nextAttemptAt: { $lte: now },
        attempts: { $lt: MAX_OUTBOX_ATTEMPTS },
      },
      {
        $set: {
          nextAttemptAt: nextClaimExpiry,
          claimToken,
        },
        $inc: {
          attempts: 1,
        },
      },
      {
        returnDocument: 'after',
        runValidators: true,
        session,
      }
    );

    if (!claimed) {
      throw new TransactionConflictRollback(
        'Concurrent outbox modification aborted dispatch claim transaction'
      );
    }

    const publicOutbox = toPublicScanDispatchOutboxRecord(claimed);
    return {
      status: 'CLAIMED',
      outbox: publicOutbox,
      jobId: publicOutbox.jobId,
      claimToken,
      scanMaxAttempts: fencedScan.maxAttempts,
    };
  };

  if (externalSession) {
    return await execute(externalSession);
  }

  try {
    return await runInTransaction(execute);
  } catch (error) {
    if (error instanceof TransactionConflictRollback) {
      return { status: 'STALE_OR_CONFLICT' };
    }
    throw error;
  }
}

export type MarkScanDispatchSucceededResult =
  | { status: 'DISPATCHED'; outbox: PublicScanDispatchOutboxRecord }
  | { status: 'STALE_CLAIM' }
  | { status: 'STALE_GENERATION' }
  | { status: 'NOT_FOUND' };

/**
 * Marks a `PENDING` outbox record as `DISPATCHED`, strictly fenced by both `dispatchGeneration` and
 * the active per-claim `claimToken` so older or supplanted dispatchers cannot commit success.
 * Clears `claimToken` upon transition.
 */
export async function markScanDispatchSucceeded(input: {
  scanId: string;
  dispatchGeneration: number;
  claimToken: string;
  now?: Date;
}): Promise<MarkScanDispatchSucceededResult> {
  if (!isValidObjectId(input.scanId)) {
    throw new ScanLifecycleError('Invalid scan ObjectId identifier', 'INVALID_SCAN_IDENTIFIER');
  }
  const generation = assertValidGeneration(input.dispatchGeneration);
  const claimToken = assertValidClaimToken(input.claimToken);
  const now = input.now ?? new Date();

  const updated = await ScanDispatchOutboxModel.findOneAndUpdate(
    {
      scanId: input.scanId,
      state: OutboxDispatchStateValue.PENDING,
      dispatchGeneration: generation,
      claimToken,
    },
    {
      $set: {
        state: OutboxDispatchStateValue.DISPATCHED,
        dispatchedAt: now,
        suppressedAt: null,
        exhaustedAt: null,
        lastError: null,
        claimToken: null,
      },
    },
    {
      returnDocument: 'after',
      runValidators: true,
    }
  );

  if (updated) {
    return { status: 'DISPATCHED', outbox: toPublicScanDispatchOutboxRecord(updated) };
  }

  const existing = await ScanDispatchOutboxModel.findOne({ scanId: input.scanId });
  if (!existing) {
    return { status: 'NOT_FOUND' };
  }
  if (
    existing.state !== OutboxDispatchStateValue.PENDING ||
    existing.dispatchGeneration !== generation
  ) {
    return { status: 'STALE_GENERATION' };
  }
  return { status: 'STALE_CLAIM' };
}

export type RecordScanDispatchFailureResult =
  | { status: 'SCHEDULED_RETRY'; outbox: PublicScanDispatchOutboxRecord }
  | { status: 'EXHAUSTED'; outbox: PublicScanDispatchOutboxRecord }
  | { status: 'STALE_CLAIM' }
  | { status: 'STALE_GENERATION' }
  | { status: 'NOT_FOUND' };

/**
 * Records a safe, credential-redacted error on a `PENDING` outbox entry while fenced by both
 * `dispatchGeneration` and `claimToken`. Clears `claimToken` on completion and transitions to
 * `EXHAUSTED` once `attempts >= MAX_OUTBOX_ATTEMPTS`.
 */
export async function recordScanDispatchFailure(input: {
  scanId: string;
  dispatchGeneration: number;
  claimToken: string;
  errorMessage: string;
  retryDelayMs?: number;
  now?: Date;
}): Promise<RecordScanDispatchFailureResult> {
  if (!isValidObjectId(input.scanId)) {
    throw new ScanLifecycleError('Invalid scan ObjectId identifier', 'INVALID_SCAN_IDENTIFIER');
  }
  const generation = assertValidGeneration(input.dispatchGeneration);
  const claimToken = assertValidClaimToken(input.claimToken);
  const retryDelayMs = Math.min(Math.max(Math.trunc(input.retryDelayMs ?? 5_000), 100), 3_600_000);
  const now = input.now ?? new Date();
  const nextAttemptAt = new Date(now.getTime() + retryDelayMs);
  const safeError = sanitizeErrorSummary(input.errorMessage);

  const retryUpdated = await ScanDispatchOutboxModel.findOneAndUpdate(
    {
      scanId: input.scanId,
      state: OutboxDispatchStateValue.PENDING,
      dispatchGeneration: generation,
      claimToken,
      attempts: { $lt: MAX_OUTBOX_ATTEMPTS },
    },
    {
      $set: {
        lastError: safeError,
        nextAttemptAt,
        claimToken: null,
      },
    },
    {
      returnDocument: 'after',
      runValidators: true,
    }
  );

  if (retryUpdated) {
    return { status: 'SCHEDULED_RETRY', outbox: toPublicScanDispatchOutboxRecord(retryUpdated) };
  }

  const exhaustedUpdated = await ScanDispatchOutboxModel.findOneAndUpdate(
    {
      scanId: input.scanId,
      state: OutboxDispatchStateValue.PENDING,
      dispatchGeneration: generation,
      claimToken,
      attempts: { $gte: MAX_OUTBOX_ATTEMPTS },
    },
    {
      $set: {
        state: OutboxDispatchStateValue.EXHAUSTED,
        exhaustedAt: now,
        dispatchedAt: null,
        suppressedAt: null,
        lastError: safeError,
        claimToken: null,
      },
    },
    {
      returnDocument: 'after',
      runValidators: true,
    }
  );

  if (exhaustedUpdated) {
    return { status: 'EXHAUSTED', outbox: toPublicScanDispatchOutboxRecord(exhaustedUpdated) };
  }

  const existing = await ScanDispatchOutboxModel.findOne({ scanId: input.scanId });
  if (!existing) {
    return { status: 'NOT_FOUND' };
  }
  if (
    existing.state !== OutboxDispatchStateValue.PENDING ||
    existing.dispatchGeneration !== generation
  ) {
    return { status: 'STALE_GENERATION' };
  }
  return { status: 'STALE_CLAIM' };
}

/**
 * Marks a scan's outbox record `SUPPRESSED` when its scan reaches a terminal or cancelled state.
 */
export async function suppressScanDispatchOutbox(
  input: {
    scanId: string;
    dispatchGeneration?: number;
    now?: Date;
  },
  session?: ClientSession
): Promise<SuppressScanDispatchOutboxResult> {
  return await suppressScanDispatchOutboxInSession(input, session);
}

export type RearmScanDispatchOutboxResult =
  | { status: 'REARMED'; outbox: PublicScanDispatchOutboxRecord; jobId: string }
  | { status: 'SUPPRESSED_TERMINAL'; outbox: PublicScanDispatchOutboxRecord | null }
  | { status: 'STALE_OR_CONFLICT' }
  | { status: 'NOT_FOUND' };

/**
 * Safely re-arms the scan's unique outbox record inside a MongoDB transaction for a new
 * `dispatchGeneration` (`dispatchGeneration + 1`), resetting `attempts: 0` and clearing any prior
 * `claimToken` / `exhaustedAt` so recovery can enqueue `scan-{scanId}-{newGeneration}`.
 *
 * Concurrency guarantee: Executes inside a transaction and performs a conditional write fence
 * (`$inc: { dispatchRevision: 1 }`) on the authoritative `QUEUED` `Scan` document so concurrent
 * cancellations or worker claims trigger MongoDB `WriteConflict` instead of WiredTiger write skew.
 *
 * Coordinator note: Future periodic recovery loops calling `recoverExpiredScanLeaseCandidate()`
 * should pass one shared `ClientSession` from `runInTransaction` and invoke either
 * `rearmScanDispatchOutbox({ scanId }, session)` (on `REQUEUED_FOR_RECOVERY`) or
 * `suppressScanDispatchOutbox({ scanId }, session)` inside that same transaction.
 */
export async function rearmScanDispatchOutbox(
  input: {
    scanId: string;
    expectedGeneration?: number;
    nextAttemptAt?: Date;
    resetRecoveryAttempts?: boolean;
    now?: Date;
  },
  externalSession?: ClientSession
): Promise<RearmScanDispatchOutboxResult> {
  if (!isValidObjectId(input.scanId)) {
    throw new ScanLifecycleError('Invalid scan ObjectId identifier', 'INVALID_SCAN_IDENTIFIER');
  }
  if (input.expectedGeneration !== undefined) {
    assertValidGeneration(input.expectedGeneration);
  }
  const now = input.now ?? new Date();
  const nextAttemptAt = input.nextAttemptAt ?? now;

  const execute = async (session: ClientSession): Promise<RearmScanDispatchOutboxResult> => {
    const existingOutbox = await applyOptionalSession(
      ScanDispatchOutboxModel.findOne({ scanId: input.scanId }),
      session
    );
    if (!existingOutbox) {
      return { status: 'NOT_FOUND' };
    }

    // Write-fence the QUEUED Scan document inside this transaction so concurrent cancellation or
    // worker claim triggers MongoDB WriteConflict (never snapshot write skew).
    const fencedScan = await ScanModel.findOneAndUpdate(
      {
        _id: input.scanId,
        organizationId: existingOutbox.organizationId,
        projectId: existingOutbox.projectId,
        status: ScanLifecycleStatusValue.QUEUED,
        isActive: true,
        'cancellation.requestedAt': null,
        $expr: { $lt: ['$attemptCount', '$maxAttempts'] },
      },
      {
        $inc: {
          dispatchRevision: 1,
        },
      },
      {
        returnDocument: 'after',
        session,
      }
    );

    if (!fencedScan) {
      const scanQuery = ScanModel.findOne({
        _id: input.scanId,
        organizationId: existingOutbox.organizationId,
        projectId: existingOutbox.projectId,
      });
      const scanSelected =
        scanQuery && typeof (scanQuery as { select?: unknown }).select === 'function'
          ? (scanQuery as { select(fields: string): typeof scanQuery }).select(
              '_id status isActive cancellation.requestedAt'
            )
          : scanQuery;
      const scan = await applyOptionalSession(scanSelected, session);

      if (
        !scan ||
        !scan.isActive ||
        isTerminalScanLifecycleStatus(scan.status) ||
        (scan.cancellation?.requestedAt !== null && scan.cancellation?.requestedAt !== undefined)
      ) {
        const sup = await suppressScanDispatchOutboxInSession(
          { scanId: input.scanId, now },
          session
        );
        return {
          status: 'SUPPRESSED_TERMINAL',
          outbox:
            sup.status === 'SUPPRESSED'
              ? sup.outbox
              : toPublicScanDispatchOutboxRecord(existingOutbox),
        };
      }

      return { status: 'STALE_OR_CONFLICT' };
    }

    const expectedGen =
      input.expectedGeneration !== undefined
        ? assertValidGeneration(input.expectedGeneration)
        : existingOutbox.dispatchGeneration;

    if (expectedGen >= MAX_DISPATCH_GENERATION) {
      throw new ScanLifecycleError(
        `dispatchGeneration cannot exceed ${MAX_DISPATCH_GENERATION}`,
        'INVALID_DISPATCH_GENERATION'
      );
    }

    const rearmed = await ScanDispatchOutboxModel.findOneAndUpdate(
      {
        scanId: input.scanId,
        state: { $ne: OutboxDispatchStateValue.SUPPRESSED },
        dispatchGeneration: expectedGen,
      },
      {
        $set: {
          state: OutboxDispatchStateValue.PENDING,
          attempts: 0,
          ...(input.resetRecoveryAttempts ? { recoveryAttempts: 0 } : {}),
          nextAttemptAt,
          dispatchedAt: null,
          suppressedAt: null,
          exhaustedAt: null,
          lastError: null,
          claimToken: null,
        },
        $inc: {
          dispatchGeneration: 1,
        },
      },
      {
        returnDocument: 'after',
        runValidators: true,
        session,
      }
    );

    if (!rearmed) {
      return { status: 'STALE_OR_CONFLICT' };
    }

    const outbox = toPublicScanDispatchOutboxRecord(rearmed);
    return {
      status: 'REARMED',
      outbox,
      jobId: outbox.jobId,
    };
  };

  if (externalSession) {
    return await execute(externalSession);
  }

  return await runInTransaction(execute);
}

export interface FailQueuedScanOnDispatchExhaustedInput {
  scanId: string;
  organizationId?: string;
  projectId?: string;
  dispatchGeneration?: number;
  now?: Date;
}

export type FailQueuedScanOnDispatchExhaustedResult =
  | {
      status: 'FAILED_EXHAUSTED';
      scan: PublicScanRecord;
      outbox: PublicScanDispatchOutboxRecord;
    }
  | {
      status: 'CANCELLED';
      scan: PublicScanRecord;
      outbox: PublicScanDispatchOutboxRecord;
    }
  | {
      status: 'ALREADY_TERMINAL';
      scan: PublicScanRecord;
      outbox: PublicScanDispatchOutboxRecord;
    }
  | {
      status: 'NOT_ELIGIBLE';
      scan: PublicScanRecord;
      outbox: PublicScanDispatchOutboxRecord;
    }
  | { status: 'NOT_FOUND' };

/**
 * Transactionally fails an eligible, unleased `QUEUED` scan when its dispatch outbox has
 * reached `EXHAUSTED`, suppressing the outbox cleanly in the same transaction.
 *
 * Security & concurrency guarantees:
 * - Preserves terminal states (`COMPLETED`, `FAILED`, `CANCELLED`, `PREPARED`) and never
 *   overwrites an existing or pending cancellation.
 * - Refuses to fail scans that are already leased (`lease !== null`) or active in `ACQUIRING` /
 *   `IN_PROGRESS`, and enforces tenant scoping across `Scan` and `ScanDispatchOutbox`.
 * - Safe and idempotent on repeated invocations.
 */
export async function failQueuedScanOnDispatchExhausted(
  input: FailQueuedScanOnDispatchExhaustedInput,
  externalSession?: ClientSession
): Promise<FailQueuedScanOnDispatchExhaustedResult> {
  if (!isValidObjectId(input.scanId)) {
    throw new ScanLifecycleError('Invalid scan ObjectId identifier', 'INVALID_SCAN_IDENTIFIER');
  }
  assertOptionalTenantFilters(input);
  const expectedGeneration =
    input.dispatchGeneration !== undefined
      ? assertValidGeneration(input.dispatchGeneration)
      : undefined;
  const now = input.now ?? new Date();

  const execute = async (
    session: ClientSession
  ): Promise<FailQueuedScanOnDispatchExhaustedResult> => {
    const existingOutbox = await applyOptionalSession(
      ScanDispatchOutboxModel.findOne({ scanId: input.scanId }),
      session
    );
    if (!existingOutbox || !matchesTenantScope(existingOutbox, input)) {
      return { status: 'NOT_FOUND' };
    }

    const existingScan = await applyOptionalSession(
      ScanModel.findOne({
        _id: input.scanId,
        organizationId: existingOutbox.organizationId,
        projectId: existingOutbox.projectId,
      }),
      session
    );
    if (!existingScan) {
      return { status: 'NOT_FOUND' };
    }

    const generationMatches =
      expectedGeneration === undefined || existingOutbox.dispatchGeneration === expectedGeneration;

    if (isTerminalScanLifecycleStatus(existingScan.status) || !existingScan.isActive) {
      let finalOutbox = toPublicScanDispatchOutboxRecord(existingOutbox);
      if (existingOutbox.state !== OutboxDispatchStateValue.SUPPRESSED && generationMatches) {
        const suppressed = await suppressScanDispatchOutboxInSession(
          {
            scanId: input.scanId,
            dispatchGeneration: expectedGeneration,
            now,
          },
          session
        );
        if (suppressed.status === 'SUPPRESSED') {
          finalOutbox = suppressed.outbox;
        }
      }
      return {
        status: 'ALREADY_TERMINAL',
        scan: toPublicScanRecord(existingScan),
        outbox: finalOutbox,
      };
    }

    if (existingOutbox.state !== OutboxDispatchStateValue.EXHAUSTED || !generationMatches) {
      return {
        status: 'NOT_ELIGIBLE',
        scan: toPublicScanRecord(existingScan),
        outbox: toPublicScanDispatchOutboxRecord(existingOutbox),
      };
    }

    if (existingScan.status !== ScanLifecycleStatusValue.QUEUED || existingScan.lease !== null) {
      return {
        status: 'NOT_ELIGIBLE',
        scan: toPublicScanRecord(existingScan),
        outbox: toPublicScanDispatchOutboxRecord(existingOutbox),
      };
    }

    // Never overwrite a pending cancellation on an exhausted QUEUED scan; honor cancellation cleanly.
    if (
      existingScan.cancellation?.requestedAt !== null &&
      existingScan.cancellation?.requestedAt !== undefined
    ) {
      const cancelledScan = await ScanModel.findOneAndUpdate(
        {
          _id: input.scanId,
          organizationId: existingOutbox.organizationId,
          projectId: existingOutbox.projectId,
          status: ScanLifecycleStatusValue.QUEUED,
          isActive: true,
          lease: null,
          'cancellation.requestedAt': { $ne: null },
        },
        {
          $set: {
            status: ScanLifecycleStatusValue.CANCELLED,
            isActive: false,
            cancelledAt: now,
            lease: null,
          },
        },
        {
          returnDocument: 'after',
          runValidators: true,
          session,
        }
      );

      if (!cancelledScan) {
        return {
          status: 'NOT_ELIGIBLE',
          scan: toPublicScanRecord(existingScan),
          outbox: toPublicScanDispatchOutboxRecord(existingOutbox),
        };
      }

      const suppressed = await suppressScanDispatchOutboxInSession(
        {
          scanId: input.scanId,
          dispatchGeneration: existingOutbox.dispatchGeneration,
          now,
        },
        session
      );
      if (suppressed.status !== 'SUPPRESSED') {
        throw new TransactionConflictRollback(
          'Concurrent outbox update conflicted with exhausted scan cancellation'
        );
      }

      return {
        status: 'CANCELLED',
        scan: toPublicScanRecord(cancelledScan),
        outbox: suppressed.outbox,
      };
    }

    const failedScan = await ScanModel.findOneAndUpdate(
      {
        _id: input.scanId,
        organizationId: existingOutbox.organizationId,
        projectId: existingOutbox.projectId,
        status: ScanLifecycleStatusValue.QUEUED,
        isActive: true,
        lease: null,
        'cancellation.requestedAt': null,
      },
      {
        $set: {
          status: ScanLifecycleStatusValue.FAILED,
          isActive: false,
          failedAt: now,
          failureCode: ScanFailureCodeValue.BROKER_UNAVAILABLE,
          failureMessage: buildDispatchExhaustedFailureMessage(existingOutbox.lastError),
          lease: null,
        },
      },
      {
        returnDocument: 'after',
        runValidators: true,
        session,
      }
    );

    if (!failedScan) {
      return {
        status: 'NOT_ELIGIBLE',
        scan: toPublicScanRecord(existingScan),
        outbox: toPublicScanDispatchOutboxRecord(existingOutbox),
      };
    }

    const suppressedOutbox = await ScanDispatchOutboxModel.findOneAndUpdate(
      {
        scanId: input.scanId,
        organizationId: existingOutbox.organizationId,
        projectId: existingOutbox.projectId,
        state: OutboxDispatchStateValue.EXHAUSTED,
        dispatchGeneration: existingOutbox.dispatchGeneration,
      },
      {
        $set: {
          state: OutboxDispatchStateValue.SUPPRESSED,
          suppressedAt: now,
          dispatchedAt: null,
          exhaustedAt: null,
          claimToken: null,
        },
      },
      {
        returnDocument: 'after',
        runValidators: true,
        session,
      }
    );

    if (!suppressedOutbox) {
      throw new TransactionConflictRollback(
        'Concurrent outbox update aborted exhausted scan failure finalization'
      );
    }

    return {
      status: 'FAILED_EXHAUSTED',
      scan: toPublicScanRecord(failedScan),
      outbox: toPublicScanDispatchOutboxRecord(suppressedOutbox),
    };
  };

  if (externalSession) {
    return await execute(externalSession);
  }

  try {
    return await runInTransaction(execute);
  } catch (error) {
    if (error instanceof TransactionConflictRollback) {
      const [latestScan, latestOutbox] = await Promise.all([
        ScanModel.findOne({ _id: input.scanId }),
        ScanDispatchOutboxModel.findOne({ scanId: input.scanId }),
      ]);
      if (
        latestScan &&
        latestOutbox &&
        matchesTenantScope(latestOutbox, input) &&
        latestScan.organizationId.toString() === latestOutbox.organizationId.toString() &&
        latestScan.projectId.toString() === latestOutbox.projectId.toString()
      ) {
        if (isTerminalScanLifecycleStatus(latestScan.status) || !latestScan.isActive) {
          return {
            status: 'ALREADY_TERMINAL',
            scan: toPublicScanRecord(latestScan),
            outbox: toPublicScanDispatchOutboxRecord(latestOutbox),
          };
        }
        return {
          status: 'NOT_ELIGIBLE',
          scan: toPublicScanRecord(latestScan),
          outbox: toPublicScanDispatchOutboxRecord(latestOutbox),
        };
      }
      return { status: 'NOT_FOUND' };
    }
    throw error;
  }
}

export interface ReconcileActiveScanWithPendingOutboxInput {
  scanId: string;
  organizationId?: string;
  projectId?: string;
  expectedGeneration?: number;
  expectedClaimToken?: string;
  now?: Date;
}

export type ReconcileActiveScanWithPendingOutboxResult =
  | {
      status: 'RECONCILED_DISPATCHED';
      scan: PublicScanRecord;
      outbox: PublicScanDispatchOutboxRecord;
    }
  | {
      status: 'ALREADY_DISPATCHED';
      scan: PublicScanRecord;
      outbox: PublicScanDispatchOutboxRecord;
    }
  | { status: 'STALE_CLAIM' }
  | { status: 'STALE_GENERATION' }
  | {
      status: 'NOT_ELIGIBLE';
      scan: PublicScanRecord;
      outbox: PublicScanDispatchOutboxRecord;
    }
  | { status: 'NOT_FOUND' };

/**
 * Reconciles the post-enqueue crash scenario where a dispatcher enqueued a job, crashed before
 * calling `markScanDispatchSucceeded`, and an active worker claimed the scan (`ACQUIRING` /
 * `IN_PROGRESS` with a valid unexpired lease).
 *
 * Transitions `PENDING -> DISPATCHED` (clearing `claimToken`) inside a fenced transaction that
 * increments `Scan.dispatchRevision` without altering or invalidating the active worker lease.
 */
export async function reconcileActiveScanWithPendingOutbox(
  input: ReconcileActiveScanWithPendingOutboxInput,
  externalSession?: ClientSession
): Promise<ReconcileActiveScanWithPendingOutboxResult> {
  if (!isValidObjectId(input.scanId)) {
    throw new ScanLifecycleError('Invalid scan ObjectId identifier', 'INVALID_SCAN_IDENTIFIER');
  }
  assertOptionalTenantFilters(input);
  const expectedGeneration =
    input.expectedGeneration !== undefined
      ? assertValidGeneration(input.expectedGeneration)
      : undefined;
  const expectedClaimToken =
    input.expectedClaimToken !== undefined
      ? assertValidClaimToken(input.expectedClaimToken)
      : undefined;
  const now = input.now ?? new Date();

  const execute = async (
    session: ClientSession
  ): Promise<ReconcileActiveScanWithPendingOutboxResult> => {
    const outboxQuery = ScanDispatchOutboxModel.findOne({ scanId: input.scanId });
    const outboxSelected = selectClaimTokenQuery(outboxQuery);
    const existingOutbox = await applyOptionalSession(outboxSelected, session);

    if (!existingOutbox || !matchesTenantScope(existingOutbox, input)) {
      return { status: 'NOT_FOUND' };
    }

    if (
      expectedGeneration !== undefined &&
      existingOutbox.dispatchGeneration !== expectedGeneration
    ) {
      return { status: 'STALE_GENERATION' };
    }

    if (expectedClaimToken !== undefined) {
      if (existingOutbox.state !== OutboxDispatchStateValue.PENDING) {
        return { status: 'STALE_GENERATION' };
      }
      if (
        typeof existingOutbox.claimToken !== 'string' ||
        !constantTimeTokenMatch(existingOutbox.claimToken, expectedClaimToken)
      ) {
        return { status: 'STALE_CLAIM' };
      }
    }

    const existingScan = await applyOptionalSession(
      ScanModel.findOne({
        _id: input.scanId,
        organizationId: existingOutbox.organizationId,
        projectId: existingOutbox.projectId,
      }),
      session
    );
    if (!existingScan) {
      return { status: 'NOT_FOUND' };
    }

    const isActivelyLeased =
      existingScan.isActive === true &&
      (existingScan.status === ScanLifecycleStatusValue.ACQUIRING ||
        existingScan.status === ScanLifecycleStatusValue.IN_PROGRESS) &&
      existingScan.lease !== null &&
      existingScan.lease !== undefined &&
      existingScan.lease.expiresAt instanceof Date &&
      existingScan.lease.expiresAt.getTime() > now.getTime();

    if (!isActivelyLeased) {
      return {
        status: 'NOT_ELIGIBLE',
        scan: toPublicScanRecord(existingScan),
        outbox: toPublicScanDispatchOutboxRecord(existingOutbox),
      };
    }

    if (existingOutbox.state === OutboxDispatchStateValue.DISPATCHED) {
      return {
        status: 'ALREADY_DISPATCHED',
        scan: toPublicScanRecord(existingScan),
        outbox: toPublicScanDispatchOutboxRecord(existingOutbox),
      };
    }

    const allowedOutboxStates =
      expectedClaimToken !== undefined
        ? [OutboxDispatchStateValue.PENDING]
        : [OutboxDispatchStateValue.PENDING, OutboxDispatchStateValue.EXHAUSTED];

    if (
      !allowedOutboxStates.includes(existingOutbox.state as (typeof allowedOutboxStates)[number])
    ) {
      return {
        status: 'NOT_ELIGIBLE',
        scan: toPublicScanRecord(existingScan),
        outbox: toPublicScanDispatchOutboxRecord(existingOutbox),
      };
    }

    // Write-fence the active leased scan without modifying its status, lease token, or expiry
    // so concurrent releaseScanLeaseForRetry or completion transitions trigger WriteConflict.
    const fencedScan = await ScanModel.findOneAndUpdate(
      {
        _id: input.scanId,
        organizationId: existingOutbox.organizationId,
        projectId: existingOutbox.projectId,
        status: {
          $in: [ScanLifecycleStatusValue.ACQUIRING, ScanLifecycleStatusValue.IN_PROGRESS],
        },
        isActive: true,
        lease: { $ne: null },
        'lease.expiresAt': { $gt: now },
      },
      {
        $inc: {
          dispatchRevision: 1,
        },
      },
      {
        returnDocument: 'after',
        session,
      }
    );

    if (!fencedScan) {
      return {
        status: 'NOT_ELIGIBLE',
        scan: toPublicScanRecord(existingScan),
        outbox: toPublicScanDispatchOutboxRecord(existingOutbox),
      };
    }

    const outboxFilter: Record<string, unknown> = {
      scanId: input.scanId,
      organizationId: existingOutbox.organizationId,
      projectId: existingOutbox.projectId,
      state:
        expectedClaimToken !== undefined
          ? OutboxDispatchStateValue.PENDING
          : { $in: [OutboxDispatchStateValue.PENDING, OutboxDispatchStateValue.EXHAUSTED] },
      dispatchGeneration: existingOutbox.dispatchGeneration,
    };
    if (expectedClaimToken !== undefined) {
      outboxFilter.claimToken = expectedClaimToken;
    }

    const updatedOutbox = await ScanDispatchOutboxModel.findOneAndUpdate(
      outboxFilter,
      {
        $set: {
          state: OutboxDispatchStateValue.DISPATCHED,
          dispatchedAt: now,
          suppressedAt: null,
          exhaustedAt: null,
          lastError: null,
          claimToken: null,
        },
      },
      {
        returnDocument: 'after',
        runValidators: true,
        session,
      }
    );

    if (!updatedOutbox) {
      throw new TransactionConflictRollback(
        'Concurrent outbox update aborted active scan reconciliation'
      );
    }

    return {
      status: 'RECONCILED_DISPATCHED',
      scan: toPublicScanRecord(fencedScan),
      outbox: toPublicScanDispatchOutboxRecord(updatedOutbox),
    };
  };

  if (externalSession) {
    return await execute(externalSession);
  }

  try {
    return await runInTransaction(execute);
  } catch (error) {
    if (error instanceof TransactionConflictRollback) {
      const latestOutbox = await selectClaimTokenQuery(
        ScanDispatchOutboxModel.findOne({ scanId: input.scanId })
      );
      if (!latestOutbox || !matchesTenantScope(latestOutbox, input)) {
        return { status: 'NOT_FOUND' };
      }
      if (
        expectedGeneration !== undefined &&
        latestOutbox.dispatchGeneration !== expectedGeneration
      ) {
        return { status: 'STALE_GENERATION' };
      }
      if (expectedClaimToken !== undefined) {
        if (latestOutbox.state !== OutboxDispatchStateValue.PENDING) {
          return { status: 'STALE_GENERATION' };
        }
        if (
          typeof latestOutbox.claimToken !== 'string' ||
          !constantTimeTokenMatch(latestOutbox.claimToken, expectedClaimToken)
        ) {
          return { status: 'STALE_CLAIM' };
        }
      }
      const latestScan = await ScanModel.findOne({
        _id: input.scanId,
        organizationId: latestOutbox.organizationId,
        projectId: latestOutbox.projectId,
      });
      if (!latestScan) {
        return { status: 'NOT_FOUND' };
      }
      if (latestOutbox.state === OutboxDispatchStateValue.DISPATCHED) {
        return {
          status: 'ALREADY_DISPATCHED',
          scan: toPublicScanRecord(latestScan),
          outbox: toPublicScanDispatchOutboxRecord(latestOutbox),
        };
      }
      return {
        status: 'NOT_ELIGIBLE',
        scan: toPublicScanRecord(latestScan),
        outbox: toPublicScanDispatchOutboxRecord(latestOutbox),
      };
    }
    throw error;
  }
}

export interface RecoverExpiredScanLeaseAndOutboxInput {
  scanId: string;
  organizationId: string;
  projectId: string;
  expectedGeneration?: number;
  nextAttemptAt?: Date;
  now?: Date;
}

export type RecoverExpiredScanLeaseAndOutboxResult =
  | {
      status: 'REQUEUED_AND_REARMED';
      scan: PublicScanRecord;
      outbox: PublicScanDispatchOutboxRecord;
      jobId: string;
    }
  | {
      status: 'FINALIZED_CANCELLED';
      scan: PublicScanRecord;
      outbox: PublicScanDispatchOutboxRecord | null;
    }
  | {
      status: 'FINALIZED_EXHAUSTED';
      scan: PublicScanRecord;
      outbox: PublicScanDispatchOutboxRecord | null;
    }
  | {
      status: 'ALREADY_HANDLED';
      scan: PublicScanRecord | null;
      outbox: PublicScanDispatchOutboxRecord | null;
    }
  | {
      status: 'STALE_OR_CONFLICT';
      scan: PublicScanRecord | null;
      outbox: PublicScanDispatchOutboxRecord | null;
    };

/**
 * Coordinates expired active Scan lease recovery (`ACQUIRING` / `IN_PROGRESS`) with its associated
 * `ScanDispatchOutbox` inside one MongoDB transaction:
 * - Cancelled or attempt-exhausted expired scans are finalized terminally (`CANCELLED` / `FAILED`)
 *   with their outbox atomically `SUPPRESSED`.
 * - Recoverable expired scans are requeued to `QUEUED` (clearing the expired lease token so stale
 *   workers are permanently fenced) AND their outbox is atomically re-armed to `dispatchGeneration + 1`
 *   in the same transaction so a crash can never leave Scan and outbox contradictory.
 */
export async function recoverExpiredScanLeaseAndOutbox(
  input: RecoverExpiredScanLeaseAndOutboxInput,
  externalSession?: ClientSession
): Promise<RecoverExpiredScanLeaseAndOutboxResult> {
  if (
    !isValidObjectId(input.organizationId) ||
    !isValidObjectId(input.projectId) ||
    !isValidObjectId(input.scanId)
  ) {
    throw new ScanLifecycleError(
      'Invalid tenant or scan ObjectId identifier',
      'INVALID_SCAN_IDENTIFIER'
    );
  }
  const expectedGeneration =
    input.expectedGeneration !== undefined
      ? assertValidGeneration(input.expectedGeneration)
      : undefined;
  const now = input.now ?? new Date();
  const nextAttemptAt = input.nextAttemptAt ?? now;

  const execute = async (
    session: ClientSession
  ): Promise<RecoverExpiredScanLeaseAndOutboxResult> => {
    const existingOutbox = await applyOptionalSession(
      ScanDispatchOutboxModel.findOne({ scanId: input.scanId }),
      session
    );

    if (
      existingOutbox &&
      (existingOutbox.organizationId.toString() !== input.organizationId ||
        existingOutbox.projectId.toString() !== input.projectId)
    ) {
      return {
        status: 'STALE_OR_CONFLICT',
        scan: null,
        outbox: null,
      };
    }

    if (
      expectedGeneration !== undefined &&
      (!existingOutbox || existingOutbox.dispatchGeneration !== expectedGeneration)
    ) {
      const currentScan = await findScanByIdInOrganization(
        {
          scanId: input.scanId,
          organizationId: input.organizationId,
          projectId: input.projectId,
        },
        session
      );
      return {
        status: 'STALE_OR_CONFLICT',
        scan: currentScan,
        outbox: existingOutbox ? toPublicScanDispatchOutboxRecord(existingOutbox) : null,
      };
    }

    const recovery = await recoverExpiredScanLeaseCandidate(
      {
        scanId: input.scanId,
        organizationId: input.organizationId,
        projectId: input.projectId,
        now,
      },
      session
    );

    if (recovery.status === 'FINALIZED_CANCELLED') {
      const updatedOutbox = await applyOptionalSession(
        ScanDispatchOutboxModel.findOne({ scanId: input.scanId }),
        session
      );
      return {
        status: 'FINALIZED_CANCELLED',
        scan: recovery.scan,
        outbox: updatedOutbox ? toPublicScanDispatchOutboxRecord(updatedOutbox) : null,
      };
    }

    if (recovery.status === 'FINALIZED_EXHAUSTED') {
      const updatedOutbox = await applyOptionalSession(
        ScanDispatchOutboxModel.findOne({ scanId: input.scanId }),
        session
      );
      return {
        status: 'FINALIZED_EXHAUSTED',
        scan: recovery.scan,
        outbox: updatedOutbox ? toPublicScanDispatchOutboxRecord(updatedOutbox) : null,
      };
    }

    if (recovery.status === 'ALREADY_HANDLED') {
      return {
        status: 'ALREADY_HANDLED',
        scan: recovery.scan,
        outbox: existingOutbox ? toPublicScanDispatchOutboxRecord(existingOutbox) : null,
      };
    }

    // REQUEUED_FOR_RECOVERY: outbox must exist and re-arm inside this exact transaction.
    if (!existingOutbox) {
      throw new TransactionConflictRollback(
        'Cannot requeue expired scan without a corresponding dispatch outbox record'
      );
    }

    const rearmRes = await rearmScanDispatchOutbox(
      {
        scanId: input.scanId,
        expectedGeneration: expectedGeneration ?? existingOutbox.dispatchGeneration,
        nextAttemptAt,
        resetRecoveryAttempts: true,
        now,
      },
      session
    );

    if (rearmRes.status === 'REARMED') {
      return {
        status: 'REQUEUED_AND_REARMED',
        scan: recovery.scan,
        outbox: rearmRes.outbox,
        jobId: rearmRes.jobId,
      };
    }

    throw new TransactionConflictRollback(
      `Outbox rearm failed during atomic lease recovery (${rearmRes.status})`
    );
  };

  if (externalSession) {
    return await execute(externalSession);
  }

  try {
    return await runInTransaction(execute);
  } catch (error) {
    if (error instanceof TransactionConflictRollback) {
      const [latestScan, latestOutbox] = await Promise.all([
        findScanByIdInOrganization({
          scanId: input.scanId,
          organizationId: input.organizationId,
          projectId: input.projectId,
        }),
        ScanDispatchOutboxModel.findOne({ scanId: input.scanId }),
      ]);
      const scopedOutbox =
        latestOutbox &&
        latestOutbox.organizationId.toString() === input.organizationId &&
        latestOutbox.projectId.toString() === input.projectId
          ? toPublicScanDispatchOutboxRecord(latestOutbox)
          : null;
      return {
        status: 'STALE_OR_CONFLICT',
        scan: latestScan,
        outbox: scopedOutbox,
      };
    }
    throw error;
  }
}

/**
 * Queries bounded `PENDING` outbox entries that still hold an active `claimToken` whose claim
 * window has expired (`nextAttemptAt <= now`) and `attempts < MAX_OUTBOX_ATTEMPTS`, never exposing
 * `claimToken`.
 */
export async function findExpiredClaimedScanDispatchOutboxCandidates(
  input: {
    limit?: number;
    now?: Date;
  } = {}
): Promise<PublicScanDispatchOutboxRecord[]> {
  const limit = Math.min(Math.max(Math.trunc(input.limit ?? 50), 1), 100);
  const now = input.now ?? new Date();

  const docs = await ScanDispatchOutboxModel.find({
    state: OutboxDispatchStateValue.PENDING,
    nextAttemptAt: { $lte: now },
    attempts: { $lt: MAX_OUTBOX_ATTEMPTS },
    claimToken: { $ne: null },
  })
    .sort({ nextAttemptAt: 1 })
    .limit(limit);

  return docs.map(toPublicScanDispatchOutboxRecord);
}

export type RecoverExpiredPendingOutboxClaimResult =
  | { status: 'RECOVERED_CLAIM'; outbox: PublicScanDispatchOutboxRecord }
  | { status: 'RECONCILED_DISPATCHED'; outbox: PublicScanDispatchOutboxRecord }
  | { status: 'SUPPRESSED'; outbox: PublicScanDispatchOutboxRecord }
  | { status: 'STALE_OR_CONFLICT' }
  | { status: 'NOT_FOUND' };

/**
 * Transactionally recovers an expired `PENDING` outbox claim (`claimToken !== null` and
 * `nextAttemptAt <= now`) within `dispatchGeneration`:
 * - Suppresses the outbox if the `Scan` is terminal, inactive, or cancelled.
 * - Reconciles `PENDING -> DISPATCHED` if an active worker already holds an unexpired lease.
 * - Otherwise clears the expired `claimToken` on a `QUEUED` scan without burning `attempts`,
 *   fencing out any stale dispatcher holding the expired token.
 */
export async function recoverExpiredPendingOutboxClaim(
  input: {
    scanId: string;
    dispatchGeneration: number;
    now?: Date;
  },
  externalSession?: ClientSession
): Promise<RecoverExpiredPendingOutboxClaimResult> {
  if (!isValidObjectId(input.scanId)) {
    throw new ScanLifecycleError('Invalid scan ObjectId identifier', 'INVALID_SCAN_IDENTIFIER');
  }
  const generation = assertValidGeneration(input.dispatchGeneration);
  const now = input.now ?? new Date();

  const execute = async (
    session: ClientSession
  ): Promise<RecoverExpiredPendingOutboxClaimResult> => {
    const outboxQuery = ScanDispatchOutboxModel.findOne({ scanId: input.scanId });
    const existingOutbox = await applyOptionalSession(selectClaimTokenQuery(outboxQuery), session);
    if (!existingOutbox) {
      return { status: 'NOT_FOUND' };
    }

    if (
      existingOutbox.state !== OutboxDispatchStateValue.PENDING ||
      existingOutbox.dispatchGeneration !== generation ||
      existingOutbox.attempts >= MAX_OUTBOX_ATTEMPTS ||
      existingOutbox.nextAttemptAt.getTime() > now.getTime() ||
      typeof existingOutbox.claimToken !== 'string'
    ) {
      return { status: 'STALE_OR_CONFLICT' };
    }

    const existingScan = await applyOptionalSession(
      ScanModel.findOne({
        _id: input.scanId,
        organizationId: existingOutbox.organizationId,
        projectId: existingOutbox.projectId,
      }),
      session
    );

    if (
      !existingScan ||
      !existingScan.isActive ||
      isTerminalScanLifecycleStatus(existingScan.status) ||
      (existingScan.cancellation?.requestedAt !== null &&
        existingScan.cancellation?.requestedAt !== undefined)
    ) {
      const suppressed = await suppressScanDispatchOutboxInSession(
        {
          scanId: input.scanId,
          dispatchGeneration: generation,
          now,
        },
        session
      );
      if (suppressed.status === 'SUPPRESSED') {
        return { status: 'SUPPRESSED', outbox: suppressed.outbox };
      }
      return { status: 'STALE_OR_CONFLICT' };
    }

    const isActivelyLeased =
      (existingScan.status === ScanLifecycleStatusValue.ACQUIRING ||
        existingScan.status === ScanLifecycleStatusValue.IN_PROGRESS) &&
      existingScan.lease !== null &&
      existingScan.lease !== undefined &&
      existingScan.lease.expiresAt instanceof Date &&
      existingScan.lease.expiresAt.getTime() > now.getTime();

    if (isActivelyLeased) {
      const reconciled = await reconcileActiveScanWithPendingOutbox(
        {
          scanId: input.scanId,
          organizationId: existingOutbox.organizationId.toString(),
          projectId: existingOutbox.projectId.toString(),
          expectedGeneration: generation,
          now,
        },
        session
      );
      if (reconciled.status === 'RECONCILED_DISPATCHED') {
        return { status: 'RECONCILED_DISPATCHED', outbox: reconciled.outbox };
      }
      return { status: 'STALE_OR_CONFLICT' };
    }

    if (existingScan.status !== ScanLifecycleStatusValue.QUEUED) {
      return { status: 'STALE_OR_CONFLICT' };
    }

    const fencedScan = await ScanModel.findOneAndUpdate(
      {
        _id: input.scanId,
        organizationId: existingOutbox.organizationId,
        projectId: existingOutbox.projectId,
        status: ScanLifecycleStatusValue.QUEUED,
        isActive: true,
        'cancellation.requestedAt': null,
      },
      {
        $inc: {
          dispatchRevision: 1,
        },
      },
      {
        returnDocument: 'after',
        session,
      }
    );

    if (!fencedScan) {
      return { status: 'STALE_OR_CONFLICT' };
    }

    const recovered = await ScanDispatchOutboxModel.findOneAndUpdate(
      {
        scanId: input.scanId,
        state: OutboxDispatchStateValue.PENDING,
        dispatchGeneration: generation,
        nextAttemptAt: { $lte: now },
        attempts: { $lt: MAX_OUTBOX_ATTEMPTS },
        claimToken: { $ne: null },
      },
      {
        $set: {
          claimToken: null,
          lastError: 'Expired dispatch claim recovered by reconciler',
        },
      },
      {
        returnDocument: 'after',
        runValidators: true,
        session,
      }
    );

    if (!recovered) {
      throw new TransactionConflictRollback(
        'Concurrent outbox update aborted expired claim recovery'
      );
    }

    return {
      status: 'RECOVERED_CLAIM',
      outbox: toPublicScanDispatchOutboxRecord(recovered),
    };
  };

  if (externalSession) {
    return await execute(externalSession);
  }

  try {
    return await runInTransaction(execute);
  } catch (error) {
    if (error instanceof TransactionConflictRollback) {
      return { status: 'STALE_OR_CONFLICT' };
    }
    throw error;
  }
}

export interface ActiveLeasedScanCursor {
  leaseExpiresAt: Date;
  scanId: string;
}

/**
 * Queries a bounded page of active, unexpired leased scans (`ACQUIRING` / `IN_PROGRESS`) whose
 * outbox record is still `PENDING`, using keyset pagination on `('lease.expiresAt', _id)` so
 * earlier healthy active scans cannot permanently starve later inconsistent outbox records.
 */
export async function findActiveLeasedScansWithPendingOutboxCandidates(
  input: {
    limit?: number;
    now?: Date;
    after?: ActiveLeasedScanCursor | null;
    onCursorAdvance?: (nextCursor: ActiveLeasedScanCursor | null) => void;
  } = {}
): Promise<PublicScanDispatchOutboxRecord[]> {
  const limit = Math.min(Math.max(Math.trunc(input.limit ?? 50), 1), 100);
  const now = input.now ?? new Date();
  if (input.after && !isValidObjectId(input.after.scanId)) {
    throw new ScanLifecycleError(
      'Invalid cursor scan ObjectId identifier',
      'INVALID_SCAN_IDENTIFIER'
    );
  }

  const scanFilter: Record<string, unknown> = {
    isActive: true,
    status: { $in: [ScanLifecycleStatusValue.ACQUIRING, ScanLifecycleStatusValue.IN_PROGRESS] },
    'lease.expiresAt': { $gt: now },
  };
  if (input.after) {
    scanFilter.$or = [
      { 'lease.expiresAt': { $gt: input.after.leaseExpiresAt } },
      { 'lease.expiresAt': input.after.leaseExpiresAt, _id: { $gt: input.after.scanId } },
    ];
  }

  const activeScans = await ScanModel.find(scanFilter)
    .select('_id lease.expiresAt')
    .sort({ 'lease.expiresAt': 1, _id: 1 })
    .limit(limit)
    .lean();

  if (input.onCursorAdvance) {
    if (activeScans.length < limit) {
      input.onCursorAdvance(null);
    } else {
      const last = activeScans[activeScans.length - 1]!;
      const lastExpiresAt = last.lease?.expiresAt;
      input.onCursorAdvance(
        lastExpiresAt instanceof Date
          ? { leaseExpiresAt: lastExpiresAt, scanId: last._id.toString() }
          : null
      );
    }
  }

  if (activeScans.length === 0) {
    return [];
  }

  const scanIds = activeScans.map((scan) => scan._id);
  const pendingOutboxes = await ScanDispatchOutboxModel.find({
    scanId: { $in: scanIds },
    state: OutboxDispatchStateValue.PENDING,
  }).limit(limit);

  return pendingOutboxes.map(toPublicScanDispatchOutboxRecord);
}

export interface DispatchedOutboxCursor {
  dispatchedAt: Date;
  id: string;
}

export interface DispatchedOutboxScanCandidate {
  outbox: PublicScanDispatchOutboxRecord;
  scan: {
    status: string;
    isActive: boolean;
    cancellationRequestedAt: Date | null;
    hasLease: boolean;
    attemptCount: number;
    maxAttempts: number;
  } | null;
}

/**
 * Queries a bounded page of `DISPATCHED` outbox records dispatched on or before `dispatchedBefore`
 * using keyset pagination on `(dispatchedAt, _id)` so healthy active/queued scans cannot permanently
 * starve newer scans, paired with minimal authoritative `Scan` state.
 */
export async function findDispatchedScanOutboxWithScanStatusCandidates(
  input: {
    limit?: number;
    dispatchedBefore?: Date;
    after?: DispatchedOutboxCursor | null;
  } = {}
): Promise<DispatchedOutboxScanCandidate[]> {
  const limit = Math.min(Math.max(Math.trunc(input.limit ?? 50), 1), 100);
  const dispatchedBefore = input.dispatchedBefore ?? new Date();
  if (input.after && !isValidObjectId(input.after.id)) {
    throw new ScanLifecycleError(
      'Invalid cursor outbox ObjectId identifier',
      'INVALID_SCAN_IDENTIFIER'
    );
  }

  const outboxFilter: Record<string, unknown> = {
    state: OutboxDispatchStateValue.DISPATCHED,
    dispatchedAt: { $lte: dispatchedBefore },
  };
  if (input.after) {
    outboxFilter.$or = [
      { dispatchedAt: { $gt: input.after.dispatchedAt } },
      { dispatchedAt: input.after.dispatchedAt, _id: { $gt: input.after.id } },
    ];
  }

  const outboxDocs = await ScanDispatchOutboxModel.find(outboxFilter)
    .sort({ dispatchedAt: 1, _id: 1 })
    .limit(limit);

  if (outboxDocs.length === 0) {
    return [];
  }

  const scanIds = outboxDocs.map((doc) => doc.scanId);
  const scanDocs = await ScanModel.find({ _id: { $in: scanIds } })
    .select(
      '_id organizationId projectId status isActive cancellation.requestedAt attemptCount maxAttempts lease.expiresAt'
    )
    .lean();

  const scanById = new Map(scanDocs.map((doc) => [doc._id.toString(), doc]));

  return outboxDocs.map((outboxDoc) => {
    const outbox = toPublicScanDispatchOutboxRecord(outboxDoc);
    const scanDoc = scanById.get(outbox.scanId);
    if (
      !scanDoc ||
      scanDoc.organizationId.toString() !== outbox.organizationId ||
      scanDoc.projectId.toString() !== outbox.projectId
    ) {
      return { outbox, scan: null };
    }
    return {
      outbox,
      scan: {
        status: scanDoc.status,
        isActive: scanDoc.isActive === true,
        cancellationRequestedAt: scanDoc.cancellation?.requestedAt ?? null,
        hasLease: scanDoc.lease !== null && scanDoc.lease !== undefined,
        attemptCount: scanDoc.attemptCount,
        maxAttempts: scanDoc.maxAttempts,
      },
    };
  });
}

/**
 * Queries a bounded page of `PENDING` outbox records that have attempted enqueueing at least once
 * (`attempts >= 1`) using `_id` keyset pagination, paired with authoritative `Scan` state so
 * Pass E can detect dead (`failed`/`completed`) deterministic BullMQ jobs without waiting for
 * 25 dispatch retries.
 */
export async function findAttemptedPendingOutboxWithScanStatusCandidates(
  input: {
    limit?: number;
    afterId?: string | null;
  } = {}
): Promise<DispatchedOutboxScanCandidate[]> {
  const limit = Math.min(Math.max(Math.trunc(input.limit ?? 50), 1), 100);
  if (input.afterId && !isValidObjectId(input.afterId)) {
    throw new ScanLifecycleError(
      'Invalid cursor outbox ObjectId identifier',
      'INVALID_SCAN_IDENTIFIER'
    );
  }

  const outboxFilter: Record<string, unknown> = {
    state: OutboxDispatchStateValue.PENDING,
    attempts: { $gte: 1 },
  };
  if (input.afterId) {
    outboxFilter._id = { $gt: input.afterId };
  }

  const outboxDocs = await ScanDispatchOutboxModel.find(outboxFilter).sort({ _id: 1 }).limit(limit);
  if (outboxDocs.length === 0) {
    return [];
  }

  const scanIds = outboxDocs.map((doc) => doc.scanId);
  const scanDocs = await ScanModel.find({ _id: { $in: scanIds } })
    .select(
      '_id organizationId projectId status isActive cancellation.requestedAt attemptCount maxAttempts lease.expiresAt'
    )
    .lean();

  const scanById = new Map(scanDocs.map((doc) => [doc._id.toString(), doc]));

  return outboxDocs.map((outboxDoc) => {
    const outbox = toPublicScanDispatchOutboxRecord(outboxDoc);
    const scanDoc = scanById.get(outbox.scanId);
    if (
      !scanDoc ||
      scanDoc.organizationId.toString() !== outbox.organizationId ||
      scanDoc.projectId.toString() !== outbox.projectId
    ) {
      return { outbox, scan: null };
    }
    return {
      outbox,
      scan: {
        status: scanDoc.status,
        isActive: scanDoc.isActive === true,
        cancellationRequestedAt: scanDoc.cancellation?.requestedAt ?? null,
        hasLease: scanDoc.lease !== null && scanDoc.lease !== undefined,
        attemptCount: scanDoc.attemptCount,
        maxAttempts: scanDoc.maxAttempts,
      },
    };
  });
}

export type RearmOrExhaustMissingJobOutboxResult =
  | { status: 'REARMED'; outbox: PublicScanDispatchOutboxRecord; jobId: string }
  | {
      status: 'EXHAUSTED_FAILED';
      scan: PublicScanRecord;
      outbox: PublicScanDispatchOutboxRecord;
    }
  | { status: 'SUPPRESSED_TERMINAL'; outbox: PublicScanDispatchOutboxRecord | null }
  | { status: 'STALE_OR_CONFLICT' }
  | { status: 'NOT_FOUND' };

/**
 * Atomically recovers a `DISPATCHED` outbox record whose BullMQ job is missing or dead within a
 * bounded pre-lease recovery budget (`recoveryAttempts < maxRecoveryAttempts`):
 * - Within budget: write-fences `Scan`, increments `recoveryAttempts` and `dispatchGeneration`,
 *   and resets outbox to `PENDING` (`attempts: 0`) for re-dispatch.
 * - Budget exhausted: atomically fails the unleased `QUEUED` scan (`BROKER_UNAVAILABLE`) and
 *   suppresses the outbox (`SUPPRESSED`) so poisoned pre-lease jobs cannot loop forever.
 * - Preserves cancellations, active leases, terminal states, and generation fencing.
 */
export async function rearmOrExhaustMissingJobOutbox(
  input: {
    scanId: string;
    expectedGeneration: number;
    maxRecoveryAttempts?: number;
    allowPendingWithAttempts?: boolean;
    reason?: string;
    now?: Date;
  },
  externalSession?: ClientSession
): Promise<RearmOrExhaustMissingJobOutboxResult> {
  if (!isValidObjectId(input.scanId)) {
    throw new ScanLifecycleError('Invalid scan ObjectId identifier', 'INVALID_SCAN_IDENTIFIER');
  }
  const expectedGeneration = assertValidGeneration(input.expectedGeneration);
  const maxRecoveryAttempts = Math.min(
    Math.max(Math.trunc(input.maxRecoveryAttempts ?? MAX_MISSING_JOB_RECOVERY_ATTEMPTS), 1),
    25
  );
  const now = input.now ?? new Date();
  const safeReason = sanitizeErrorSummary(
    input.reason && input.reason.trim().length > 0
      ? input.reason
      : 'BullMQ job missing or dead before worker lease acquisition'
  );

  const execute = async (session: ClientSession): Promise<RearmOrExhaustMissingJobOutboxResult> => {
    const existingOutbox = await applyOptionalSession(
      ScanDispatchOutboxModel.findOne({ scanId: input.scanId }),
      session
    );
    if (!existingOutbox) {
      return { status: 'NOT_FOUND' };
    }

    const isEligibleState =
      existingOutbox.state === OutboxDispatchStateValue.DISPATCHED ||
      (input.allowPendingWithAttempts === true &&
        existingOutbox.state === OutboxDispatchStateValue.PENDING &&
        existingOutbox.attempts >= 1);

    if (!isEligibleState || existingOutbox.dispatchGeneration !== expectedGeneration) {
      return { status: 'STALE_OR_CONFLICT' };
    }

    const existingScan = await applyOptionalSession(
      ScanModel.findOne({
        _id: input.scanId,
        organizationId: existingOutbox.organizationId,
        projectId: existingOutbox.projectId,
      }),
      session
    );
    if (!existingScan) {
      return { status: 'NOT_FOUND' };
    }

    if (isTerminalScanLifecycleStatus(existingScan.status) || !existingScan.isActive) {
      const sup = await suppressScanDispatchOutboxInSession(
        { scanId: input.scanId, dispatchGeneration: expectedGeneration, now },
        session
      );
      return {
        status: 'SUPPRESSED_TERMINAL',
        outbox:
          sup.status === 'SUPPRESSED'
            ? sup.outbox
            : toPublicScanDispatchOutboxRecord(existingOutbox),
      };
    }

    if (
      existingScan.cancellation?.requestedAt !== null &&
      existingScan.cancellation?.requestedAt !== undefined
    ) {
      if (existingScan.status === ScanLifecycleStatusValue.QUEUED && existingScan.lease === null) {
        await ScanModel.findOneAndUpdate(
          {
            _id: input.scanId,
            organizationId: existingOutbox.organizationId,
            projectId: existingOutbox.projectId,
            status: ScanLifecycleStatusValue.QUEUED,
            isActive: true,
            lease: null,
            'cancellation.requestedAt': { $ne: null },
          },
          {
            $set: {
              status: ScanLifecycleStatusValue.CANCELLED,
              isActive: false,
              cancelledAt: now,
              lease: null,
            },
          },
          { returnDocument: 'after', runValidators: true, session }
        );
      }
      const sup = await suppressScanDispatchOutboxInSession(
        { scanId: input.scanId, dispatchGeneration: expectedGeneration, now },
        session
      );
      return {
        status: 'SUPPRESSED_TERMINAL',
        outbox:
          sup.status === 'SUPPRESSED'
            ? sup.outbox
            : toPublicScanDispatchOutboxRecord(existingOutbox),
      };
    }

    if (
      existingScan.status !== ScanLifecycleStatusValue.QUEUED ||
      existingScan.lease !== null ||
      existingScan.attemptCount >= existingScan.maxAttempts
    ) {
      return { status: 'STALE_OR_CONFLICT' };
    }

    const currentRecoveryAttempts = existingOutbox.recoveryAttempts ?? 0;

    if (currentRecoveryAttempts < maxRecoveryAttempts) {
      if (expectedGeneration >= MAX_DISPATCH_GENERATION) {
        throw new ScanLifecycleError(
          `dispatchGeneration cannot exceed ${MAX_DISPATCH_GENERATION}`,
          'INVALID_DISPATCH_GENERATION'
        );
      }

      const fencedScan = await ScanModel.findOneAndUpdate(
        {
          _id: input.scanId,
          organizationId: existingOutbox.organizationId,
          projectId: existingOutbox.projectId,
          status: ScanLifecycleStatusValue.QUEUED,
          isActive: true,
          lease: null,
          'cancellation.requestedAt': null,
          $expr: { $lt: ['$attemptCount', '$maxAttempts'] },
        },
        {
          $inc: { dispatchRevision: 1 },
        },
        { returnDocument: 'after', session }
      );

      if (!fencedScan) {
        return { status: 'STALE_OR_CONFLICT' };
      }

      const rearmed = await ScanDispatchOutboxModel.findOneAndUpdate(
        {
          scanId: input.scanId,
          state: existingOutbox.state,
          dispatchGeneration: expectedGeneration,
          recoveryAttempts: { $lt: maxRecoveryAttempts },
        },
        {
          $set: {
            state: OutboxDispatchStateValue.PENDING,
            attempts: 0,
            nextAttemptAt: now,
            dispatchedAt: null,
            suppressedAt: null,
            exhaustedAt: null,
            lastError: safeReason,
            claimToken: null,
          },
          $inc: {
            dispatchGeneration: 1,
            recoveryAttempts: 1,
          },
        },
        { returnDocument: 'after', runValidators: true, session }
      );

      if (!rearmed) {
        throw new TransactionConflictRollback(
          'Concurrent outbox update aborted bounded missing-job re-arm'
        );
      }

      const outbox = toPublicScanDispatchOutboxRecord(rearmed);
      return {
        status: 'REARMED',
        outbox,
        jobId: outbox.jobId,
      };
    }

    const failedScan = await ScanModel.findOneAndUpdate(
      {
        _id: input.scanId,
        organizationId: existingOutbox.organizationId,
        projectId: existingOutbox.projectId,
        status: ScanLifecycleStatusValue.QUEUED,
        isActive: true,
        lease: null,
        'cancellation.requestedAt': null,
      },
      {
        $set: {
          status: ScanLifecycleStatusValue.FAILED,
          isActive: false,
          failedAt: now,
          failureCode: ScanFailureCodeValue.BROKER_UNAVAILABLE,
          failureMessage: sanitizeErrorSummary(
            `Scan dispatch recovery exhausted after ${currentRecoveryAttempts} pre-lease missing/dead queue job recoveries: ${safeReason}`
          ),
          lease: null,
        },
      },
      { returnDocument: 'after', runValidators: true, session }
    );

    if (!failedScan) {
      return { status: 'STALE_OR_CONFLICT' };
    }

    const suppressedOutbox = await ScanDispatchOutboxModel.findOneAndUpdate(
      {
        scanId: input.scanId,
        organizationId: existingOutbox.organizationId,
        projectId: existingOutbox.projectId,
        state: existingOutbox.state,
        dispatchGeneration: expectedGeneration,
        recoveryAttempts: { $gte: maxRecoveryAttempts },
      },
      {
        $set: {
          state: OutboxDispatchStateValue.SUPPRESSED,
          suppressedAt: now,
          dispatchedAt: null,
          exhaustedAt: null,
          lastError: safeReason,
          claimToken: null,
        },
      },
      { returnDocument: 'after', runValidators: true, session }
    );

    if (!suppressedOutbox) {
      throw new TransactionConflictRollback(
        'Concurrent outbox update aborted missing-job recovery exhaustion'
      );
    }

    return {
      status: 'EXHAUSTED_FAILED',
      scan: toPublicScanRecord(failedScan),
      outbox: toPublicScanDispatchOutboxRecord(suppressedOutbox),
    };
  };

  if (externalSession) {
    return await execute(externalSession);
  }

  try {
    return await runInTransaction(execute);
  } catch (error) {
    if (error instanceof TransactionConflictRollback) {
      return { status: 'STALE_OR_CONFLICT' };
    }
    throw error;
  }
}
