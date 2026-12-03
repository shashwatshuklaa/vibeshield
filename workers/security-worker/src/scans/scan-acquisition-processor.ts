import { randomUUID } from 'node:crypto';
import { readdir } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  cancelScanWithLease,
  claimQueuedScanForAcquisition,
  completeScanWithLease,
  failScanWithLease,
  findScanByIdInOrganization,
  loadScanExecutionTarget,
  releaseScanLeaseForRetry,
  renewScanWorkerLease,
  transitionScanToInProgress,
} from '@vibeshield/database';
import {
  extractRedisUrlPassword,
  UnrecoverableError,
  type Job,
  type ScanQueueJobPayload,
} from '@vibeshield/queue';
import {
  ScanFailureCodeValue,
  type ScanFailureCode,
  type ScanLifecycleStatus,
} from '@vibeshield/types';
import {
  ArchiveExtractionError,
  cleanupWorkspaceDirectory,
  DEFAULT_WORKSPACE_ROOT_DIRNAME,
  extractRepositoryArchive,
  WORKSPACE_DIR_PREFIX,
  type ArchiveExtractionLimits,
  type ExtractedWorkspaceHandle,
  type ExtractionMetadata,
} from '../acquisition/archive-extractor.js';
import {
  createInternalAcquisitionClient,
  InternalAcquisitionError,
  requireInternalAcquisitionConfig,
  type InternalAcquisitionClient,
} from '../acquisition/internal-acquisition-client.js';
import type { WorkerConfig } from '../config/env.js';
import type { SecurityScanJobProcessor } from '../runtime/security-worker.js';
import { createWorkerLogger, formatSafeWorkerMessage, type WorkerLogger } from '../utils/logger.js';

export type ScanAcquisitionProcessorResult =
  | {
      status: 'COMPLETED';
      scanId: string;
      resolvedCommitSha: string;
      metadata: ExtractionMetadata;
    }
  | {
      status: 'CANCELLED';
      scanId: string;
    }
  | {
      status: 'LEASE_LOST';
      scanId: string;
    }
  | {
      status: 'SKIPPED_TERMINAL';
      scanId: string;
      currentStatus: ScanLifecycleStatus;
    }
  | {
      status: 'SKIPPED_NOT_CLAIMABLE';
      scanId: string;
      currentStatus: ScanLifecycleStatus;
    };

export interface ScanAcquisitionLifecycleDeps {
  loadScanExecutionTarget: typeof loadScanExecutionTarget;
  claimQueuedScanForAcquisition: typeof claimQueuedScanForAcquisition;
  renewScanWorkerLease: typeof renewScanWorkerLease;
  findScanByIdInOrganization: typeof findScanByIdInOrganization;
  transitionScanToInProgress: typeof transitionScanToInProgress;
  completeScanWithLease: typeof completeScanWithLease;
  failScanWithLease: typeof failScanWithLease;
  cancelScanWithLease: typeof cancelScanWithLease;
  releaseScanLeaseForRetry: typeof releaseScanLeaseForRetry;
}

export interface CreateScanAcquisitionProcessorOptions {
  config: WorkerConfig;
  workerId?: string;
  logger?: WorkerLogger;
  shutdownSignal?: AbortSignal;
  acquisitionClient?: Pick<InternalAcquisitionClient, 'acquireRepositoryArchive'>;
  extractArchive?: typeof extractRepositoryArchive;
  extractionLimits?: Partial<ArchiveExtractionLimits>;
  lifecycle?: Partial<ScanAcquisitionLifecycleDeps>;
}

interface ClassifiedExecutionError {
  retryable: boolean;
  failureCode: ScanFailureCode;
  safeMessage: string;
}

/**
 * Generates a unique, bounded worker instance identity suitable for MongoDB lease tracking.
 */
export function createDefaultWorkerId(): string {
  const safeHost = os
    .hostname()
    .replace(/[^a-zA-Z0-9._-]/g, '-')
    .slice(0, 48);
  return `worker-${safeHost || 'host'}-${process.pid}-${randomUUID().slice(0, 8)}`.slice(0, 128);
}

/**
 * Removes orphaned `vs-ws-*` workspace directories left behind by prior crashed worker processes
 * using the hardened containment-checked `cleanupWorkspaceDirectory` helper.
 */
export async function cleanupOrphanedWorkspaces(
  workspaceParentDir: string | undefined,
  logger?: WorkerLogger
): Promise<{ removedCount: number; failedCount: number }> {
  const parentDir = path.resolve(
    workspaceParentDir ?? path.join(os.tmpdir(), DEFAULT_WORKSPACE_ROOT_DIRNAME)
  );

  let entries: string[];
  try {
    entries = await readdir(parentDir);
  } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code === 'ENOENT') {
      return { removedCount: 0, failedCount: 0 };
    }
    logger?.warn('Unable to scan worker workspace root for orphaned directories.', {
      error: formatSafeWorkerMessage(error),
    });
    return { removedCount: 0, failedCount: 1 };
  }

  let removedCount = 0;
  let failedCount = 0;

  for (const entry of entries) {
    if (!entry.startsWith(WORKSPACE_DIR_PREFIX)) {
      continue;
    }

    const candidatePath = path.join(parentDir, entry);
    try {
      const outcome = await cleanupWorkspaceDirectory(candidatePath, parentDir);
      if (!outcome.alreadyCleaned) {
        removedCount += 1;
      }
    } catch (error) {
      failedCount += 1;
      logger?.warn('Failed to clean up orphaned workspace directory.', {
        workspaceDirName: entry,
        error: formatSafeWorkerMessage(error),
      });
    }
  }

  return { removedCount, failedCount };
}

function classifyScanExecutionError(
  error: unknown,
  secretsToRedact: readonly string[]
): ClassifiedExecutionError {
  const safeMessage = formatSafeWorkerMessage(error, secretsToRedact).slice(0, 500);

  if (error instanceof ArchiveExtractionError) {
    switch (error.code) {
      case 'COMPRESSED_SIZE_EXCEEDED':
      case 'DECOMPRESSED_SIZE_EXCEEDED':
      case 'FILE_SIZE_EXCEEDED':
      case 'ENTRY_COUNT_EXCEEDED':
      case 'EXCESSIVE_ARCHIVE_METADATA':
        return {
          retryable: false,
          failureCode: ScanFailureCodeValue.ARCHIVE_TOO_LARGE,
          safeMessage,
        };
      case 'INVALID_ARCHIVE_PATH':
      case 'INCONSISTENT_ARCHIVE_ROOT':
      case 'ARCHIVE_PATH_COLLISION':
      case 'FILE_DIRECTORY_CONFLICT':
      case 'UNSUPPORTED_ENTRY_TYPE':
      case 'UNSUPPORTED_ARCHIVE_METADATA':
      case 'WORKSPACE_CONTAINMENT_ERROR':
        return {
          retryable: false,
          failureCode: ScanFailureCodeValue.ARCHIVE_SECURITY_VIOLATION,
          safeMessage,
        };
      case 'INVALID_ARCHIVE_FORMAT':
      case 'MALFORMED_ARCHIVE':
      case 'INCONSISTENT_ENTRY_SIZE':
        return {
          retryable: false,
          failureCode: ScanFailureCodeValue.ACQUISITION_FAILED,
          safeMessage,
        };
      default:
        return {
          retryable: false,
          failureCode: ScanFailureCodeValue.WORKER_INTERNAL_ERROR,
          safeMessage,
        };
    }
  }

  if (error instanceof InternalAcquisitionError) {
    switch (error.code) {
      case 'INTERNAL_API_CONNECTION_FAILED':
      case 'ACQUISITION_TIMEOUT':
        return {
          retryable: true,
          failureCode: ScanFailureCodeValue.GITHUB_UNAVAILABLE,
          safeMessage,
        };
      case 'INCOMPLETE_ARCHIVE_RESPONSE':
        return {
          retryable: true,
          failureCode: ScanFailureCodeValue.ACQUISITION_FAILED,
          safeMessage,
        };
      case 'WORKER_SHUTDOWN':
        return {
          retryable: true,
          failureCode: ScanFailureCodeValue.WORKER_INTERNAL_ERROR,
          safeMessage,
        };
      case 'UNEXPECTED_HTTP_STATUS': {
        const status = error.httpStatus;
        if (status === 429) {
          return {
            retryable: true,
            failureCode: ScanFailureCodeValue.GITHUB_RATE_LIMITED,
            safeMessage,
          };
        }
        if (status === 408 || (typeof status === 'number' && status >= 500)) {
          return {
            retryable: true,
            failureCode: ScanFailureCodeValue.GITHUB_UNAVAILABLE,
            safeMessage,
          };
        }
        if (status === 401 || status === 403) {
          return {
            retryable: false,
            failureCode: ScanFailureCodeValue.GITHUB_AUTH_FAILED,
            safeMessage,
          };
        }
        return {
          retryable: false,
          failureCode: ScanFailureCodeValue.ACQUISITION_FAILED,
          safeMessage,
        };
      }
      case 'ARCHIVE_SIZE_EXCEEDED':
        return {
          retryable: false,
          failureCode: ScanFailureCodeValue.ARCHIVE_TOO_LARGE,
          safeMessage,
        };
      case 'AUTHENTICATION_FAILED':
      case 'INVALID_CONFIGURATION':
        return {
          retryable: false,
          failureCode: ScanFailureCodeValue.WORKER_INTERNAL_ERROR,
          safeMessage,
        };
      case 'REDIRECT_REJECTED':
      case 'INVALID_RESPONSE_HEADERS':
      default:
        return {
          retryable: false,
          failureCode: ScanFailureCodeValue.ACQUISITION_FAILED,
          safeMessage,
        };
    }
  }

  return {
    retryable: true,
    failureCode: ScanFailureCodeValue.WORKER_INTERNAL_ERROR,
    safeMessage,
  };
}

function isCancellationError(error: unknown): boolean {
  if (error instanceof InternalAcquisitionError && error.code === 'ACQUISITION_CANCELLED') {
    return true;
  }
  if (error instanceof ArchiveExtractionError && error.code === 'EXTRACTION_CANCELLED') {
    return true;
  }
  return false;
}

function isShutdownError(error: unknown): boolean {
  if (error instanceof InternalAcquisitionError && error.code === 'WORKER_SHUTDOWN') {
    return true;
  }
  if (error instanceof ArchiveExtractionError && error.code === 'WORKER_SHUTDOWN') {
    return true;
  }
  return false;
}

/**
 * Creates the authoritative BullMQ scan job processor handling:
 * - Authoritative MongoDB target resolution & tenant-scoped claim fencing
 * - Lease heartbeat renewal & cancellation observation
 * - Internal API repository acquisition & defensive archive extraction
 * - Fenced `ACQUIRING -> IN_PROGRESS -> COMPLETED` / `FAILED` / `CANCELLED` transitions
 * - Authoritative retry-attempt alignment & isolated temporary workspace cleanup
 */
export function createScanAcquisitionProcessor(
  options: CreateScanAcquisitionProcessorOptions
): SecurityScanJobProcessor<ScanAcquisitionProcessorResult> {
  const { config } = options;
  const workerId = options.workerId ?? createDefaultWorkerId();
  const secretsToRedact = [
    extractRedisUrlPassword(config.redisUrl),
    config.internalWorkerAuthSecret,
  ].filter((secret): secret is string => Boolean(secret));

  const logger = options.logger ?? createWorkerLogger(config.logLevel, secretsToRedact);
  const extractArchive = options.extractArchive ?? extractRepositoryArchive;
  const lifecycle: ScanAcquisitionLifecycleDeps = {
    loadScanExecutionTarget,
    claimQueuedScanForAcquisition,
    renewScanWorkerLease,
    findScanByIdInOrganization,
    transitionScanToInProgress,
    completeScanWithLease,
    failScanWithLease,
    cancelScanWithLease,
    releaseScanLeaseForRetry,
    ...options.lifecycle,
  };

  let resolvedClient: Pick<InternalAcquisitionClient, 'acquireRepositoryArchive'> | null =
    options.acquisitionClient ?? null;

  const getAcquisitionClient = (): Pick<InternalAcquisitionClient, 'acquireRepositoryArchive'> => {
    if (resolvedClient) {
      return resolvedClient;
    }
    const validatedAcquisitionConfig = requireInternalAcquisitionConfig(config);
    resolvedClient = createInternalAcquisitionClient({
      baseUrl: validatedAcquisitionConfig.baseUrl,
      workerAuthSecret: validatedAcquisitionConfig.workerAuthSecret,
      logger,
      shutdownSignal: options.shutdownSignal,
    });
    return resolvedClient;
  };

  // Validate internal acquisition configuration eagerly unless a custom client is injected.
  if (!options.acquisitionClient) {
    requireInternalAcquisitionConfig(config);
  }

  return async (
    payload: ScanQueueJobPayload,
    _job: Job<ScanQueueJobPayload, ScanAcquisitionProcessorResult, 'scan'>
  ): Promise<ScanAcquisitionProcessorResult> => {
    const { scanId } = payload;

    const targetResult = await lifecycle.loadScanExecutionTarget(scanId);
    if (targetResult.status === 'NOT_FOUND') {
      throw new UnrecoverableError('Scan record not found.');
    }

    if (targetResult.status === 'TERMINAL') {
      logger.info('Skipping job for terminal or inactive scan.', {
        scanId,
        currentStatus: targetResult.currentStatus,
      });
      return {
        status: 'SKIPPED_TERMINAL',
        scanId,
        currentStatus: targetResult.currentStatus,
      };
    }

    if (targetResult.status === 'CANCEL_REQUESTED') {
      if (targetResult.currentStatus === 'QUEUED') {
        const cancelClaim = await lifecycle.claimQueuedScanForAcquisition({
          scanId,
          organizationId: targetResult.organizationId,
          projectId: targetResult.projectId,
          workerId,
          leaseDurationMs: config.leaseDurationMs,
        });
        if (cancelClaim.status === 'CANCELLED') {
          return { status: 'CANCELLED', scanId };
        }
      }
      return {
        status: 'SKIPPED_NOT_CLAIMABLE',
        scanId,
        currentStatus: targetResult.currentStatus,
      };
    }

    if (targetResult.status === 'INVALID_BINDING') {
      if (targetResult.currentStatus === 'QUEUED') {
        const claimForFailure = await lifecycle.claimQueuedScanForAcquisition({
          scanId,
          organizationId: targetResult.organizationId,
          projectId: targetResult.projectId,
          workerId,
          leaseDurationMs: config.leaseDurationMs,
        });
        if (claimForFailure.status === 'CLAIMED') {
          await lifecycle.failScanWithLease({
            scanId,
            organizationId: targetResult.organizationId,
            projectId: targetResult.projectId,
            leaseToken: claimForFailure.leaseToken,
            failureCode: targetResult.failureCode,
            failureMessage: targetResult.message,
          });
          throw new UnrecoverableError(targetResult.message);
        }
        if (claimForFailure.status === 'CANCELLED') {
          return { status: 'CANCELLED', scanId };
        }
      }
      return {
        status: 'SKIPPED_NOT_CLAIMABLE',
        scanId,
        currentStatus: targetResult.currentStatus,
      };
    }

    const { target } = targetResult;
    if (target.status !== 'QUEUED') {
      return {
        status: 'SKIPPED_NOT_CLAIMABLE',
        scanId,
        currentStatus: target.status,
      };
    }

    if (options.shutdownSignal?.aborted) {
      throw new Error('Worker is shutting down before claiming scan.');
    }

    const claimResult = await lifecycle.claimQueuedScanForAcquisition({
      scanId,
      organizationId: target.organizationId,
      projectId: target.projectId,
      workerId,
      leaseDurationMs: config.leaseDurationMs,
    });

    if (claimResult.status === 'NOT_FOUND') {
      throw new UnrecoverableError('Scan record disappeared before claim.');
    }
    if (claimResult.status === 'CANCELLED') {
      return { status: 'CANCELLED', scanId };
    }
    if (claimResult.status === 'NOT_CLAIMABLE') {
      return {
        status: 'SKIPPED_NOT_CLAIMABLE',
        scanId,
        currentStatus: claimResult.currentStatus,
      };
    }

    const { scan: claimedScan, leaseToken } = claimResult;
    const organizationId = target.organizationId;
    const projectId = target.projectId;
    const executionAbortController = new AbortController();

    let heartbeatTimer: ReturnType<typeof setInterval> | null = null;
    let inFlightHeartbeat: Promise<void> | null = null;
    let heartbeatStopped = false;
    let cancellationDetected = false;
    let leaseLost = false;
    let heartbeatFailed = false;
    let workspaceHandle: ExtractedWorkspaceHandle | null = null;

    const clearHeartbeatTimer = (): void => {
      if (heartbeatTimer !== null) {
        clearInterval(heartbeatTimer);
        heartbeatTimer = null;
      }
    };

    const runHeartbeatTick = async (): Promise<void> => {
      if (heartbeatStopped || cancellationDetected || leaseLost || heartbeatFailed) {
        return;
      }

      try {
        const renewal = await lifecycle.renewScanWorkerLease({
          scanId,
          organizationId,
          projectId,
          leaseToken,
          leaseDurationMs: config.leaseDurationMs,
        });

        if (renewal.status === 'CANCEL_REQUESTED') {
          cancellationDetected = true;
          clearHeartbeatTimer();
          executionAbortController.abort('cancelled');
          return;
        }

        if (renewal.status !== 'UPDATED') {
          leaseLost = true;
          clearHeartbeatTimer();
          executionAbortController.abort('lease_lost');
        }
      } catch (error) {
        heartbeatFailed = true;
        clearHeartbeatTimer();
        logger.warn('Lease heartbeat failed; aborting scan execution.', {
          scanId,
          error: formatSafeWorkerMessage(error, secretsToRedact),
        });
        executionAbortController.abort('heartbeat_failed');
      }
    };

    heartbeatTimer = setInterval(() => {
      if (heartbeatStopped || inFlightHeartbeat !== null) {
        return;
      }
      inFlightHeartbeat = runHeartbeatTick().finally(() => {
        inFlightHeartbeat = null;
      });
    }, config.heartbeatIntervalMs);
    heartbeatTimer.unref?.();

    const stopHeartbeat = async (): Promise<void> => {
      heartbeatStopped = true;
      clearHeartbeatTimer();
      if (inFlightHeartbeat) {
        await inFlightHeartbeat.catch(() => undefined);
      }
    };

    const cleanupWorkspace = async (): Promise<void> => {
      if (!workspaceHandle) {
        return;
      }
      try {
        await workspaceHandle.cleanup();
      } catch (cleanupError) {
        logger.warn('Failed to clean up temporary scan workspace.', {
          scanId,
          workspaceId: workspaceHandle.workspaceId,
          error: formatSafeWorkerMessage(cleanupError, secretsToRedact),
        });
      }
    };

    try {
      const client = getAcquisitionClient();
      const archive = await client.acquireRepositoryArchive({
        scanId,
        leaseToken,
        signal: executionAbortController.signal,
        shutdownSignal: options.shutdownSignal,
      });

      workspaceHandle = await extractArchive({
        archive,
        workspaceParentDir: config.workspaceParentDir,
        signal: executionAbortController.signal,
        shutdownSignal: options.shutdownSignal,
        limits: options.extractionLimits,
        logger,
      });

      if (cancellationDetected || executionAbortController.signal.aborted) {
        if (cancellationDetected) {
          await stopHeartbeat();
          await lifecycle.cancelScanWithLease({
            scanId,
            organizationId,
            projectId,
            leaseToken,
          });
          return { status: 'CANCELLED', scanId };
        }
        if (leaseLost) {
          return { status: 'LEASE_LOST', scanId };
        }
        throw new Error('Scan execution aborted before completion.');
      }

      const refreshedScan = await lifecycle.findScanByIdInOrganization({
        scanId,
        organizationId,
        projectId,
      });
      if (!refreshedScan) {
        leaseLost = true;
        return { status: 'LEASE_LOST', scanId };
      }
      if (refreshedScan.cancellation.requestedAt !== null) {
        cancellationDetected = true;
        await stopHeartbeat();
        await lifecycle.cancelScanWithLease({
          scanId,
          organizationId,
          projectId,
          leaseToken,
        });
        return { status: 'CANCELLED', scanId };
      }

      const resolvedCommitSha = refreshedScan.resolvedCommitSha;
      if (!resolvedCommitSha) {
        throw new InternalAcquisitionError(
          'INVALID_RESPONSE_HEADERS',
          'Resolved commit SHA was not recorded on scan during acquisition.'
        );
      }

      const inProgressResult = await lifecycle.transitionScanToInProgress({
        scanId,
        organizationId,
        projectId,
        leaseToken,
        leaseDurationMs: config.leaseDurationMs,
        acquisition: {
          resolvedCommitSha,
          compressedArchiveBytes: workspaceHandle.metadata.compressedBytes,
          extractedBytes: workspaceHandle.metadata.decompressedBytes,
          extractedFileCount: workspaceHandle.metadata.fileCount,
        },
      });

      if (inProgressResult.status === 'CANCEL_REQUESTED') {
        cancellationDetected = true;
        await stopHeartbeat();
        await lifecycle.cancelScanWithLease({
          scanId,
          organizationId,
          projectId,
          leaseToken,
        });
        return { status: 'CANCELLED', scanId };
      }

      if (inProgressResult.status !== 'UPDATED') {
        leaseLost = true;
        return { status: 'LEASE_LOST', scanId };
      }

      await stopHeartbeat();

      const completionResult = await lifecycle.completeScanWithLease({
        scanId,
        organizationId,
        projectId,
        leaseToken,
      });

      if (completionResult.status === 'CANCEL_REQUESTED') {
        await lifecycle.cancelScanWithLease({
          scanId,
          organizationId,
          projectId,
          leaseToken,
        });
        return { status: 'CANCELLED', scanId };
      }

      if (completionResult.status !== 'UPDATED') {
        leaseLost = true;
        return { status: 'LEASE_LOST', scanId };
      }

      return {
        status: 'COMPLETED',
        scanId,
        resolvedCommitSha,
        metadata: workspaceHandle.metadata,
      };
    } catch (error) {
      await stopHeartbeat();

      if (leaseLost) {
        logger.warn('Aborting scan transition because worker lease was lost.', { scanId });
        return { status: 'LEASE_LOST', scanId };
      }

      if (cancellationDetected || (!heartbeatFailed && isCancellationError(error))) {
        await lifecycle
          .cancelScanWithLease({
            scanId,
            organizationId,
            projectId,
            leaseToken,
          })
          .catch(() => undefined);
        return { status: 'CANCELLED', scanId };
      }

      const classified = heartbeatFailed
        ? {
            retryable: true,
            failureCode: ScanFailureCodeValue.WORKER_INTERNAL_ERROR,
            safeMessage: 'Scan worker lease heartbeat failed during execution.',
          }
        : options.shutdownSignal?.aborted || isShutdownError(error)
          ? {
              retryable: true,
              failureCode: ScanFailureCodeValue.WORKER_INTERNAL_ERROR,
              safeMessage: 'Scan execution interrupted by worker shutdown.',
            }
          : classifyScanExecutionError(error, secretsToRedact);

      const canRetry = classified.retryable && claimedScan.attemptCount < claimedScan.maxAttempts;

      if (canRetry) {
        const releaseResult = await lifecycle
          .releaseScanLeaseForRetry({
            scanId,
            organizationId,
            projectId,
            leaseToken,
          })
          .catch(() => null);

        if (releaseResult?.status === 'CANCEL_REQUESTED') {
          await lifecycle
            .cancelScanWithLease({
              scanId,
              organizationId,
              projectId,
              leaseToken,
            })
            .catch(() => undefined);
          return { status: 'CANCELLED', scanId };
        }

        if (releaseResult?.status === 'RELEASED') {
          throw new Error(classified.safeMessage);
        }

        if (releaseResult?.status === 'ATTEMPTS_EXHAUSTED') {
          await lifecycle
            .failScanWithLease({
              scanId,
              organizationId,
              projectId,
              leaseToken,
              failureCode: classified.failureCode,
              failureMessage: classified.safeMessage,
            })
            .catch(() => undefined);
          throw new UnrecoverableError(classified.safeMessage);
        }

        if (
          releaseResult?.status === 'STALE_OR_CONFLICT' ||
          releaseResult?.status === 'NOT_FOUND'
        ) {
          return { status: 'LEASE_LOST', scanId };
        }

        // If releaseScanLeaseForRetry itself errored (e.g. transient DB outage), allow BullMQ retry
        // while reconciler handles expired lease fallback if needed.
        throw new Error(classified.safeMessage);
      }

      const failResult = await lifecycle
        .failScanWithLease({
          scanId,
          organizationId,
          projectId,
          leaseToken,
          failureCode: classified.failureCode,
          failureMessage: classified.safeMessage,
        })
        .catch(() => null);

      if (failResult?.status === 'CANCEL_REQUESTED') {
        await lifecycle
          .cancelScanWithLease({
            scanId,
            organizationId,
            projectId,
            leaseToken,
          })
          .catch(() => undefined);
        return { status: 'CANCELLED', scanId };
      }

      throw new UnrecoverableError(classified.safeMessage);
    } finally {
      await stopHeartbeat();
      await cleanupWorkspace();
    }
  };
}
