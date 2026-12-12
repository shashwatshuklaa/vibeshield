import {
  cancelScanWithLease,
  claimQueuedScanForAcquisition,
  compareSeverityRank,
  completeScanWithLease,
  emitOrganizationSecurityNotifications,
  failScanWithLease,
  findScanByIdInOrganization,
  loadScanExecutionTarget,
  persistScanFindingsWithLease,
  releaseScanLeaseForRetry,
  renewScanWorkerLease,
  transitionScanToInProgress,
  updateScanPolicySnapshotWithLease,
  updateScanScannerStagesWithLease,
} from '@vibeshield/database';
import {
  extractRedisUrlPassword,
  UnrecoverableError,
  type Job,
  type ScanQueueJobPayload,
} from '@vibeshield/queue';
import {
  Severity,
  ScanFailureCodeValue,
  type PolicyViolationRecord,
  type ScanFailureCode,
  type ScanLifecycleStatus,
  type ScannerStageSummary,
  type ScanPolicySnapshot,
} from '@vibeshield/types';
import {
  ArchiveExtractionError,
  extractRepositoryArchive,
  type ArchiveExtractionLimits,
  type ExtractedWorkspaceHandle,
  type ExtractionMetadata,
} from '../acquisition/archive-extractor.js';
import {
  createInternalAcquisitionClient,
  InternalAcquisitionError,
  requireInternalAcquisitionConfig,
  type AcquiredRepositoryArchive,
  type InternalAcquisitionClient,
} from '../acquisition/internal-acquisition-client.js';
import type { WorkerConfig } from '../config/env.js';
import type { SecurityScanJobProcessor } from '../runtime/security-worker.js';
import {
  createDefaultScannerAdapters,
  runScannerPipeline,
  type ScannerAdapter,
  type ScannerCommandExecutor,
} from '../scanners/index.js';
import { createWorkerLogger, formatSafeWorkerMessage, type WorkerLogger } from '../utils/logger.js';
import { createDefaultWorkerId } from './scan-acquisition-processor.js';

export type SecurityScanProcessorResult =
  | {
      status: 'COMPLETED';
      scanId: string;
      resolvedCommitSha: string;
      metadata: ExtractionMetadata;
      findingCount: number;
      stages: ScannerStageSummary[];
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

export interface SecurityScanLifecycleDeps {
  loadScanExecutionTarget: typeof loadScanExecutionTarget;
  claimQueuedScanForAcquisition: typeof claimQueuedScanForAcquisition;
  findScanByIdInOrganization: typeof findScanByIdInOrganization;
  renewScanWorkerLease: typeof renewScanWorkerLease;
  transitionScanToInProgress: typeof transitionScanToInProgress;
  updateScanScannerStagesWithLease: typeof updateScanScannerStagesWithLease;
  updateScanPolicySnapshotWithLease?: typeof updateScanPolicySnapshotWithLease;
  persistScanFindingsWithLease: typeof persistScanFindingsWithLease;
  completeScanWithLease: typeof completeScanWithLease;
  failScanWithLease: typeof failScanWithLease;
  emitNotifications?: typeof emitOrganizationSecurityNotifications;
  cancelScanWithLease: typeof cancelScanWithLease;
  releaseScanLeaseForRetry: typeof releaseScanLeaseForRetry;
}

export interface CreateSecurityScanProcessorOptions {
  config: WorkerConfig;
  workerId?: string;
  workerWorkspaceDir?: string;
  logger?: WorkerLogger;
  shutdownSignal?: AbortSignal;
  acquisitionClient?: Pick<InternalAcquisitionClient, 'acquireRepositoryArchive'>;
  extractArchive?: typeof extractRepositoryArchive;
  extractionLimits?: Partial<ArchiveExtractionLimits>;
  scannerAdapters?: readonly ScannerAdapter[];
  scannerExecutor?: ScannerCommandExecutor;
  lifecycle?: Partial<SecurityScanLifecycleDeps>;
}

class ScannerPipelineFailureError extends Error {
  public readonly retryable: boolean;

  constructor(message: string, retryable: boolean) {
    super(message);
    this.name = 'ScannerPipelineFailureError';
    this.retryable = retryable;
  }
}

interface ClassifiedExecutionError {
  retryable: boolean;
  failureCode: ScanFailureCode;
  safeMessage: string;
}

function classifyExecutionError(
  error: unknown,
  secretsToRedact: readonly string[]
): ClassifiedExecutionError {
  const safeMessage = formatSafeWorkerMessage(error, secretsToRedact).slice(0, 500);

  if (error instanceof ScannerPipelineFailureError) {
    return {
      retryable: error.retryable,
      failureCode: ScanFailureCodeValue.SCANNER_EXECUTION_FAILED,
      safeMessage,
    };
  }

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
      default:
        return {
          retryable: false,
          failureCode: ScanFailureCodeValue.ACQUISITION_FAILED,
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
 * Creates the full end-to-end BullMQ security scan processor:
 * 1. Claims `QUEUED -> ACQUIRING` under a fenced worker lease + heartbeat.
 * 2. Acquires and defensively extracts the repository archive into an isolated `0700` workspace.
 * 3. Transitions `ACQUIRING -> IN_PROGRESS` with acquisition metadata and resolved commit SHA.
 * 4. Executes configured isolated security scanners (`Semgrep`, `Gitleaks`, `Trivy`, `OSV`).
 * 5. Persists normalized, redacted findings + occurrences via `persistScanFindingsWithLease`.
 * 6. Completes the scan via `completeScanWithLease` (`IN_PROGRESS -> COMPLETED`) and cleans up.
 */
export function createSecurityScanProcessor(
  options: CreateSecurityScanProcessorOptions
): SecurityScanJobProcessor<SecurityScanProcessorResult> {
  const { config } = options;
  const workerId = options.workerId ?? createDefaultWorkerId();
  const effectiveWorkspaceParentDir = options.workerWorkspaceDir ?? config.workspaceParentDir;
  const secretsToRedact = [
    extractRedisUrlPassword(config.redisUrl),
    config.internalWorkerAuthSecret,
  ].filter((secret): secret is string => Boolean(secret));

  const logger = options.logger ?? createWorkerLogger(config.logLevel, secretsToRedact);
  const extractArchive = options.extractArchive ?? extractRepositoryArchive;
  const lifecycle: SecurityScanLifecycleDeps = {
    loadScanExecutionTarget,
    claimQueuedScanForAcquisition,
    findScanByIdInOrganization,
    renewScanWorkerLease,
    transitionScanToInProgress,
    updateScanScannerStagesWithLease,
    updateScanPolicySnapshotWithLease,
    persistScanFindingsWithLease,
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

  if (!options.acquisitionClient) {
    requireInternalAcquisitionConfig(config);
  }

  return async (
    payload: ScanQueueJobPayload,
    _job: Job<ScanQueueJobPayload, SecurityScanProcessorResult, 'scan'>
  ): Promise<SecurityScanProcessorResult> => {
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
          const failResult = await lifecycle
            .failScanWithLease({
              scanId,
              organizationId: targetResult.organizationId,
              projectId: targetResult.projectId,
              leaseToken: claimForFailure.leaseToken,
              failureCode: targetResult.failureCode,
              failureMessage: targetResult.message,
            })
            .catch(() => null);

          if (failResult?.status === 'CANCEL_REQUESTED') {
            await lifecycle
              .cancelScanWithLease({
                scanId,
                organizationId: targetResult.organizationId,
                projectId: targetResult.projectId,
                leaseToken: claimForFailure.leaseToken,
              })
              .catch(() => undefined);
            return { status: 'CANCELLED', scanId };
          }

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
    let archive: AcquiredRepositoryArchive | null = null;
    let archiveExtractionCompleted = false;
    let workspaceHandle: ExtractedWorkspaceHandle | null = null;

    const clearHeartbeatTimer = (): void => {
      if (heartbeatTimer !== null) {
        clearInterval(heartbeatTimer);
        heartbeatTimer = null;
      }
    };

    const onShutdownAbort = (): void => {
      executionAbortController.abort('shutdown');
    };
    if (options.shutdownSignal) {
      options.shutdownSignal.addEventListener('abort', onShutdownAbort, { once: true });
    }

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
      if (options.shutdownSignal) {
        options.shutdownSignal.removeEventListener('abort', onShutdownAbort);
      }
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
      archive = await client.acquireRepositoryArchive({
        scanId,
        leaseToken,
        signal: executionAbortController.signal,
        shutdownSignal: options.shutdownSignal,
      });

      workspaceHandle = await extractArchive({
        archive,
        workspaceParentDir: effectiveWorkspaceParentDir,
        signal: executionAbortController.signal,
        shutdownSignal: options.shutdownSignal,
        limits: options.extractionLimits,
        logger,
      });
      archiveExtractionCompleted = true;

      if (leaseLost) {
        await stopHeartbeat();
        return { status: 'LEASE_LOST', scanId };
      }
      if (cancellationDetected) {
        await stopHeartbeat();
        await lifecycle.cancelScanWithLease({ scanId, organizationId, projectId, leaseToken });
        return { status: 'CANCELLED', scanId };
      }

      const scanAfterAcquire = await lifecycle.findScanByIdInOrganization({
        scanId,
        organizationId,
        projectId,
      });
      const resolvedCommitSha = scanAfterAcquire?.resolvedCommitSha ?? null;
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
        acquisition: {
          resolvedCommitSha,
          compressedArchiveBytes: workspaceHandle.metadata.compressedBytes,
          extractedBytes: workspaceHandle.metadata.decompressedBytes,
          extractedFileCount: workspaceHandle.metadata.fileCount,
        },
        leaseDurationMs: config.leaseDurationMs,
      });

      if (inProgressResult.status === 'CANCEL_REQUESTED') {
        await stopHeartbeat();
        await lifecycle.cancelScanWithLease({ scanId, organizationId, projectId, leaseToken });
        return { status: 'CANCELLED', scanId };
      }
      if (inProgressResult.status !== 'UPDATED') {
        await stopHeartbeat();
        leaseLost = true;
        return { status: 'LEASE_LOST', scanId };
      }

      const policySnapshot = scanAfterAcquire?.policySnapshot ?? null;
      const workerEnabledScanners = new Set(
        config.enabledScanners ?? ['semgrep', 'gitleaks', 'trivy', 'osv']
      );
      let resolvedAdapters = options.scannerAdapters;
      if (!resolvedAdapters && policySnapshot) {
        for (const requiredScanner of policySnapshot.requiredScanners) {
          if (!workerEnabledScanners.has(requiredScanner)) {
            throw new ScannerPipelineFailureError(
              `Required scanner "${requiredScanner}" is unavailable in worker configuration.`,
              false
            );
          }
        }
        const effectiveEnabled = policySnapshot.enabledScanners.filter((name) =>
          workerEnabledScanners.has(name)
        );
        if (effectiveEnabled.length === 0) {
          throw new ScannerPipelineFailureError(
            'Security policy left no enabled scanners available for execution.',
            false
          );
        }
        resolvedAdapters = createDefaultScannerAdapters(effectiveEnabled);
      }

      const pipelineResult = await runScannerPipeline({
        workspacePath: workspaceHandle.workspacePath,
        config,
        signal: executionAbortController.signal,
        logger,
        adapters: resolvedAdapters,
        executor: options.scannerExecutor,
        secretsToRedact,
        onStagesUpdated: async (stages) => {
          const stageRes = await lifecycle.updateScanScannerStagesWithLease({
            scanId,
            organizationId,
            projectId,
            leaseToken,
            expectedAttemptCount: claimedScan.attemptCount,
            stages,
          });
          if (stageRes.status === 'CANCEL_REQUESTED') {
            cancellationDetected = true;
            executionAbortController.abort('cancelled');
          } else if (stageRes.status !== 'UPDATED') {
            leaseLost = true;
            executionAbortController.abort('lease_lost');
          }
        },
      });

      await stopHeartbeat();

      if (leaseLost) {
        return { status: 'LEASE_LOST', scanId };
      }

      if (cancellationDetected) {
        await lifecycle.cancelScanWithLease({ scanId, organizationId, projectId, leaseToken });
        return { status: 'CANCELLED', scanId };
      }

      if (pipelineResult.status === 'ABORTED') {
        throw new Error('Scan execution aborted during scanner pipeline.');
      }

      if (pipelineResult.status === 'FAILED') {
        throw new ScannerPipelineFailureError(
          pipelineResult.failureMessage ?? 'Security scanner execution failed.',
          pipelineResult.retryable ?? false
        );
      }

      const persistResult = await lifecycle.persistScanFindingsWithLease({
        scanId,
        organizationId,
        projectId,
        leaseToken,
        expectedAttemptCount: claimedScan.attemptCount,
        findings: pipelineResult.findings,
      });

      if (persistResult.status === 'CANCEL_REQUESTED') {
        await lifecycle.cancelScanWithLease({ scanId, organizationId, projectId, leaseToken });
        return { status: 'CANCELLED', scanId };
      }

      if (persistResult.status !== 'PERSISTED') {
        leaseLost = true;
        return { status: 'LEASE_LOST', scanId };
      }

      if (policySnapshot && lifecycle.updateScanPolicySnapshotWithLease) {
        const postViolations: PolicyViolationRecord[] = [...policySnapshot.violations];
        for (const requiredScanner of policySnapshot.requiredScanners) {
          const stage = pipelineResult.stages.find((s) => s.scannerName === requiredScanner);
          if (!stage || stage.status !== 'COMPLETED') {
            postViolations.push({
              code: 'REQUIRED_SCANNER_FAILED',
              scannerName: requiredScanner,
              message: `Required scanner "${requiredScanner}" did not complete successfully`,
            });
          }
        }
        if (policySnapshot.blockingSeverity) {
          const blockingRank = policySnapshot.blockingSeverity;
          const blockingMatch = pipelineResult.findings.find(
            (f) => compareSeverityRank(f.severity as Severity, blockingRank) >= 0
          );
          if (blockingMatch) {
            postViolations.push({
              code: 'BLOCKING_SEVERITY_EXCEEDED',
              severity: blockingMatch.severity as Severity,
              message: `Scan detected findings at or above blocking severity ${blockingRank}`,
            });
          }
        }
        const updatedSnapshot: ScanPolicySnapshot = {
          ...policySnapshot,
          evaluationStatus:
            postViolations.length === 0
              ? 'COMPLIANT'
              : policySnapshot.enforcementMode === 'ENFORCED'
                ? 'VIOLATED'
                : 'WARNING',
          violations: postViolations,
          evaluatedAt: new Date(),
        };
        await lifecycle.updateScanPolicySnapshotWithLease({
          scanId,
          organizationId,
          projectId,
          leaseToken,
          policySnapshot: updatedSnapshot,
        });
      }

      const completeResult = await lifecycle.completeScanWithLease({
        scanId,
        organizationId,
        projectId,
        leaseToken,
      });

      if (completeResult.status === 'CANCEL_REQUESTED') {
        await lifecycle.cancelScanWithLease({ scanId, organizationId, projectId, leaseToken });
        return { status: 'CANCELLED', scanId };
      }

      if (completeResult.status !== 'UPDATED') {
        leaseLost = true;
        return { status: 'LEASE_LOST', scanId };
      }

      const emitNotifications =
        lifecycle.emitNotifications ?? emitOrganizationSecurityNotifications;
      const criticalCount = pipelineResult.findings.filter(
        (f) => f.severity === Severity.CRITICAL
      ).length;
      const highCount = pipelineResult.findings.filter((f) => f.severity === Severity.HIGH).length;
      const secretCount = pipelineResult.findings.filter((f) => f.category === 'SECRET').length;

      void emitNotifications({
        organizationId,
        eventType: 'SCAN_COMPLETED',
        category: 'SCANS',
        severity: Severity.INFO,
        priority: 'LOW',
        title: 'Security scan completed',
        message: `Scan completed with ${persistResult.persistedCount} finding(s) on ${target.requestedRef}.`,
        deduplicationKey: `scan:${scanId}:completed`,
        projectId,
        resourceType: 'SCAN',
        resourceId: scanId,
        targetHref: `/scans/${scanId}`,
      });

      if (criticalCount + highCount > 0) {
        void emitNotifications({
          organizationId,
          eventType: 'CRITICAL_HIGH_FINDINGS',
          category: 'FINDINGS',
          severity: criticalCount > 0 ? Severity.CRITICAL : Severity.HIGH,
          priority: criticalCount > 0 ? 'CRITICAL' : 'HIGH',
          title: `${criticalCount > 0 ? 'Critical' : 'High'} severity findings detected`,
          message: `Scan detected ${criticalCount} critical and ${highCount} high severity finding(s).`,
          deduplicationKey: `scan:${scanId}:critical_high`,
          projectId,
          resourceType: 'SCAN',
          resourceId: scanId,
          targetHref: `/scans/${scanId}`,
        });
      }

      if (secretCount > 0) {
        void emitNotifications({
          organizationId,
          eventType: 'NEW_SECRETS_DETECTED',
          category: 'FINDINGS',
          severity: Severity.CRITICAL,
          priority: 'CRITICAL',
          title: 'Secrets detected in repository scan',
          message: `Scan detected ${secretCount} potential secret finding(s).`,
          deduplicationKey: `scan:${scanId}:secrets`,
          projectId,
          resourceType: 'SCAN',
          resourceId: scanId,
          targetHref: `/scans/${scanId}`,
        });
      }

      return {
        status: 'COMPLETED',
        scanId,
        resolvedCommitSha,
        metadata: workspaceHandle.metadata,
        findingCount: persistResult.persistedCount,
        stages: pipelineResult.stages,
      };
    } catch (error) {
      await stopHeartbeat();

      if (leaseLost) {
        logger.warn('Aborting scan transition because worker lease was lost.', { scanId });
        return { status: 'LEASE_LOST', scanId };
      }

      if (cancellationDetected || (!heartbeatFailed && isCancellationError(error))) {
        await lifecycle
          .cancelScanWithLease({ scanId, organizationId, projectId, leaseToken })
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
          : classifyExecutionError(error, secretsToRedact);

      const canRetry = classified.retryable && claimedScan.attemptCount < claimedScan.maxAttempts;

      if (canRetry) {
        const releaseResult = await lifecycle
          .releaseScanLeaseForRetry({ scanId, organizationId, projectId, leaseToken })
          .catch(() => null);

        if (releaseResult?.status === 'CANCEL_REQUESTED') {
          await lifecycle
            .cancelScanWithLease({ scanId, organizationId, projectId, leaseToken })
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

      const emitNotifications =
        lifecycle.emitNotifications ?? emitOrganizationSecurityNotifications;
      void emitNotifications({
        organizationId,
        eventType: 'SCAN_FAILED',
        category: 'SCANS',
        severity: Severity.HIGH,
        priority: 'HIGH',
        title: 'Security scan failed',
        message: `Scan failed (${classified.failureCode}): ${classified.safeMessage}`,
        deduplicationKey: `scan:${scanId}:failed`,
        projectId,
        resourceType: 'SCAN',
        resourceId: scanId,
        targetHref: `/scans/${scanId}`,
      });

      if (failResult?.status === 'CANCEL_REQUESTED') {
        await lifecycle
          .cancelScanWithLease({ scanId, organizationId, projectId, leaseToken })
          .catch(() => undefined);
        return { status: 'CANCELLED', scanId };
      }

      throw new UnrecoverableError(classified.safeMessage);
    } finally {
      if (archive && !archiveExtractionCompleted) {
        try {
          archive.abort(options.shutdownSignal?.aborted ? 'shutdown' : 'cancelled');
        } catch {
          // Best-effort abort.
        }
      }
      await stopHeartbeat();
      await cleanupWorkspace();
    }
  };
}
