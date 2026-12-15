import type { NormalizedFindingPersistenceInput, ScannerStageSummary } from '@vibeshield/types';
import type { SupportedScannerName, WorkerConfig } from '../config/env.js';
import { formatSafeWorkerMessage, type WorkerLogger } from '../utils/logger.js';
import { gitleaksAdapter } from './gitleaks-adapter.js';
import { osvAdapter } from './osv-adapter.js';
import { defaultScannerCommandExecutor } from './scanner-runner.js';
import { semgrepAdapter } from './semgrep-adapter.js';
import { trivyAdapter } from './trivy-adapter.js';
import {
  ScannerExecutionError,
  type ScannerAdapter,
  type ScannerCommandExecutor,
} from './types.js';

export * from './types.js';
export * from './diagnostics.js';
export * from './docker-paths.js';
export * from './scanner-runner.js';
export * from './trivy-ephemeral-db.js';
export * from './semgrep-adapter.js';
export * from './gitleaks-adapter.js';
export * from './trivy-adapter.js';
export * from './osv-adapter.js';

const DEFAULT_ADAPTERS_MAP: Record<SupportedScannerName, ScannerAdapter> = {
  semgrep: semgrepAdapter,
  gitleaks: gitleaksAdapter,
  trivy: trivyAdapter,
  osv: osvAdapter,
};

export function createDefaultScannerAdapters(
  enabledScanners: readonly SupportedScannerName[] = ['semgrep', 'gitleaks', 'trivy', 'osv']
): ScannerAdapter[] {
  return enabledScanners
    .map((name) => DEFAULT_ADAPTERS_MAP[name])
    .filter((adapter): adapter is ScannerAdapter => Boolean(adapter));
}

export interface RunScannerPipelineOptions {
  workspacePath: string;
  config: WorkerConfig;
  signal: AbortSignal;
  logger: WorkerLogger;
  adapters?: readonly ScannerAdapter[];
  executor?: ScannerCommandExecutor;
  onStagesUpdated?: (stages: readonly ScannerStageSummary[]) => Promise<void>;
  now?: () => Date;
  secretsToRedact?: readonly string[];
}

export interface RunScannerPipelineResult {
  status: 'COMPLETED' | 'FAILED' | 'ABORTED';
  stages: ScannerStageSummary[];
  findings: NormalizedFindingPersistenceInput[];
  failureMessage?: string;
  retryable?: boolean;
}

function isRetryableScannerErrorCode(code: string): boolean {
  return code === 'SCANNER_TIMEOUT' || code === 'SCANNER_DB_UNAVAILABLE';
}

/**
 * Executes all configured scanner adapters sequentially inside the active scan lease,
 * reporting live stage transitions and never fabricating success if any stage fails.
 */
export async function runScannerPipeline(
  options: RunScannerPipelineOptions
): Promise<RunScannerPipelineResult> {
  const now = options.now ?? (() => new Date());
  const adapters =
    options.adapters ??
    createDefaultScannerAdapters(
      options.config.enabledScanners ?? ['semgrep', 'gitleaks', 'trivy', 'osv']
    );
  const executor = options.executor ?? defaultScannerCommandExecutor;
  const secretsToRedact = options.secretsToRedact ?? [];

  const stages: ScannerStageSummary[] = adapters.map((adapter) => ({
    scannerName: adapter.scannerName,
    category: adapter.category,
    status: 'PENDING',
    scannerVersion: null,
    startedAt: null,
    finishedAt: null,
    findingCount: 0,
    failureCode: null,
  }));

  const findings: NormalizedFindingPersistenceInput[] = [];

  for (let i = 0; i < adapters.length; i += 1) {
    const adapter = adapters[i]!;
    if (options.signal.aborted) {
      for (let j = i; j < stages.length; j += 1) {
        stages[j] = {
          ...stages[j]!,
          status: 'CANCELLED',
          finishedAt: now(),
          failureCode: 'SCANNER_ABORTED',
        };
      }
      if (options.onStagesUpdated) {
        await options.onStagesUpdated(stages).catch(() => undefined);
      }
      return {
        status: 'ABORTED',
        stages,
        findings,
      };
    }

    const stageStartedAt = now();
    stages[i] = {
      ...stages[i]!,
      status: 'RUNNING',
      startedAt: stageStartedAt,
    };

    if (options.onStagesUpdated) {
      await options.onStagesUpdated(stages);
    }

    options.logger.info('Starting security scanner stage.', {
      scannerName: adapter.scannerName,
      category: adapter.category,
      executionMode: options.config.scannerExecutionMode ?? 'docker',
    });

    try {
      const stageResult = await adapter.run({
        workspacePath: options.workspacePath,
        config: options.config,
        signal: options.signal,
        logger: options.logger,
        executor,
        now,
      });

      stages[i] = stageResult.stage;
      findings.push(...stageResult.findings);

      const durationMs = Math.max(0, now().getTime() - stageStartedAt.getTime());
      options.logger.info('Completed security scanner stage.', {
        scannerName: adapter.scannerName,
        findingCount: stageResult.findings.length,
        scannerVersion: stageResult.stage.scannerVersion,
        durationMs,
      });

      if (options.onStagesUpdated) {
        await options.onStagesUpdated(stages);
      }
    } catch (error) {
      const finishedAt = now();

      if (
        options.signal.aborted ||
        (error instanceof ScannerExecutionError && error.code === 'SCANNER_ABORTED')
      ) {
        stages[i] = {
          ...stages[i]!,
          status: 'CANCELLED',
          finishedAt,
          failureCode: 'SCANNER_ABORTED',
        };
        for (let j = i + 1; j < stages.length; j += 1) {
          stages[j] = {
            ...stages[j]!,
            status: 'CANCELLED',
            finishedAt,
            failureCode: 'SCANNER_ABORTED',
          };
        }
        if (options.onStagesUpdated) {
          await options.onStagesUpdated(stages).catch(() => undefined);
        }
        return {
          status: 'ABORTED',
          stages,
          findings,
        };
      }

      const errorCode =
        error instanceof ScannerExecutionError ? error.code : 'SCANNER_EXECUTION_FAILED';
      const safeMessage = formatSafeWorkerMessage(error, secretsToRedact).slice(0, 500);

      stages[i] = {
        ...stages[i]!,
        status: errorCode === 'SCANNER_TIMEOUT' ? 'TIMED_OUT' : 'FAILED',
        finishedAt,
        failureCode: errorCode,
      };
      for (let j = i + 1; j < stages.length; j += 1) {
        stages[j] = {
          ...stages[j]!,
          status: 'SKIPPED',
          finishedAt,
          failureCode: 'PRIOR_STAGE_FAILED',
        };
      }

      const durationMs = Math.max(0, finishedAt.getTime() - stageStartedAt.getTime());
      options.logger.error('Security scanner stage failed.', {
        scannerName: adapter.scannerName,
        failureCode: errorCode,
        timedOut: errorCode === 'SCANNER_TIMEOUT',
        durationMs,
        error: safeMessage,
      });

      if (options.onStagesUpdated) {
        await options.onStagesUpdated(stages).catch(() => undefined);
      }

      return {
        status: 'FAILED',
        stages,
        findings,
        failureMessage: safeMessage,
        retryable: isRetryableScannerErrorCode(errorCode),
      };
    }
  }

  return {
    status: 'COMPLETED',
    stages,
    findings,
  };
}
