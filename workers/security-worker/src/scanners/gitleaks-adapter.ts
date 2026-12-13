import {
  FindingCategoryValue,
  FindingConfidenceValue,
  Severity,
  type NormalizedFindingPersistenceInput,
} from '@vibeshield/types';
import { verifyProvisionedScannerImage } from './diagnostics.js';
import {
  prepareDockerScannerExecutionContext,
  readScannerOutputFileOrStdout,
  type PreparedDockerScannerMounts,
} from './docker-paths.js';
import { buildIsolatedDockerRunArgs, defaultScannerCommandExecutor } from './scanner-runner.js';
import {
  boundDescription,
  boundRuleId,
  boundScannerVersion,
  boundTitle,
  buildSanitizedFindingEvidence,
  computeDeterministicFingerprint,
  normalizeScannerRelativePath,
  ScannerExecutionError,
  toNullablePositiveLine,
  type ScannerAdapter,
  type ScannerRunContext,
  type ScannerStageExecutionResult,
} from './types.js';

interface GitleaksRawFinding {
  RuleID?: unknown;
  Description?: unknown;
  File?: unknown;
  StartLine?: unknown;
  EndLine?: unknown;
  StartColumn?: unknown;
  EndColumn?: unknown;
  Match?: unknown;
  Secret?: unknown;
  Fingerprint?: unknown;
}

function inferSecretSeverity(ruleId: string): Severity {
  const lower = ruleId.toLowerCase();
  if (
    lower.includes('private-key') ||
    lower.includes('aws-access-token') ||
    lower.includes('github-pat') ||
    lower.includes('stripe-access-token') ||
    lower.includes('gcp-service-account')
  ) {
    return Severity.CRITICAL;
  }
  return Severity.HIGH;
}

/**
 * Parses and normalizes Gitleaks JSON output into `NormalizedFindingPersistenceInput[]`.
 * Never persists raw unredacted secrets: all matched excerpts pass through `buildSanitizedFindingEvidence`.
 */
export function parseGitleaksReport(
  rawStdout: string,
  workspacePath: string,
  fallbackVersion: string | null = null
): { scannerVersion: string | null; findings: NormalizedFindingPersistenceInput[] } {
  const trimmed = rawStdout.trim();
  if (trimmed.length === 0) {
    return { scannerVersion: boundScannerVersion(fallbackVersion), findings: [] };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    throw new ScannerExecutionError(
      'gitleaks',
      'SCANNER_MALFORMED_REPORT',
      'Gitleaks produced invalid JSON output.'
    );
  }

  if (!Array.isArray(parsed)) {
    throw new ScannerExecutionError(
      'gitleaks',
      'SCANNER_MALFORMED_REPORT',
      'Gitleaks JSON report must be an array.'
    );
  }

  const findings: NormalizedFindingPersistenceInput[] = [];
  for (const item of parsed as GitleaksRawFinding[]) {
    if (typeof item !== 'object' || item === null) {
      continue;
    }

    const filePath = normalizeScannerRelativePath(
      typeof item.File === 'string' ? item.File : null,
      workspacePath
    );
    if (!filePath) {
      continue;
    }

    const ruleId = boundRuleId(
      typeof item.RuleID === 'string' ? item.RuleID : null,
      'gitleaks.generic-secret'
    );
    const startLine = toNullablePositiveLine(item.StartLine);
    const endLine = toNullablePositiveLine(item.EndLine) ?? startLine;
    const startColumn = toNullablePositiveLine(item.StartColumn);
    const endColumn = toNullablePositiveLine(item.EndColumn);

    const rawDesc = typeof item.Description === 'string' ? item.Description : '';
    const title = boundTitle(rawDesc || `Exposed secret (${ruleId})`, ruleId);
    const description = boundDescription(
      rawDesc || `Gitleaks rule ${ruleId} detected potential secret material.`,
      title
    );

    const rawExcerpt =
      typeof item.Match === 'string' && item.Match.trim().length > 0
        ? item.Match
        : typeof item.Secret === 'string'
          ? item.Secret
          : null;
    const evidence = buildSanitizedFindingEvidence(rawExcerpt);

    findings.push({
      fingerprint: computeDeterministicFingerprint({
        scannerName: 'gitleaks',
        category: FindingCategoryValue.SECRET,
        ruleId,
        filePath,
        startLine,
        endLine,
        discriminator:
          typeof item.Fingerprint === 'string'
            ? item.Fingerprint
            : startColumn !== null
              ? String(startColumn)
              : null,
      }),
      scannerName: 'gitleaks',
      scannerVersion: boundScannerVersion(fallbackVersion),
      ruleId,
      category: FindingCategoryValue.SECRET,
      severity: inferSecretSeverity(ruleId),
      confidence: FindingConfidenceValue.HIGH,
      title,
      description,
      cweIds: ['CWE-798'],
      cveIds: [],
      references: [],
      location: {
        filePath,
        startLine,
        endLine,
        startColumn,
        endColumn,
      },
      evidence,
    });
  }

  return {
    scannerVersion: boundScannerVersion(fallbackVersion),
    findings,
  };
}

export const gitleaksAdapter: ScannerAdapter = {
  scannerName: 'gitleaks',
  category: FindingCategoryValue.SECRET,

  async run(context: ScannerRunContext): Promise<ScannerStageExecutionResult> {
    const now = context.now ?? (() => new Date());
    const startedAt = now();
    const mode = context.config.scannerExecutionMode ?? 'docker';
    const timeoutMs = context.config.scannerTimeoutMs ?? 180_000;
    const maxOutputBytes = context.config.scannerMaxOutputBytes ?? 16_777_216;

    const targetPath = mode === 'docker' ? '/workspace' : context.workspacePath;
    const reportPath = mode === 'docker' ? '/output/report.json' : '/dev/stdout';
    const gitleaksArgs = [
      'detect',
      '--no-git',
      '--source',
      targetPath,
      '--report-format',
      'json',
      '--report-path',
      reportPath,
      '--log-level',
      'error',
      '--redact',
      '--exit-code',
      '1',
    ];

    const configuredImage =
      context.config.scannerImages?.gitleaks ?? 'zricethezav/gitleaks:v8.21.2';
    let dockerImageRef = configuredImage;
    if (
      mode === 'docker' &&
      (context.executor === defaultScannerCommandExecutor ||
        context.config.scannerProvisionManifestPath !== undefined)
    ) {
      const verified = await verifyProvisionedScannerImage({
        scannerName: 'gitleaks',
        configuredImage,
        manifestPath: context.config.scannerProvisionManifestPath,
      });
      dockerImageRef = verified.verifiedImageRef;
    }

    let dockerMounts: PreparedDockerScannerMounts | null = null;
    let result;
    let rawReport = '';
    try {
      if (mode === 'docker') {
        dockerMounts = await prepareDockerScannerExecutionContext({
          scannerName: 'gitleaks',
          workspacePath: context.workspacePath,
          config: context.config,
          verifyRealWorkspaceOnDisk: context.executor === defaultScannerCommandExecutor,
        });
      }

      const command = mode === 'docker' ? 'docker' : 'gitleaks';
      const args =
        mode === 'docker' && dockerMounts
          ? buildIsolatedDockerRunArgs({
              image: dockerImageRef,
              workspacePath: dockerMounts.hostWorkspacePath,
              outputPath: dockerMounts.hostOutputPath,
              memory: context.config.scannerContainerMemory ?? '1024m',
              cpus: context.config.scannerContainerCpus ?? '1.0',
              pidsLimit: context.config.scannerContainerPidsLimit ?? 128,
              containerArgs: gitleaksArgs,
            })
          : gitleaksArgs;

      result = await context.executor({
        scannerName: 'gitleaks',
        command,
        args,
        cwd: context.workspacePath,
        timeoutMs,
        maxOutputBytes,
        signal: context.signal,
      });

      if (!result.aborted && !result.timedOut && (result.exitCode === 0 || result.exitCode === 1)) {
        rawReport = await readScannerOutputFileOrStdout({
          outputHandle: dockerMounts?.outputHandle ?? null,
          fallbackStdout: result.stdout,
          maxOutputBytes,
          scannerName: 'gitleaks',
        });
      }
    } finally {
      await dockerMounts?.cleanup();
    }

    if (result.aborted) {
      throw new ScannerExecutionError('gitleaks', 'SCANNER_ABORTED', 'Gitleaks execution aborted.');
    }
    if (result.timedOut) {
      throw new ScannerExecutionError(
        'gitleaks',
        'SCANNER_TIMEOUT',
        `Gitleaks timed out after ${timeoutMs}ms.`
      );
    }
    if (result.exitCode !== 0 && result.exitCode !== 1) {
      throw new ScannerExecutionError(
        'gitleaks',
        'SCANNER_EXECUTION_FAILED',
        `Gitleaks exited with code ${result.exitCode ?? 'unknown'}.`,
        result.exitCode
      );
    }

    const parsed = parseGitleaksReport(rawReport, context.workspacePath);
    const finishedAt = now();
    return {
      stage: {
        scannerName: 'gitleaks',
        category: FindingCategoryValue.SECRET,
        status: 'COMPLETED',
        scannerVersion: parsed.scannerVersion,
        startedAt,
        finishedAt,
        findingCount: parsed.findings.length,
        failureCode: null,
      },
      findings: parsed.findings,
    };
  },
};
