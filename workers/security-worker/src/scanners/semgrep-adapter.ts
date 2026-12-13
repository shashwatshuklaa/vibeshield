import {
  FindingCategoryValue,
  FindingConfidenceValue,
  Severity,
  type FindingConfidence,
  type NormalizedFindingPersistenceInput,
} from '@vibeshield/types';
import { verifyProvisionedScannerImage, verifySemgrepLocalRules } from './diagnostics.js';
import {
  prepareDockerScannerExecutionContext,
  readScannerOutputFileOrStdout,
  translateWorkerPathToHostDockerPath,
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
  mapSeverityToken,
  normalizeCweIds,
  normalizeScannerRelativePath,
  sanitizeFindingReferences,
  ScannerExecutionError,
  toNullablePositiveLine,
  type ScannerAdapter,
  type ScannerRunContext,
  type ScannerStageExecutionResult,
} from './types.js';

interface SemgrepRawResult {
  check_id?: unknown;
  path?: unknown;
  start?: { line?: unknown; col?: unknown };
  end?: { line?: unknown; col?: unknown };
  extra?: {
    message?: unknown;
    severity?: unknown;
    lines?: unknown;
    metadata?: {
      cwe?: unknown;
      references?: unknown;
      confidence?: unknown;
      shortDescription?: unknown;
    };
  };
}

interface SemgrepRawReport {
  version?: unknown;
  results?: unknown;
  errors?: unknown;
}

function mapSemgrepConfidence(raw: unknown): FindingConfidence | null {
  if (typeof raw !== 'string') {
    return null;
  }
  switch (raw.trim().toUpperCase()) {
    case 'HIGH':
      return FindingConfidenceValue.HIGH;
    case 'MEDIUM':
      return FindingConfidenceValue.MEDIUM;
    case 'LOW':
      return FindingConfidenceValue.LOW;
    default:
      return null;
  }
}

/**
 * Parses and normalizes Semgrep `--json` output into `NormalizedFindingPersistenceInput[]`.
 */
export function parseSemgrepReport(
  rawStdout: string,
  workspacePath: string,
  fallbackVersion: string | null = null
): { scannerVersion: string | null; findings: NormalizedFindingPersistenceInput[] } {
  let parsed: SemgrepRawReport;
  try {
    parsed = JSON.parse(rawStdout) as SemgrepRawReport;
  } catch {
    throw new ScannerExecutionError(
      'semgrep',
      'SCANNER_MALFORMED_REPORT',
      'Semgrep produced invalid JSON output.'
    );
  }

  if (typeof parsed !== 'object' || parsed === null || !Array.isArray(parsed.results)) {
    throw new ScannerExecutionError(
      'semgrep',
      'SCANNER_MALFORMED_REPORT',
      'Semgrep JSON report is missing a valid results array.'
    );
  }

  const scannerVersion = boundScannerVersion(
    typeof parsed.version === 'string' ? parsed.version : fallbackVersion
  );

  const findings: NormalizedFindingPersistenceInput[] = [];
  for (const item of parsed.results as SemgrepRawResult[]) {
    if (typeof item !== 'object' || item === null) {
      continue;
    }

    const filePath = normalizeScannerRelativePath(
      typeof item.path === 'string' ? item.path : null,
      workspacePath
    );
    if (!filePath) {
      continue;
    }

    const ruleId = boundRuleId(
      typeof item.check_id === 'string' ? item.check_id : null,
      'semgrep.unknown-rule'
    );
    const startLine = toNullablePositiveLine(item.start?.line);
    const endLine = toNullablePositiveLine(item.end?.line) ?? startLine;
    const startColumn = toNullablePositiveLine(item.start?.col);
    const endColumn = toNullablePositiveLine(item.end?.col);

    const extra = typeof item.extra === 'object' && item.extra !== null ? item.extra : {};
    const metadata =
      typeof extra.metadata === 'object' && extra.metadata !== null ? extra.metadata : {};

    const message = typeof extra.message === 'string' ? extra.message : '';
    const shortDesc =
      typeof metadata.shortDescription === 'string' ? metadata.shortDescription : '';
    const title = boundTitle(shortDesc || ruleId, ruleId);
    const description = boundDescription(message || shortDesc || ruleId, title);
    const severity = mapSeverityToken(
      typeof extra.severity === 'string' ? extra.severity : null,
      Severity.MEDIUM
    );
    const confidence = mapSemgrepConfidence(metadata.confidence);

    const rawCwe = Array.isArray(metadata.cwe)
      ? metadata.cwe
      : typeof metadata.cwe === 'string'
        ? [metadata.cwe]
        : [];
    const cweIds = normalizeCweIds(rawCwe);
    const references = Array.isArray(metadata.references)
      ? sanitizeFindingReferences(metadata.references)
      : [];

    const evidence = buildSanitizedFindingEvidence(
      typeof extra.lines === 'string' ? extra.lines : null
    );

    findings.push({
      fingerprint: computeDeterministicFingerprint({
        scannerName: 'semgrep',
        category: FindingCategoryValue.SAST,
        ruleId,
        filePath,
        startLine,
        endLine,
        discriminator: startColumn !== null ? String(startColumn) : null,
      }),
      scannerName: 'semgrep',
      scannerVersion,
      ruleId,
      category: FindingCategoryValue.SAST,
      severity,
      confidence,
      title,
      description,
      cweIds,
      cveIds: [],
      references,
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

  return { scannerVersion, findings };
}

export const semgrepAdapter: ScannerAdapter = {
  scannerName: 'semgrep',
  category: FindingCategoryValue.SAST,

  async run(context: ScannerRunContext): Promise<ScannerStageExecutionResult> {
    const now = context.now ?? (() => new Date());
    const startedAt = now();
    const mode = context.config.scannerExecutionMode ?? 'docker';
    const timeoutMs = context.config.scannerTimeoutMs ?? 180_000;
    const maxOutputBytes = context.config.scannerMaxOutputBytes ?? 16_777_216;

    if (mode === 'docker' && !context.config.scannerSemgrepRulesDir) {
      throw new ScannerExecutionError(
        'semgrep',
        'SCANNER_RULESET_UNAVAILABLE',
        'Local Semgrep rules directory (SCANNER_SEMGREP_RULES_DIR) is not configured for offline docker execution.'
      );
    }

    if (
      context.config.scannerSemgrepRulesDir &&
      context.executor === defaultScannerCommandExecutor
    ) {
      const check = await verifySemgrepLocalRules(context.config.scannerSemgrepRulesDir);
      if (!check.ok) {
        throw new ScannerExecutionError(
          'semgrep',
          'SCANNER_RULESET_UNAVAILABLE',
          check.reason ?? 'Local Semgrep ruleset verification failed.'
        );
      }
    }

    const ruleset =
      mode === 'docker'
        ? '/semgrep-rules'
        : (context.config.scannerSemgrepRulesDir ??
          context.config.scannerSemgrepRuleset ??
          '/semgrep-rules');

    const targetPath = mode === 'docker' ? '/workspace' : context.workspacePath;
    const semgrepArgs = [
      'scan',
      '--json',
      '--quiet',
      '--no-git-ignore',
      '--disable-version-check',
      '--metrics=off',
      '--config',
      ruleset,
      ...(mode === 'docker' ? ['--output', '/output/report.json'] : []),
      targetPath,
    ];

    const configuredImage = context.config.scannerImages?.semgrep ?? 'returntocorp/semgrep:1.99.0';
    let dockerImageRef = configuredImage;
    if (
      mode === 'docker' &&
      (context.executor === defaultScannerCommandExecutor ||
        context.config.scannerProvisionManifestPath !== undefined)
    ) {
      const verified = await verifyProvisionedScannerImage({
        scannerName: 'semgrep',
        configuredImage,
        manifestPath: context.config.scannerProvisionManifestPath,
      });
      dockerImageRef = verified.verifiedImageRef;
    }

    let dockerMounts: PreparedDockerScannerMounts | null = null;
    let result;
    let rawReport = '';
    try {
      let hostRulesDir: string | undefined;
      if (mode === 'docker') {
        dockerMounts = await prepareDockerScannerExecutionContext({
          scannerName: 'semgrep',
          workspacePath: context.workspacePath,
          config: context.config,
          verifyRealWorkspaceOnDisk: context.executor === defaultScannerCommandExecutor,
        });
        hostRulesDir = translateWorkerPathToHostDockerPath({
          pathInWorker: context.config.scannerSemgrepRulesDir!,
          purpose: 'semgrep-rules',
          config: context.config,
          scannerName: 'semgrep',
        });
      }

      const command = mode === 'docker' ? 'docker' : 'semgrep';
      const args =
        mode === 'docker' && dockerMounts && hostRulesDir
          ? buildIsolatedDockerRunArgs({
              image: dockerImageRef,
              workspacePath: dockerMounts.hostWorkspacePath,
              outputPath: dockerMounts.hostOutputPath,
              memory: context.config.scannerContainerMemory ?? '1024m',
              cpus: context.config.scannerContainerCpus ?? '1.0',
              pidsLimit: context.config.scannerContainerPidsLimit ?? 128,
              extraReadOnlyMounts: [
                {
                  source: hostRulesDir,
                  target: '/semgrep-rules',
                },
              ],
              containerArgs: ['semgrep', ...semgrepArgs],
              envVars: {
                HOME: '/tmp',
                SEMGREP_SEND_METRICS: 'off',
                SEMGREP_ENABLE_VERSION_CHECK: '0',
              },
            })
          : semgrepArgs;

      result = await context.executor({
        scannerName: 'semgrep',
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
          scannerName: 'semgrep',
        });
      }
    } finally {
      await dockerMounts?.cleanup();
    }

    if (result.aborted) {
      throw new ScannerExecutionError('semgrep', 'SCANNER_ABORTED', 'Semgrep execution aborted.');
    }
    if (result.timedOut) {
      throw new ScannerExecutionError(
        'semgrep',
        'SCANNER_TIMEOUT',
        `Semgrep timed out after ${timeoutMs}ms.`
      );
    }
    if (result.exitCode !== 0 && result.exitCode !== 1) {
      throw new ScannerExecutionError(
        'semgrep',
        'SCANNER_EXECUTION_FAILED',
        `Semgrep exited with code ${result.exitCode ?? 'unknown'}.`,
        result.exitCode
      );
    }

    const parsed = parseSemgrepReport(rawReport, context.workspacePath);
    const finishedAt = now();
    return {
      stage: {
        scannerName: 'semgrep',
        category: FindingCategoryValue.SAST,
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
