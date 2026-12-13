import {
  FindingCategoryValue,
  FindingConfidenceValue,
  Severity,
  type NormalizedFindingPersistenceInput,
} from '@vibeshield/types';
import { verifyOsvOfflineDb, verifyProvisionedScannerImage } from './diagnostics.js';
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
  normalizeCveIds,
  normalizeScannerRelativePath,
  sanitizeFindingReferences,
  ScannerExecutionError,
  type ScannerAdapter,
  type ScannerRunContext,
  type ScannerStageExecutionResult,
} from './types.js';

interface OsvRawVulnerability {
  id?: unknown;
  aliases?: unknown;
  summary?: unknown;
  details?: unknown;
  references?: Array<{ url?: unknown }>;
  database_specific?: {
    severity?: unknown;
  };
}

interface OsvRawPackageEntry {
  package?: {
    name?: unknown;
    version?: unknown;
    ecosystem?: unknown;
  };
  vulnerabilities?: unknown;
}

interface OsvRawSourceResult {
  source?: {
    path?: unknown;
  };
  packages?: unknown;
}

interface OsvRawReport {
  results?: unknown;
}

const CONTAINER_OSV_DB_DIR = '/osv-db';

/**
 * Parses and normalizes OSV-Scanner `--format json` output into `NormalizedFindingPersistenceInput[]`.
 */
export function parseOsvReport(
  rawStdout: string,
  workspacePath: string,
  fallbackVersion: string | null = null
): { scannerVersion: string | null; findings: NormalizedFindingPersistenceInput[] } {
  const trimmed = rawStdout.trim();
  if (trimmed.length === 0) {
    return { scannerVersion: boundScannerVersion(fallbackVersion), findings: [] };
  }

  let parsed: OsvRawReport;
  try {
    parsed = JSON.parse(trimmed) as OsvRawReport;
  } catch {
    throw new ScannerExecutionError(
      'osv',
      'SCANNER_MALFORMED_REPORT',
      'OSV-Scanner produced invalid JSON output.'
    );
  }

  if (typeof parsed !== 'object' || parsed === null) {
    throw new ScannerExecutionError(
      'osv',
      'SCANNER_MALFORMED_REPORT',
      'OSV-Scanner JSON report must be an object.'
    );
  }

  const results = parsed.results === undefined ? [] : parsed.results;
  if (!Array.isArray(results)) {
    throw new ScannerExecutionError(
      'osv',
      'SCANNER_MALFORMED_REPORT',
      'OSV-Scanner JSON report has non-array results field.'
    );
  }

  const findings: NormalizedFindingPersistenceInput[] = [];
  for (const sourceResult of results as OsvRawSourceResult[]) {
    if (typeof sourceResult !== 'object' || sourceResult === null) {
      continue;
    }

    const filePath = normalizeScannerRelativePath(
      typeof sourceResult.source?.path === 'string' ? sourceResult.source.path : null,
      workspacePath
    );
    if (!filePath || !Array.isArray(sourceResult.packages)) {
      continue;
    }

    for (const pkgEntry of sourceResult.packages as OsvRawPackageEntry[]) {
      if (
        typeof pkgEntry !== 'object' ||
        pkgEntry === null ||
        !Array.isArray(pkgEntry.vulnerabilities)
      ) {
        continue;
      }

      const pkgName =
        typeof pkgEntry.package?.name === 'string' ? pkgEntry.package.name.trim() : 'package';
      const pkgVersion =
        typeof pkgEntry.package?.version === 'string' ? pkgEntry.package.version.trim() : '';

      for (const vuln of pkgEntry.vulnerabilities as OsvRawVulnerability[]) {
        if (typeof vuln !== 'object' || vuln === null) {
          continue;
        }

        const vulnId = boundRuleId(
          typeof vuln.id === 'string' ? vuln.id : null,
          'osv.unknown-advisory'
        );
        const aliases = Array.isArray(vuln.aliases) ? vuln.aliases : [];
        const cveIds = normalizeCveIds([vulnId, ...aliases]);
        const defaultTitle = `${vulnId} in ${pkgName}${pkgVersion ? `@${pkgVersion}` : ''}`;
        const title = boundTitle(
          typeof vuln.summary === 'string' ? vuln.summary : null,
          defaultTitle
        );
        const description = boundDescription(
          typeof vuln.details === 'string'
            ? vuln.details
            : typeof vuln.summary === 'string'
              ? vuln.summary
              : null,
          defaultTitle
        );
        const severity = mapSeverityToken(
          typeof vuln.database_specific?.severity === 'string'
            ? vuln.database_specific.severity
            : null,
          Severity.MEDIUM
        );
        const refUrls = Array.isArray(vuln.references)
          ? vuln.references.map((r) => (typeof r === 'object' && r !== null ? r.url : null))
          : [];
        const evidence = buildSanitizedFindingEvidence(
          `${pkgName}@${pkgVersion || 'unknown'} (${vulnId})`
        );

        findings.push({
          fingerprint: computeDeterministicFingerprint({
            scannerName: 'osv',
            category: FindingCategoryValue.SCA,
            ruleId: vulnId,
            filePath,
            startLine: null,
            endLine: null,
            discriminator: `${pkgName}@${pkgVersion}`,
          }),
          scannerName: 'osv',
          scannerVersion: boundScannerVersion(fallbackVersion),
          ruleId: vulnId,
          category: FindingCategoryValue.SCA,
          severity,
          confidence: FindingConfidenceValue.HIGH,
          title,
          description,
          cweIds: [],
          cveIds,
          references: sanitizeFindingReferences(refUrls),
          location: {
            filePath,
            startLine: null,
            endLine: null,
            startColumn: null,
            endColumn: null,
          },
          evidence,
        });
      }
    }
  }

  return {
    scannerVersion: boundScannerVersion(fallbackVersion),
    findings,
  };
}

export const osvAdapter: ScannerAdapter = {
  scannerName: 'osv',
  category: FindingCategoryValue.SCA,

  async run(context: ScannerRunContext): Promise<ScannerStageExecutionResult> {
    const now = context.now ?? (() => new Date());
    const startedAt = now();

    if (!context.config.scannerOsvLocalDbDir) {
      throw new ScannerExecutionError(
        'osv',
        'SCANNER_DB_UNAVAILABLE',
        'Offline OSV vulnerability database directory (SCANNER_OSV_LOCAL_DB_DIR) is not configured.'
      );
    }

    if (context.executor === defaultScannerCommandExecutor) {
      const dbCheck = await verifyOsvOfflineDb(context.config.scannerOsvLocalDbDir);
      if (!dbCheck.ok) {
        throw new ScannerExecutionError(
          'osv',
          'SCANNER_DB_UNAVAILABLE',
          dbCheck.reason ?? 'OSV offline vulnerability database verification failed.'
        );
      }
    }

    const mode = context.config.scannerExecutionMode ?? 'docker';
    const timeoutMs = context.config.scannerTimeoutMs ?? 180_000;
    const maxOutputBytes = context.config.scannerMaxOutputBytes ?? 16_777_216;
    const targetPath = mode === 'docker' ? '/workspace' : context.workspacePath;

    const osvArgs = [
      'scan',
      '--format',
      'json',
      '--experimental-offline-vulnerabilities',
      ...(mode === 'docker' ? ['--output', '/output/report.json'] : []),
      '-r',
      targetPath,
    ];

    const configuredImage =
      context.config.scannerImages?.osv ?? 'ghcr.io/google/osv-scanner:v1.9.1';
    let dockerImageRef = configuredImage;
    if (
      mode === 'docker' &&
      (context.executor === defaultScannerCommandExecutor ||
        context.config.scannerProvisionManifestPath !== undefined)
    ) {
      const verified = await verifyProvisionedScannerImage({
        scannerName: 'osv',
        configuredImage,
        manifestPath: context.config.scannerProvisionManifestPath,
      });
      dockerImageRef = verified.verifiedImageRef;
    }

    let dockerMounts: PreparedDockerScannerMounts | null = null;
    let result;
    let rawReport = '';
    try {
      let hostOsvDbDir: string | undefined;
      if (mode === 'docker') {
        dockerMounts = await prepareDockerScannerExecutionContext({
          scannerName: 'osv',
          workspacePath: context.workspacePath,
          config: context.config,
          verifyRealWorkspaceOnDisk: context.executor === defaultScannerCommandExecutor,
        });
        hostOsvDbDir = translateWorkerPathToHostDockerPath({
          pathInWorker: context.config.scannerOsvLocalDbDir!,
          purpose: 'osv-db',
          config: context.config,
          scannerName: 'osv',
        });
      }

      const command = mode === 'docker' ? 'docker' : 'osv-scanner';
      const args =
        mode === 'docker' && dockerMounts && hostOsvDbDir
          ? buildIsolatedDockerRunArgs({
              image: dockerImageRef,
              workspacePath: dockerMounts.hostWorkspacePath,
              outputPath: dockerMounts.hostOutputPath,
              memory: context.config.scannerContainerMemory ?? '1024m',
              cpus: context.config.scannerContainerCpus ?? '1.0',
              pidsLimit: context.config.scannerContainerPidsLimit ?? 128,
              extraReadOnlyMounts: [
                {
                  source: hostOsvDbDir,
                  target: `${CONTAINER_OSV_DB_DIR}/osv-scanner`,
                },
              ],
              envVars: {
                HOME: '/tmp',
                XDG_CACHE_HOME: CONTAINER_OSV_DB_DIR,
              },
              containerArgs: osvArgs,
            })
          : osvArgs;

      result = await context.executor({
        scannerName: 'osv',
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
          scannerName: 'osv',
        });
      }
    } finally {
      await dockerMounts?.cleanup();
    }

    if (result.aborted) {
      throw new ScannerExecutionError('osv', 'SCANNER_ABORTED', 'OSV-Scanner execution aborted.');
    }
    if (result.timedOut) {
      throw new ScannerExecutionError(
        'osv',
        'SCANNER_TIMEOUT',
        `OSV-Scanner timed out after ${timeoutMs}ms.`
      );
    }
    // OSV-Scanner exits 0 when no vulnerabilities are found and 1 when vulnerabilities are found.
    if (result.exitCode !== 0 && result.exitCode !== 1) {
      const lowerErr = result.stderr.toLowerCase();
      if (
        lowerErr.includes('offline') ||
        lowerErr.includes('database') ||
        lowerErr.includes('local-db')
      ) {
        throw new ScannerExecutionError(
          'osv',
          'SCANNER_DB_UNAVAILABLE',
          'OSV-Scanner offline vulnerability database is unavailable.',
          result.exitCode
        );
      }
      throw new ScannerExecutionError(
        'osv',
        'SCANNER_EXECUTION_FAILED',
        `OSV-Scanner exited with code ${result.exitCode ?? 'unknown'}.`,
        result.exitCode
      );
    }

    const parsed = parseOsvReport(rawReport, context.workspacePath);
    const finishedAt = now();
    return {
      stage: {
        scannerName: 'osv',
        category: FindingCategoryValue.SCA,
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
