import {
  FindingCategoryValue,
  FindingConfidenceValue,
  Severity,
  type NormalizedFindingPersistenceInput,
} from '@vibeshield/types';
import { verifyProvisionedScannerImage, verifyTrivyOfflineDb } from './diagnostics.js';
import {
  prepareDockerScannerExecutionContext,
  readScannerOutputFileOrStdout,
  translateWorkerPathToHostDockerPath,
  type PreparedDockerScannerMounts,
} from './docker-paths.js';
import { buildIsolatedDockerRunArgs, defaultScannerCommandExecutor } from './scanner-runner.js';
import { prepareEphemeralTrivyDbCopy, type EphemeralTrivyDbHandle } from './trivy-ephemeral-db.js';
import {
  boundDescription,
  boundRuleId,
  boundScannerVersion,
  boundTitle,
  buildSanitizedFindingEvidence,
  computeDeterministicFingerprint,
  mapSeverityToken,
  normalizeCveIds,
  normalizeCweIds,
  normalizeScannerRelativePath,
  sanitizeFindingReferences,
  ScannerExecutionError,
  toNullablePositiveLine,
  type ScannerAdapter,
  type ScannerRunContext,
  type ScannerStageExecutionResult,
} from './types.js';

interface TrivyRawVulnerability {
  VulnerabilityID?: unknown;
  PkgName?: unknown;
  InstalledVersion?: unknown;
  FixedVersion?: unknown;
  Severity?: unknown;
  Title?: unknown;
  Description?: unknown;
  References?: unknown;
  CweIDs?: unknown;
  PrimaryURL?: unknown;
}

interface TrivyRawMisconfiguration {
  ID?: unknown;
  AVDID?: unknown;
  Title?: unknown;
  Description?: unknown;
  Message?: unknown;
  Severity?: unknown;
  PrimaryURL?: unknown;
  References?: unknown;
  CauseMetadata?: {
    StartLine?: unknown;
    EndLine?: unknown;
  };
}

interface TrivyRawResult {
  Target?: unknown;
  Vulnerabilities?: unknown;
  Misconfigurations?: unknown;
}

interface TrivyRawReport {
  ArtifactName?: unknown;
  SchemaVersion?: unknown;
  Metadata?: {
    Version?: unknown;
  };
  Results?: unknown;
}

const CONTAINER_TRIVY_CACHE_DIR = '/trivy-cache';

/**
 * Parses and normalizes Trivy `--format json` output (`Vulnerabilities` -> `SCA`,
 * `Misconfigurations` -> `IAC`) into `NormalizedFindingPersistenceInput[]`.
 */
export function parseTrivyReport(
  rawStdout: string,
  workspacePath: string,
  fallbackVersion: string | null = null
): { scannerVersion: string | null; findings: NormalizedFindingPersistenceInput[] } {
  const trimmed = rawStdout.trim();
  if (trimmed.length === 0) {
    return { scannerVersion: boundScannerVersion(fallbackVersion), findings: [] };
  }

  let parsed: TrivyRawReport;
  try {
    parsed = JSON.parse(trimmed) as TrivyRawReport;
  } catch {
    throw new ScannerExecutionError(
      'trivy',
      'SCANNER_MALFORMED_REPORT',
      'Trivy produced invalid JSON output.'
    );
  }

  if (typeof parsed !== 'object' || parsed === null) {
    throw new ScannerExecutionError(
      'trivy',
      'SCANNER_MALFORMED_REPORT',
      'Trivy JSON report must be an object.'
    );
  }

  const results = parsed.Results === undefined ? [] : parsed.Results;
  if (!Array.isArray(results)) {
    throw new ScannerExecutionError(
      'trivy',
      'SCANNER_MALFORMED_REPORT',
      'Trivy JSON report has non-array Results field.'
    );
  }

  const scannerVersion = boundScannerVersion(
    typeof parsed.Metadata?.Version === 'string' ? parsed.Metadata.Version : fallbackVersion
  );

  const findings: NormalizedFindingPersistenceInput[] = [];
  for (const rawResult of results as TrivyRawResult[]) {
    if (typeof rawResult !== 'object' || rawResult === null) {
      continue;
    }

    const filePath = normalizeScannerRelativePath(
      typeof rawResult.Target === 'string' ? rawResult.Target : null,
      workspacePath
    );
    if (!filePath) {
      continue;
    }

    if (Array.isArray(rawResult.Vulnerabilities)) {
      for (const vuln of rawResult.Vulnerabilities as TrivyRawVulnerability[]) {
        if (typeof vuln !== 'object' || vuln === null) {
          continue;
        }
        const vulnId = boundRuleId(
          typeof vuln.VulnerabilityID === 'string' ? vuln.VulnerabilityID : null,
          'trivy.unknown-vulnerability'
        );
        const pkgName = typeof vuln.PkgName === 'string' ? vuln.PkgName.trim() : 'package';
        const installed =
          typeof vuln.InstalledVersion === 'string' ? vuln.InstalledVersion.trim() : '';
        const fixed = typeof vuln.FixedVersion === 'string' ? vuln.FixedVersion.trim() : '';
        const defaultTitle = `${vulnId} in ${pkgName}${installed ? `@${installed}` : ''}`;
        const title = boundTitle(typeof vuln.Title === 'string' ? vuln.Title : null, defaultTitle);
        const description = boundDescription(
          typeof vuln.Description === 'string' ? vuln.Description : null,
          fixed ? `${defaultTitle} (fixed in ${fixed})` : defaultTitle
        );
        const cveIds = normalizeCveIds([vulnId]);
        const cweIds = Array.isArray(vuln.CweIDs) ? normalizeCweIds(vuln.CweIDs) : [];
        const rawRefs = [
          ...(typeof vuln.PrimaryURL === 'string' ? [vuln.PrimaryURL] : []),
          ...(Array.isArray(vuln.References) ? vuln.References : []),
        ];
        const evidence = buildSanitizedFindingEvidence(
          `${pkgName}@${installed || 'unknown'}${fixed ? ` -> fix: ${fixed}` : ''}`
        );

        findings.push({
          fingerprint: computeDeterministicFingerprint({
            scannerName: 'trivy',
            category: FindingCategoryValue.SCA,
            ruleId: vulnId,
            filePath,
            startLine: null,
            endLine: null,
            discriminator: `${pkgName}@${installed}`,
          }),
          scannerName: 'trivy',
          scannerVersion,
          ruleId: vulnId,
          category: FindingCategoryValue.SCA,
          severity: mapSeverityToken(
            typeof vuln.Severity === 'string' ? vuln.Severity : null,
            Severity.MEDIUM
          ),
          confidence: FindingConfidenceValue.HIGH,
          title,
          description,
          cweIds,
          cveIds,
          references: sanitizeFindingReferences(rawRefs),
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

    if (Array.isArray(rawResult.Misconfigurations)) {
      for (const misconfig of rawResult.Misconfigurations as TrivyRawMisconfiguration[]) {
        if (typeof misconfig !== 'object' || misconfig === null) {
          continue;
        }
        const rawRule =
          typeof misconfig.AVDID === 'string'
            ? misconfig.AVDID
            : typeof misconfig.ID === 'string'
              ? misconfig.ID
              : null;
        const ruleId = boundRuleId(rawRule, 'trivy.misconfiguration');
        const startLine = toNullablePositiveLine(misconfig.CauseMetadata?.StartLine);
        const endLine = toNullablePositiveLine(misconfig.CauseMetadata?.EndLine) ?? startLine;
        const title = boundTitle(
          typeof misconfig.Title === 'string' ? misconfig.Title : null,
          ruleId
        );
        const description = boundDescription(
          typeof misconfig.Description === 'string'
            ? misconfig.Description
            : typeof misconfig.Message === 'string'
              ? misconfig.Message
              : null,
          title
        );
        const rawRefs = [
          ...(typeof misconfig.PrimaryURL === 'string' ? [misconfig.PrimaryURL] : []),
          ...(Array.isArray(misconfig.References) ? misconfig.References : []),
        ];
        const evidence = buildSanitizedFindingEvidence(
          typeof misconfig.Message === 'string' ? misconfig.Message : null
        );

        findings.push({
          fingerprint: computeDeterministicFingerprint({
            scannerName: 'trivy',
            category: FindingCategoryValue.IAC,
            ruleId,
            filePath,
            startLine,
            endLine,
          }),
          scannerName: 'trivy',
          scannerVersion,
          ruleId,
          category: FindingCategoryValue.IAC,
          severity: mapSeverityToken(
            typeof misconfig.Severity === 'string' ? misconfig.Severity : null,
            Severity.MEDIUM
          ),
          confidence: FindingConfidenceValue.HIGH,
          title,
          description,
          cweIds: [],
          cveIds: [],
          references: sanitizeFindingReferences(rawRefs),
          location: {
            filePath,
            startLine,
            endLine,
            startColumn: null,
            endColumn: null,
          },
          evidence,
        });
      }
    }
  }

  return { scannerVersion, findings };
}

export const trivyAdapter: ScannerAdapter = {
  scannerName: 'trivy',
  category: FindingCategoryValue.SCA,

  async run(context: ScannerRunContext): Promise<ScannerStageExecutionResult> {
    const now = context.now ?? (() => new Date());
    const startedAt = now();

    if (!context.config.scannerTrivyCacheDir) {
      throw new ScannerExecutionError(
        'trivy',
        'SCANNER_DB_UNAVAILABLE',
        'Offline Trivy vulnerability cache directory (SCANNER_TRIVY_CACHE_DIR) is not configured.'
      );
    }

    if (context.executor === defaultScannerCommandExecutor) {
      const dbCheck = await verifyTrivyOfflineDb(context.config.scannerTrivyCacheDir);
      if (!dbCheck.ok) {
        throw new ScannerExecutionError(
          'trivy',
          'SCANNER_DB_UNAVAILABLE',
          dbCheck.reason ?? 'Trivy offline vulnerability database verification failed.'
        );
      }
    }

    const mode = context.config.scannerExecutionMode ?? 'docker';
    const timeoutMs = context.config.scannerTimeoutMs ?? 180_000;
    const maxOutputBytes = context.config.scannerMaxOutputBytes ?? 16_777_216;
    const targetPath = mode === 'docker' ? '/workspace' : context.workspacePath;
    const cacheDir =
      mode === 'docker' ? CONTAINER_TRIVY_CACHE_DIR : context.config.scannerTrivyCacheDir;

    const trivyArgs = [
      'fs',
      '--format',
      'json',
      '--scanners',
      'vuln,misconfig',
      '--offline-scan',
      '--skip-db-update',
      '--skip-java-db-update',
      '--cache-dir',
      cacheDir,
      ...(mode === 'docker' ? ['--output', '/output/report.json'] : []),
      '--exit-code',
      '0',
      '--quiet',
      targetPath,
    ];

    const configuredImage = context.config.scannerImages?.trivy ?? 'aquasec/trivy:0.58.1';
    let dockerImageRef = configuredImage;
    let ephemeralDb: EphemeralTrivyDbHandle | null = null;
    if (
      mode === 'docker' &&
      (context.executor === defaultScannerCommandExecutor ||
        context.config.scannerProvisionManifestPath !== undefined)
    ) {
      const verified = await verifyProvisionedScannerImage({
        scannerName: 'trivy',
        configuredImage,
        manifestPath: context.config.scannerProvisionManifestPath,
      });
      dockerImageRef = verified.verifiedImageRef;
    }

    let dockerMounts: PreparedDockerScannerMounts | null = null;
    let result;
    let rawReport = '';
    try {
      let hostTrivyMountPath: string | undefined;
      if (mode === 'docker') {
        dockerMounts = await prepareDockerScannerExecutionContext({
          scannerName: 'trivy',
          workspacePath: context.workspacePath,
          config: context.config,
          verifyRealWorkspaceOnDisk: context.executor === defaultScannerCommandExecutor,
        });
        if (context.executor === defaultScannerCommandExecutor) {
          ephemeralDb = await prepareEphemeralTrivyDbCopy({
            sourceCacheDir: context.config.scannerTrivyCacheDir,
            tempParentDir: context.config.workspaceParentDir,
          });
          hostTrivyMountPath = translateWorkerPathToHostDockerPath({
            pathInWorker: ephemeralDb.tempCacheDir,
            purpose: 'ephemeral-db',
            config: context.config,
            scannerName: 'trivy',
          });
        } else {
          hostTrivyMountPath = translateWorkerPathToHostDockerPath({
            pathInWorker: context.config.scannerTrivyCacheDir!,
            purpose: 'trivy-cache-ro',
            config: context.config,
            scannerName: 'trivy',
          });
        }
      }

      const command = mode === 'docker' ? 'docker' : 'trivy';
      const args =
        mode === 'docker' && dockerMounts && hostTrivyMountPath
          ? buildIsolatedDockerRunArgs({
              image: dockerImageRef,
              workspacePath: dockerMounts.hostWorkspacePath,
              outputPath: dockerMounts.hostOutputPath,
              memory: context.config.scannerContainerMemory ?? '1024m',
              cpus: context.config.scannerContainerCpus ?? '1.0',
              pidsLimit: context.config.scannerContainerPidsLimit ?? 128,
              ...(ephemeralDb
                ? {
                    extraWritableMounts: [
                      {
                        source: hostTrivyMountPath,
                        target: CONTAINER_TRIVY_CACHE_DIR,
                      },
                    ],
                  }
                : {
                    extraReadOnlyMounts: [
                      {
                        source: hostTrivyMountPath,
                        target: CONTAINER_TRIVY_CACHE_DIR,
                      },
                    ],
                  }),
              envVars: {
                HOME: '/tmp',
              },
              containerArgs: trivyArgs,
            })
          : trivyArgs;

      result = await context.executor({
        scannerName: 'trivy',
        command,
        args,
        cwd: context.workspacePath,
        timeoutMs,
        maxOutputBytes,
        signal: context.signal,
      });

      if (!result.aborted && !result.timedOut && result.exitCode === 0) {
        rawReport = await readScannerOutputFileOrStdout({
          outputHandle: dockerMounts?.outputHandle ?? null,
          fallbackStdout: result.stdout,
          maxOutputBytes,
          scannerName: 'trivy',
        });
      }
    } finally {
      await dockerMounts?.cleanup();
      if (ephemeralDb) {
        await ephemeralDb.cleanup();
      }
    }

    if (result.aborted) {
      throw new ScannerExecutionError('trivy', 'SCANNER_ABORTED', 'Trivy execution aborted.');
    }
    if (result.timedOut) {
      throw new ScannerExecutionError(
        'trivy',
        'SCANNER_TIMEOUT',
        `Trivy timed out after ${timeoutMs}ms.`
      );
    }
    if (result.exitCode !== 0) {
      const lowerErr = result.stderr.toLowerCase();
      if (
        lowerErr.includes('db') &&
        (lowerErr.includes('not found') || lowerErr.includes('offline'))
      ) {
        throw new ScannerExecutionError(
          'trivy',
          'SCANNER_DB_UNAVAILABLE',
          'Trivy offline vulnerability database is unavailable in configured cache.',
          result.exitCode
        );
      }
      throw new ScannerExecutionError(
        'trivy',
        'SCANNER_EXECUTION_FAILED',
        `Trivy exited with code ${result.exitCode ?? 'unknown'}.`,
        result.exitCode
      );
    }

    const parsed = parseTrivyReport(rawReport, context.workspacePath);
    const finishedAt = now();
    return {
      stage: {
        scannerName: 'trivy',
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
