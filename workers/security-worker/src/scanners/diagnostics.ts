import { spawn } from 'node:child_process';
import { constants as fsConstants } from 'node:fs';
import { access, readdir, readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import {
  isPinnedContainerImageReference,
  type SupportedScannerName,
  type WorkerConfig,
} from '../config/env.js';
import { assertSafeDockerMountSourcePath, isRunningInsideContainer } from './docker-paths.js';
import { createScrubbedScannerEnv } from './scanner-runner.js';
import { ScannerExecutionError } from './types.js';

export type DiagnosticCheckStatus = 'PASS' | 'FAIL' | 'WARN' | 'SKIP';

export interface DiagnosticCheckResult {
  id: string;
  status: DiagnosticCheckStatus;
  summary: string;
}

export interface ScannerImageDiagnostic {
  scannerName: SupportedScannerName;
  image: string;
  pinned: boolean;
  present: boolean;
  imageId: string | null;
  repoDigests: string[];
  manifestVerified?: boolean | null;
  error: string | null;
}

const SHA256_IMAGE_ID_REGEX = /^sha256:[a-f0-9]{64}$/;

interface ProvisionManifestImageEntry {
  image?: unknown;
  id?: unknown;
  repoDigests?: unknown;
}

interface ProvisionManifestFile {
  images?: Record<string, ProvisionManifestImageEntry | undefined>;
}

/**
 * Verifies that the locally installed Docker image for `scannerName` matches the exact
 * provisioned image reference and SHA-256 ID recorded in `manifestPath`, failing closed on any
 * missing manifest, invalid digest, or image mismatch.
 */
export async function verifyProvisionedScannerImage(options: {
  scannerName: SupportedScannerName;
  configuredImage: string;
  manifestPath: string | undefined;
  commandRunner?: DiagnosticCommandRunner;
}): Promise<{
  verifiedImageRef: string;
  imageId: string;
  repoDigests: string[];
}> {
  const { scannerName, configuredImage, manifestPath } = options;
  const runCmd = options.commandRunner ?? defaultDiagnosticCommandRunner;

  if (!manifestPath) {
    throw new ScannerExecutionError(
      scannerName,
      'SCANNER_IMAGE_INTEGRITY_ERROR',
      `Provisioning manifest path (SCANNER_PROVISION_MANIFEST_PATH) is not configured for ${scannerName}.`
    );
  }

  let parsedManifest: ProvisionManifestFile;
  try {
    const raw = await readFile(manifestPath, 'utf8');
    parsedManifest = JSON.parse(raw) as ProvisionManifestFile;
  } catch {
    throw new ScannerExecutionError(
      scannerName,
      'SCANNER_IMAGE_INTEGRITY_ERROR',
      `Provisioning manifest is missing or unreadable for ${scannerName}.`
    );
  }

  const entry = parsedManifest?.images?.[scannerName];
  if (!entry || typeof entry !== 'object') {
    throw new ScannerExecutionError(
      scannerName,
      'SCANNER_IMAGE_INTEGRITY_ERROR',
      `Provisioning manifest has no entry for scanner "${scannerName}".`
    );
  }

  const expectedImage = typeof entry.image === 'string' ? entry.image.trim() : '';
  const expectedId = typeof entry.id === 'string' ? entry.id.trim() : '';
  if (!expectedImage || !SHA256_IMAGE_ID_REGEX.test(expectedId)) {
    throw new ScannerExecutionError(
      scannerName,
      'SCANNER_IMAGE_INTEGRITY_ERROR',
      `Provisioning manifest entry for "${scannerName}" has an invalid image or SHA-256 digest.`
    );
  }

  const expectedRepoDigests = Array.isArray(entry.repoDigests)
    ? entry.repoDigests.filter((d): d is string => typeof d === 'string' && d.includes('@sha256:'))
    : [];

  const matchesConfigured =
    expectedImage === configuredImage || expectedRepoDigests.includes(configuredImage);
  if (!matchesConfigured) {
    throw new ScannerExecutionError(
      scannerName,
      'SCANNER_IMAGE_INTEGRITY_ERROR',
      `Configured image "${configuredImage}" does not match provisioned image "${expectedImage}".`
    );
  }

  const inspectRes = await runCmd('docker', [
    'image',
    'inspect',
    '--format',
    '{{.Id}}|{{join .RepoDigests ","}}',
    configuredImage,
  ]);

  if (inspectRes.exitCode !== 0 || inspectRes.stdout.length === 0) {
    throw new ScannerExecutionError(
      scannerName,
      'SCANNER_IMAGE_INTEGRITY_ERROR',
      `Provisioned Docker image "${configuredImage}" is missing locally.`
    );
  }

  const [actualIdRaw, actualDigestsRaw] = inspectRes.stdout.split('|');
  const actualId = actualIdRaw?.trim() || '';
  if (actualId !== expectedId) {
    throw new ScannerExecutionError(
      scannerName,
      'SCANNER_IMAGE_INTEGRITY_ERROR',
      `Docker image digest mismatch for "${scannerName}": expected ${expectedId}, got ${actualId || 'unknown'}.`
    );
  }

  const actualRepoDigests = (actualDigestsRaw ?? '')
    .split(',')
    .map((d) => d.trim())
    .filter((d) => d.length > 0);

  const immutableRef =
    expectedRepoDigests.find((d) => actualRepoDigests.includes(d)) ??
    actualRepoDigests.find((d) => d.includes('@sha256:')) ??
    configuredImage;

  return {
    verifiedImageRef: immutableRef,
    imageId: actualId,
    repoDigests: actualRepoDigests,
  };
}

export interface OfflineArtifactCheckResult {
  ok: boolean;
  reason?: string;
  metadata?: Record<string, string | number | null>;
}

export type ExecutionVerificationStatus = 'VERIFIED' | 'NOT_VERIFIED' | 'FAILED';

export interface ScannerDiagnosticsReport {
  overallStatus: 'READY' | 'PROVISIONED_NOT_VERIFIED' | 'DEGRADED' | 'NOT_READY';
  provisioningStatus: 'READY' | 'NOT_READY';
  configurationStatus: 'READY' | 'NOT_READY';
  executionVerificationStatus: ExecutionVerificationStatus;
  executionMode: 'docker' | 'local';
  enabledScanners: SupportedScannerName[];
  dockerAvailable: boolean;
  dockerServerVersion: string | null;
  images: ScannerImageDiagnostic[];
  checks: DiagnosticCheckResult[];
}

export type DiagnosticCommandRunner = (
  command: string,
  args: readonly string[]
) => Promise<{ exitCode: number | null; stdout: string; stderr: string }>;

const defaultDiagnosticCommandRunner: DiagnosticCommandRunner = (command, args) => {
  return new Promise((resolve) => {
    const child = spawn(command, [...args], {
      env: createScrubbedScannerEnv(),
      shell: false,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    const timer = setTimeout(() => {
      try {
        child.kill('SIGKILL');
      } catch {
        // Ignore.
      }
    }, 10_000);
    timer.unref?.();

    child.stdout?.on('data', (chunk: Buffer) => out.push(chunk));
    child.stderr?.on('data', (chunk: Buffer) => err.push(chunk));
    child.on('error', (error) => {
      clearTimeout(timer);
      resolve({ exitCode: null, stdout: '', stderr: error.message });
    });
    child.on('close', (exitCode) => {
      clearTimeout(timer);
      resolve({
        exitCode,
        stdout: Buffer.concat(out).toString('utf8').trim(),
        stderr: Buffer.concat(err).toString('utf8').trim(),
      });
    });
  });
};

async function isReadableDirectory(dirPath: string): Promise<boolean> {
  try {
    const st = await stat(dirPath);
    if (!st.isDirectory()) {
      return false;
    }
    await access(dirPath, fsConstants.R_OK | fsConstants.X_OK);
    return true;
  } catch {
    return false;
  }
}

/**
 * Verifies that an offline Trivy vulnerability cache directory contains a non-empty `db/trivy.db`
 * and valid `db/metadata.json`.
 */
export async function verifyTrivyOfflineDb(
  cacheDir: string | undefined
): Promise<OfflineArtifactCheckResult> {
  if (!cacheDir) {
    return { ok: false, reason: 'SCANNER_TRIVY_CACHE_DIR is not configured.' };
  }
  if (!(await isReadableDirectory(cacheDir))) {
    return { ok: false, reason: 'Trivy cache directory does not exist or is not readable.' };
  }

  const dbFile = path.join(cacheDir, 'db', 'trivy.db');
  const metaFile = path.join(cacheDir, 'db', 'metadata.json');

  try {
    const dbStat = await stat(dbFile);
    if (!dbStat.isFile() || dbStat.size === 0) {
      return { ok: false, reason: 'Trivy db/trivy.db is missing or empty.' };
    }
  } catch {
    return { ok: false, reason: 'Trivy db/trivy.db is missing.' };
  }

  try {
    const rawMeta = await readFile(metaFile, 'utf8');
    const parsed = JSON.parse(rawMeta) as { Version?: unknown; UpdatedAt?: unknown };
    if (typeof parsed !== 'object' || parsed === null || typeof parsed.Version !== 'number') {
      return { ok: false, reason: 'Trivy db/metadata.json is malformed.' };
    }
    return {
      ok: true,
      metadata: {
        schemaVersion: parsed.Version,
        updatedAt: typeof parsed.UpdatedAt === 'string' ? parsed.UpdatedAt : null,
      },
    };
  } catch {
    return { ok: false, reason: 'Trivy db/metadata.json is missing or invalid JSON.' };
  }
}

/**
 * Verifies that an offline OSV database directory contains at least one non-empty `.zip` or `.json`
 * vulnerability bundle (either at top-level or inside ecosystem subdirectories).
 */
export async function verifyOsvOfflineDb(
  dbDir: string | undefined
): Promise<OfflineArtifactCheckResult> {
  if (!dbDir) {
    return { ok: false, reason: 'SCANNER_OSV_LOCAL_DB_DIR is not configured.' };
  }
  if (!(await isReadableDirectory(dbDir))) {
    return { ok: false, reason: 'OSV local DB directory does not exist or is not readable.' };
  }

  let fileCount = 0;
  try {
    const entries = await readdir(dbDir, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = path.join(dbDir, entry.name);
      if (entry.isFile() && (entry.name.endsWith('.zip') || entry.name.endsWith('.json'))) {
        const st = await stat(fullPath);
        if (st.size > 0) {
          fileCount += 1;
        }
      } else if (entry.isDirectory()) {
        const subEntries = await readdir(fullPath, { withFileTypes: true });
        for (const sub of subEntries) {
          if (sub.isFile() && (sub.name.endsWith('.zip') || sub.name.endsWith('.json'))) {
            const st = await stat(path.join(fullPath, sub.name));
            if (st.size > 0) {
              fileCount += 1;
            }
          }
        }
      }
    }
  } catch {
    return { ok: false, reason: 'Failed to inspect OSV local DB directory.' };
  }

  if (fileCount === 0) {
    return { ok: false, reason: 'OSV local DB directory contains no valid .zip or .json bundles.' };
  }

  return { ok: true, metadata: { bundleCount: fileCount } };
}

/**
 * Verifies that a local Semgrep ruleset file or directory exists, is readable, and contains at
 * least one non-empty `.yml` or `.yaml` rule file.
 */
export async function verifySemgrepLocalRules(
  rulesPath: string | undefined
): Promise<OfflineArtifactCheckResult> {
  if (!rulesPath) {
    return { ok: false, reason: 'SCANNER_SEMGREP_RULES_DIR is not configured.' };
  }

  try {
    const st = await stat(rulesPath);
    await access(rulesPath, fsConstants.R_OK);

    if (st.isFile()) {
      if ((rulesPath.endsWith('.yml') || rulesPath.endsWith('.yaml')) && st.size > 0) {
        return { ok: true, metadata: { ruleFileCount: 1 } };
      }
      return { ok: false, reason: 'Semgrep rules file must be a non-empty .yml or .yaml file.' };
    }

    if (!st.isDirectory()) {
      return { ok: false, reason: 'SCANNER_SEMGREP_RULES_DIR is neither a file nor directory.' };
    }

    let ruleFileCount = 0;
    const entries = await readdir(rulesPath, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isFile() && (entry.name.endsWith('.yml') || entry.name.endsWith('.yaml'))) {
        const fileStat = await stat(path.join(rulesPath, entry.name));
        if (fileStat.size > 0) {
          ruleFileCount += 1;
        }
      }
    }

    if (ruleFileCount === 0) {
      return {
        ok: false,
        reason: 'Semgrep rules directory contains no non-empty .yml or .yaml rule files.',
      };
    }

    return { ok: true, metadata: { ruleFileCount } };
  } catch {
    return { ok: false, reason: 'Semgrep local rules path does not exist or is not readable.' };
  }
}

/**
 * Runs non-destructive runtime diagnostics for scanner execution mode, Docker daemon connectivity,
 * pinned scanner images, offline Trivy/OSV databases, and local Semgrep rulesets.
 * Never exposes secrets or raw environment variable values.
 */
export async function runScannerRuntimeDiagnostics(options: {
  config: Pick<
    WorkerConfig,
    | 'scannerExecutionMode'
    | 'enabledScanners'
    | 'scannerImages'
    | 'scannerTrivyCacheDir'
    | 'scannerOsvLocalDbDir'
    | 'scannerSemgrepRulesDir'
    | 'scannerProvisionManifestPath'
    | 'scannerSemgrepRuleset'
    | 'workspaceParentDir'
    | 'workspaceHostParentDir'
    | 'scannerCacheDir'
    | 'scannerCacheHostDir'
  >;
  commandRunner?: DiagnosticCommandRunner;
  executionVerification?: Partial<Record<SupportedScannerName, 'PASS' | 'FAIL' | 'NOT_RUN'>>;
}): Promise<ScannerDiagnosticsReport> {
  const { config } = options;
  const runCmd = options.commandRunner ?? defaultDiagnosticCommandRunner;
  const executionMode = config.scannerExecutionMode ?? 'docker';
  const enabledScanners = config.enabledScanners ?? ['semgrep', 'gitleaks', 'trivy', 'osv'];
  const checks: DiagnosticCheckResult[] = [];
  const images: ScannerImageDiagnostic[] = [];

  let dockerAvailable = false;
  let dockerServerVersion: string | null = null;

  if (executionMode === 'docker') {
    const infoRes = await runCmd('docker', ['info', '--format', '{{.ServerVersion}}']);
    if (infoRes.exitCode === 0 && infoRes.stdout.length > 0) {
      dockerAvailable = true;
      dockerServerVersion = infoRes.stdout.split('\n')[0]!.trim();
      checks.push({
        id: 'docker-daemon',
        status: 'PASS',
        summary: `Docker daemon reachable (server ${dockerServerVersion}).`,
      });
    } else {
      checks.push({
        id: 'docker-daemon',
        status: 'FAIL',
        summary: 'Docker daemon is unreachable or docker CLI is unavailable.',
      });
    }

    for (const scannerName of enabledScanners) {
      const image = config.scannerImages?.[scannerName] ?? '';
      const pinned = isPinnedContainerImageReference(image);
      if (!pinned) {
        images.push({
          scannerName,
          image,
          pinned: false,
          present: false,
          imageId: null,
          repoDigests: [],
          error: 'Image reference is not pinned to a version tag or sha256 digest.',
        });
        checks.push({
          id: `image-${scannerName}`,
          status: 'FAIL',
          summary: `${scannerName} image "${image}" is not properly pinned.`,
        });
        continue;
      }

      if (!dockerAvailable) {
        images.push({
          scannerName,
          image,
          pinned: true,
          present: false,
          imageId: null,
          repoDigests: [],
          error: 'Docker daemon unavailable.',
        });
        continue;
      }

      const inspectRes = await runCmd('docker', [
        'image',
        'inspect',
        '--format',
        '{{.Id}}|{{join .RepoDigests ","}}',
        image,
      ]);

      if (inspectRes.exitCode === 0 && inspectRes.stdout.length > 0) {
        const [imageIdRaw, digestsRaw] = inspectRes.stdout.split('|');
        const imageId = imageIdRaw?.trim() || null;
        const repoDigests = (digestsRaw ?? '')
          .split(',')
          .map((d) => d.trim())
          .filter((d) => d.length > 0);
        let manifestVerified: boolean | null = null;
        let manifestError: string | null = null;
        if (config.scannerProvisionManifestPath) {
          try {
            await verifyProvisionedScannerImage({
              scannerName,
              configuredImage: image,
              manifestPath: config.scannerProvisionManifestPath,
              commandRunner: runCmd,
            });
            manifestVerified = true;
          } catch (err) {
            manifestVerified = false;
            manifestError =
              err instanceof Error ? err.message : 'Image manifest verification failed.';
          }
        }

        images.push({
          scannerName,
          image,
          pinned: true,
          present: true,
          imageId,
          repoDigests,
          manifestVerified,
          error: manifestError,
        });
        checks.push({
          id: `image-${scannerName}`,
          status: manifestVerified === false ? 'FAIL' : 'PASS',
          summary:
            manifestVerified === false
              ? manifestError!
              : manifestVerified === true
                ? `${scannerName} image present and manifest-verified (${image}).`
                : `${scannerName} image present (${image}).`,
        });
      } else {
        images.push({
          scannerName,
          image,
          pinned: true,
          present: false,
          imageId: null,
          repoDigests: [],
          error: 'Image is not present locally (run scanners:provision).',
        });
        checks.push({
          id: `image-${scannerName}`,
          status: 'FAIL',
          summary: `${scannerName} image missing locally (${image}).`,
        });
      }
    }
  } else {
    checks.push({
      id: 'docker-daemon',
      status: 'SKIP',
      summary: 'Skipped Docker daemon check in local execution mode.',
    });
  }

  if (enabledScanners.includes('semgrep')) {
    const semgrepCheck = await verifySemgrepLocalRules(config.scannerSemgrepRulesDir);
    checks.push({
      id: 'semgrep-local-rules',
      status: semgrepCheck.ok ? 'PASS' : 'FAIL',
      summary: semgrepCheck.ok
        ? `Semgrep local ruleset verified (${semgrepCheck.metadata?.ruleFileCount ?? 1} rule file(s)).`
        : (semgrepCheck.reason ?? 'Semgrep local ruleset unavailable.'),
    });
  }

  if (enabledScanners.includes('trivy')) {
    const trivyCheck = await verifyTrivyOfflineDb(config.scannerTrivyCacheDir);
    checks.push({
      id: 'trivy-offline-db',
      status: trivyCheck.ok ? 'PASS' : 'FAIL',
      summary: trivyCheck.ok
        ? `Trivy offline DB verified (schema v${trivyCheck.metadata?.schemaVersion ?? '?'}).`
        : (trivyCheck.reason ?? 'Trivy offline DB unavailable.'),
    });
  }

  if (enabledScanners.includes('osv')) {
    const osvCheck = await verifyOsvOfflineDb(config.scannerOsvLocalDbDir);
    checks.push({
      id: 'osv-offline-db',
      status: osvCheck.ok ? 'PASS' : 'FAIL',
      summary: osvCheck.ok
        ? `OSV offline DB verified (${osvCheck.metadata?.bundleCount ?? 0} bundle(s)).`
        : (osvCheck.reason ?? 'OSV offline DB unavailable.'),
    });
  }

  if (config.workspaceParentDir) {
    const wsReadable = await isReadableDirectory(config.workspaceParentDir);
    checks.push({
      id: 'workspace-parent-dir',
      status: wsReadable ? 'PASS' : 'FAIL',
      summary: wsReadable
        ? 'Configured workspace parent directory is readable.'
        : 'Configured workspace parent directory does not exist or is not readable.',
    });
  }

  const inContainer = isRunningInsideContainer();
  if (executionMode === 'docker' && (inContainer || config.workspaceHostParentDir !== undefined)) {
    if (!config.workspaceParentDir || !config.workspaceHostParentDir) {
      checks.push({
        id: 'docker-workspace-host-mapping',
        status: 'FAIL',
        summary:
          'Containerized Docker worker requires both WORKER_WORKSPACE_DIR and WORKER_WORKSPACE_HOST_DIR for host bind-mount resolution.',
      });
    } else {
      try {
        assertSafeDockerMountSourcePath(config.workspaceHostParentDir, 'WORKER_WORKSPACE_HOST_DIR');
        checks.push({
          id: 'docker-workspace-host-mapping',
          status: 'PASS',
          summary: 'Host-visible shared workspace path mapping is configured.',
        });
      } catch {
        checks.push({
          id: 'docker-workspace-host-mapping',
          status: 'FAIL',
          summary: 'WORKER_WORKSPACE_HOST_DIR is invalid for Docker bind mounts.',
        });
      }
    }
  }

  const needsCacheMounts = enabledScanners.some(
    (name) => name === 'semgrep' || name === 'trivy' || name === 'osv'
  );
  if (
    executionMode === 'docker' &&
    needsCacheMounts &&
    (inContainer || config.scannerCacheHostDir !== undefined)
  ) {
    if (!config.scannerCacheDir || !config.scannerCacheHostDir) {
      checks.push({
        id: 'docker-cache-host-mapping',
        status: 'FAIL',
        summary:
          'Containerized Docker worker requires both SCANNER_CACHE_DIR and SCANNER_CACHE_HOST_DIR for scanner rules/DB mounts.',
      });
    } else {
      try {
        assertSafeDockerMountSourcePath(config.scannerCacheHostDir, 'SCANNER_CACHE_HOST_DIR');
        checks.push({
          id: 'docker-cache-host-mapping',
          status: 'PASS',
          summary: 'Host-visible scanner cache path mapping is configured.',
        });
      } catch {
        checks.push({
          id: 'docker-cache-host-mapping',
          status: 'FAIL',
          summary: 'SCANNER_CACHE_HOST_DIR is invalid for Docker bind mounts.',
        });
      }
    }
  }

  const configCheckIds = new Set([
    'docker-daemon',
    'workspace-parent-dir',
    'docker-workspace-host-mapping',
    'docker-cache-host-mapping',
  ]);
  const configurationStatus = checks.some((c) => configCheckIds.has(c.id) && c.status === 'FAIL')
    ? 'NOT_READY'
    : 'READY';
  const provisioningStatus = checks.some((c) => !configCheckIds.has(c.id) && c.status === 'FAIL')
    ? 'NOT_READY'
    : 'READY';

  let executionVerificationStatus: ExecutionVerificationStatus = 'NOT_VERIFIED';
  if (options.executionVerification) {
    const statuses = enabledScanners.map(
      (name) => options.executionVerification?.[name] ?? 'NOT_RUN'
    );
    if (statuses.includes('FAIL')) {
      executionVerificationStatus = 'FAILED';
    } else if (statuses.every((s) => s === 'PASS')) {
      executionVerificationStatus = 'VERIFIED';
    }
  }

  checks.push({
    id: 'execution-verification',
    status:
      executionVerificationStatus === 'VERIFIED'
        ? 'PASS'
        : executionVerificationStatus === 'FAILED'
          ? 'FAIL'
          : 'WARN',
    summary:
      executionVerificationStatus === 'VERIFIED'
        ? 'All enabled scanners passed real-container execution verification.'
        : executionVerificationStatus === 'FAILED'
          ? 'One or more enabled scanners failed real-container execution verification.'
          : 'NOT_VERIFIED: real scanner container execution has not been verified in this diagnostic run (run scanners:smoke).',
  });

  const hasFail =
    provisioningStatus === 'NOT_READY' ||
    configurationStatus === 'NOT_READY' ||
    executionVerificationStatus === 'FAILED';
  const hasWarn = checks.some((c) => c.status === 'WARN');

  const overallStatus = hasFail
    ? 'NOT_READY'
    : executionVerificationStatus === 'NOT_VERIFIED'
      ? 'PROVISIONED_NOT_VERIFIED'
      : hasWarn
        ? 'DEGRADED'
        : 'READY';

  return {
    overallStatus,
    provisioningStatus,
    configurationStatus,
    executionVerificationStatus,
    executionMode,
    enabledScanners: [...enabledScanners],
    dockerAvailable,
    dockerServerVersion,
    images,
    checks,
  };
}
