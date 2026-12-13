import { constants as fsConstants, existsSync } from 'node:fs';
import { chmod, lstat, mkdir, mkdtemp, open, realpath, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import type { SupportedScannerName, WorkerConfig } from '../config/env.js';
import { ScannerExecutionError } from './types.js';

const EPHEMERAL_SCANNER_OUTPUT_PREFIX = 'vs-scanner-out-';
const DEFAULT_REPORT_FILENAME = 'report.json';

export type DockerMountPathPurpose =
  'workspace' | 'output' | 'ephemeral-db' | 'semgrep-rules' | 'osv-db' | 'trivy-cache-ro';

export interface EphemeralScannerOutputHandle {
  readonly outputDir: string;
  readonly reportFilePath: string;
  cleanup(): Promise<void>;
}

export interface PreparedDockerScannerMounts {
  readonly hostWorkspacePath: string;
  readonly hostOutputPath: string;
  readonly outputHandle: EphemeralScannerOutputHandle;
  cleanup(): Promise<void>;
}

/**
 * Validates that a filesystem path passed to Docker `--mount=type=bind,src=...,dst=...`
 * is an absolute non-root POSIX path with no traversal segments, NUL bytes, commas, or
 * control characters that could inject extra `--mount` options.
 */
export function assertSafeDockerMountSourcePath(
  rawPath: string,
  label: string,
  scannerName: SupportedScannerName = 'semgrep'
): string {
  if (typeof rawPath !== 'string' || rawPath.trim().length === 0) {
    throw new ScannerExecutionError(
      scannerName,
      'SCANNER_EXECUTION_FAILED',
      `${label} must be a non-empty path.`
    );
  }

  if (/[\0\r\n,]/.test(rawPath)) {
    throw new ScannerExecutionError(
      scannerName,
      'SCANNER_EXECUTION_FAILED',
      `${label} contains unsafe characters for Docker bind-mount arguments.`
    );
  }

  const trimmed = rawPath.trim();
  if (!path.posix.isAbsolute(trimmed)) {
    throw new ScannerExecutionError(
      scannerName,
      'SCANNER_EXECUTION_FAILED',
      `${label} must be an absolute path.`
    );
  }

  const segments = trimmed.split(/[\\/]+/);
  if (segments.includes('..')) {
    throw new ScannerExecutionError(
      scannerName,
      'SCANNER_EXECUTION_FAILED',
      `${label} must not contain path traversal segments.`
    );
  }

  const normalized = path.posix.resolve(trimmed);
  if (normalized === '/') {
    throw new ScannerExecutionError(
      scannerName,
      'SCANNER_EXECUTION_FAILED',
      `${label} must not be the filesystem root.`
    );
  }

  return normalized;
}

/**
 * Ensures the read-only source workspace and writable scanner output directory are distinct
 * and non-overlapping (neither nested inside the other).
 */
export function assertSeparateWorkspaceAndOutputPaths(
  workspacePath: string,
  outputPath: string,
  scannerName: SupportedScannerName = 'semgrep'
): void {
  const normalizedWorkspace = assertSafeDockerMountSourcePath(
    workspacePath,
    'Docker workspace path',
    scannerName
  );
  const normalizedOutput = assertSafeDockerMountSourcePath(
    outputPath,
    'Docker output path',
    scannerName
  );

  if (normalizedWorkspace === normalizedOutput) {
    throw new ScannerExecutionError(
      scannerName,
      'SCANNER_EXECUTION_FAILED',
      'Scanner output directory must be distinct from the read-only source workspace.'
    );
  }

  const wsPrefix = `${normalizedWorkspace}/`;
  const outPrefix = `${normalizedOutput}/`;
  if (normalizedOutput.startsWith(wsPrefix) || normalizedWorkspace.startsWith(outPrefix)) {
    throw new ScannerExecutionError(
      scannerName,
      'SCANNER_EXECUTION_FAILED',
      'Scanner output directory must not overlap or nest inside the source workspace.'
    );
  }
}

function isStrictlyContainedSubpath(parentRoot: string, candidatePath: string): string | null {
  const normalizedParent = path.posix.resolve(parentRoot);
  const normalizedCandidate = path.posix.resolve(candidatePath);
  const rel = path.posix.relative(normalizedParent, normalizedCandidate);
  if (
    rel.length === 0 ||
    rel === '.' ||
    rel === '..' ||
    rel.startsWith('../') ||
    path.posix.isAbsolute(rel) ||
    rel.split('/').includes('..')
  ) {
    return null;
  }
  return rel;
}

/**
 * Resolves a container-visible worker path into the host-visible path expected by the host
 * Docker daemon when `WORKER_WORKSPACE_HOST_DIR` / `SCANNER_CACHE_HOST_DIR` are configured.
 * Fails closed if the candidate path escapes its configured root or tries to mount the root itself.
 */
export function translateWorkerPathToHostDockerPath(options: {
  pathInWorker: string;
  purpose: DockerMountPathPurpose;
  config: WorkerConfig;
  scannerName: SupportedScannerName;
}): string {
  const { pathInWorker, purpose, config, scannerName } = options;
  const label = `Docker ${purpose} mount path`;
  const normalizedPath = assertSafeDockerMountSourcePath(pathInWorker, label, scannerName);

  const isWorkspaceScoped =
    purpose === 'workspace' || purpose === 'output' || purpose === 'ephemeral-db';

  if (isWorkspaceScoped) {
    const hostRootRaw = config.workspaceHostParentDir;
    const containerRootRaw = config.workspaceParentDir;

    if (hostRootRaw !== undefined) {
      if (!containerRootRaw) {
        throw new ScannerExecutionError(
          scannerName,
          'SCANNER_EXECUTION_FAILED',
          'WORKER_WORKSPACE_DIR must be configured when WORKER_WORKSPACE_HOST_DIR is set.'
        );
      }
      const containerRoot = assertSafeDockerMountSourcePath(
        containerRootRaw,
        'WORKER_WORKSPACE_DIR',
        scannerName
      );
      const hostRoot = assertSafeDockerMountSourcePath(
        hostRootRaw,
        'WORKER_WORKSPACE_HOST_DIR',
        scannerName
      );
      const rel = isStrictlyContainedSubpath(containerRoot, normalizedPath);
      if (!rel) {
        throw new ScannerExecutionError(
          scannerName,
          'SCANNER_EXECUTION_FAILED',
          `Refusing Docker mount: ${purpose} path must stay strictly inside WORKER_WORKSPACE_DIR.`
        );
      }
      const mappedHostPath = path.posix.resolve(hostRoot, rel);
      const verifiedRel = isStrictlyContainedSubpath(hostRoot, mappedHostPath);
      if (verifiedRel !== rel) {
        throw new ScannerExecutionError(
          scannerName,
          'SCANNER_EXECUTION_FAILED',
          `Translated host ${purpose} path escaped WORKER_WORKSPACE_HOST_DIR.`
        );
      }
      return assertSafeDockerMountSourcePath(
        mappedHostPath,
        `Translated host ${purpose} path`,
        scannerName
      );
    }

    if (containerRootRaw !== undefined) {
      const containerRoot = assertSafeDockerMountSourcePath(
        containerRootRaw,
        'WORKER_WORKSPACE_DIR',
        scannerName
      );
      const rel = isStrictlyContainedSubpath(containerRoot, normalizedPath);
      if (!rel) {
        throw new ScannerExecutionError(
          scannerName,
          'SCANNER_EXECUTION_FAILED',
          `Refusing Docker mount: ${purpose} path must stay strictly inside WORKER_WORKSPACE_DIR.`
        );
      }
    }

    return normalizedPath;
  }

  // Provisioned offline cache / ruleset directories
  const cacheHostRootRaw = config.scannerCacheHostDir;
  const cacheContainerRootRaw = config.scannerCacheDir;
  if (cacheHostRootRaw !== undefined) {
    if (!cacheContainerRootRaw) {
      throw new ScannerExecutionError(
        scannerName,
        'SCANNER_EXECUTION_FAILED',
        'SCANNER_CACHE_DIR must be configured when SCANNER_CACHE_HOST_DIR is set.'
      );
    }
    const containerRoot = assertSafeDockerMountSourcePath(
      cacheContainerRootRaw,
      'SCANNER_CACHE_DIR',
      scannerName
    );
    const hostRoot = assertSafeDockerMountSourcePath(
      cacheHostRootRaw,
      'SCANNER_CACHE_HOST_DIR',
      scannerName
    );
    const rel = isStrictlyContainedSubpath(containerRoot, normalizedPath);
    if (!rel) {
      throw new ScannerExecutionError(
        scannerName,
        'SCANNER_EXECUTION_FAILED',
        `Refusing Docker mount: ${purpose} path must stay strictly inside SCANNER_CACHE_DIR.`
      );
    }
    const mappedHostPath = path.posix.resolve(hostRoot, rel);
    const verifiedRel = isStrictlyContainedSubpath(hostRoot, mappedHostPath);
    if (verifiedRel !== rel) {
      throw new ScannerExecutionError(
        scannerName,
        'SCANNER_EXECUTION_FAILED',
        `Translated host ${purpose} path escaped SCANNER_CACHE_HOST_DIR.`
      );
    }
    return assertSafeDockerMountSourcePath(
      mappedHostPath,
      `Translated host ${purpose} path`,
      scannerName
    );
  }

  return normalizedPath;
}

/**
 * Verifies on disk that `dirPath` is an existing non-symlink directory (and when
 * `expectedParentDir` is specified, that its resolved realpath stays strictly inside it).
 */
export async function assertSafeRealDirectoryPath(
  dirPath: string,
  label: string,
  scannerName: SupportedScannerName = 'semgrep',
  expectedParentDir?: string
): Promise<string> {
  const normalized = assertSafeDockerMountSourcePath(dirPath, label, scannerName);

  let st;
  try {
    st = await lstat(normalized);
  } catch {
    throw new ScannerExecutionError(
      scannerName,
      'SCANNER_EXECUTION_FAILED',
      `${label} does not exist or cannot be inspected.`
    );
  }

  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new ScannerExecutionError(
      scannerName,
      'SCANNER_EXECUTION_FAILED',
      `${label} must be a real non-symlink directory.`
    );
  }

  const resolvedReal = await realpath(normalized);
  if (expectedParentDir) {
    const normalizedParent = assertSafeDockerMountSourcePath(
      expectedParentDir,
      `${label} parent directory`,
      scannerName
    );
    let parentSt;
    try {
      parentSt = await lstat(normalizedParent);
    } catch {
      throw new ScannerExecutionError(
        scannerName,
        'SCANNER_EXECUTION_FAILED',
        `${label} parent directory does not exist.`
      );
    }
    if (parentSt.isSymbolicLink() || !parentSt.isDirectory()) {
      throw new ScannerExecutionError(
        scannerName,
        'SCANNER_EXECUTION_FAILED',
        `${label} parent directory must not be a symlink.`
      );
    }
    const parentReal = await realpath(normalizedParent);
    if (!isStrictlyContainedSubpath(parentReal, resolvedReal)) {
      throw new ScannerExecutionError(
        scannerName,
        'SCANNER_EXECUTION_FAILED',
        `${label} escaped its configured workspace root.`
      );
    }
  }

  return resolvedReal;
}

/**
 * Creates a unique, `0700`, non-symlink per-execution output directory for a scanner container
 * separate from `/workspace`, and returns an idempotent containment-checked cleanup handle.
 */
export async function prepareEphemeralScannerOutputDir(options: {
  scannerName: SupportedScannerName;
  tempParentDir?: string;
  reportFilename?: string;
}): Promise<EphemeralScannerOutputHandle> {
  const { scannerName } = options;
  const reportFilename = options.reportFilename ?? DEFAULT_REPORT_FILENAME;
  if (
    typeof reportFilename !== 'string' ||
    reportFilename.length === 0 ||
    reportFilename.includes('/') ||
    reportFilename.includes('\\') ||
    reportFilename === '.' ||
    reportFilename === '..'
  ) {
    throw new ScannerExecutionError(
      scannerName,
      'SCANNER_EXECUTION_FAILED',
      'Invalid scanner report filename.'
    );
  }

  const parentInput = assertSafeDockerMountSourcePath(
    options.tempParentDir ?? os.tmpdir(),
    'Scanner output parent directory',
    scannerName
  );
  await mkdir(parentInput, { recursive: true, mode: 0o700 });
  const resolvedParent = await assertSafeRealDirectoryPath(
    parentInput,
    'Scanner output parent directory',
    scannerName
  );

  const outputDir = await mkdtemp(path.join(parentInput, EPHEMERAL_SCANNER_OUTPUT_PREFIX));
  await chmod(outputDir, 0o700);
  const reportFilePath = path.join(outputDir, reportFilename);

  let cleaned = false;
  const cleanup = async (): Promise<void> => {
    if (cleaned) {
      return;
    }

    let st;
    try {
      st = await lstat(outputDir);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
        cleaned = true;
        return;
      }
      throw new ScannerExecutionError(
        scannerName,
        'SCANNER_EXECUTION_FAILED',
        'Failed to inspect temporary scanner output directory during cleanup.'
      );
    }

    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new ScannerExecutionError(
        scannerName,
        'SCANNER_EXECUTION_FAILED',
        'Refused cleanup: temporary scanner output path is not a regular directory.'
      );
    }

    if (typeof process.getuid === 'function' && st.uid !== process.getuid()) {
      throw new ScannerExecutionError(
        scannerName,
        'SCANNER_EXECUTION_FAILED',
        'Refused cleanup: temporary scanner output directory is not owned by worker user.'
      );
    }

    const realOutputDir = await realpath(outputDir);
    if (path.dirname(realOutputDir) !== resolvedParent) {
      throw new ScannerExecutionError(
        scannerName,
        'SCANNER_EXECUTION_FAILED',
        'Refused cleanup: temporary scanner output directory escaped parent root.'
      );
    }

    await rm(realOutputDir, { recursive: true, force: true });
    cleaned = true;
  };

  return {
    outputDir,
    reportFilePath,
    cleanup,
  };
}

/**
 * Reads a scanner JSON report written to its dedicated `/output` mount, enforcing non-symlink
 * checks, `O_NOFOLLOW`, and `maxOutputBytes`. Falls back to `fallbackStdout` only when no report
 * file was produced (such as mocked command executors in unit tests).
 */
export async function readScannerOutputFileOrStdout(options: {
  outputHandle: EphemeralScannerOutputHandle | null;
  fallbackStdout: string;
  maxOutputBytes: number;
  scannerName: SupportedScannerName;
}): Promise<string> {
  const { outputHandle, fallbackStdout, maxOutputBytes, scannerName } = options;
  if (!outputHandle) {
    return fallbackStdout;
  }

  let st;
  try {
    st = await lstat(outputHandle.reportFilePath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
      return fallbackStdout;
    }
    throw new ScannerExecutionError(
      scannerName,
      'SCANNER_EXECUTION_FAILED',
      `Failed to inspect scanner output report for ${scannerName}.`
    );
  }

  if (st.isSymbolicLink() || !st.isFile()) {
    throw new ScannerExecutionError(
      scannerName,
      'SCANNER_EXECUTION_FAILED',
      `Refusing symlink or non-file scanner output report for ${scannerName}.`
    );
  }

  if (st.size > maxOutputBytes) {
    throw new ScannerExecutionError(
      scannerName,
      'SCANNER_OUTPUT_TOO_LARGE',
      `Scanner ${scannerName} report output exceeded ${maxOutputBytes} bytes.`
    );
  }

  const noFollowFlag = typeof fsConstants.O_NOFOLLOW === 'number' ? fsConstants.O_NOFOLLOW : 0;
  const fh = await open(outputHandle.reportFilePath, fsConstants.O_RDONLY | noFollowFlag);
  try {
    const fileStat = await fh.stat();
    if (fileStat.size > maxOutputBytes) {
      throw new ScannerExecutionError(
        scannerName,
        'SCANNER_OUTPUT_TOO_LARGE',
        `Scanner ${scannerName} report output exceeded ${maxOutputBytes} bytes.`
      );
    }
    const content = await fh.readFile({ encoding: 'utf8' });
    return content;
  } finally {
    await fh.close().catch(() => undefined);
  }
}

/**
 * Validates and translates both workspace and per-execution output paths for Docker scanner
 * invocation, guaranteeing separate read-only `/workspace` and writable `/output` mounts.
 */
export async function prepareDockerScannerExecutionContext(options: {
  scannerName: SupportedScannerName;
  workspacePath: string;
  config: WorkerConfig;
  verifyRealWorkspaceOnDisk: boolean;
  reportFilename?: string;
}): Promise<PreparedDockerScannerMounts> {
  const { scannerName, workspacePath, config, verifyRealWorkspaceOnDisk, reportFilename } = options;
  if (verifyRealWorkspaceOnDisk) {
    await assertSafeRealDirectoryPath(
      workspacePath,
      'Scanner workspace directory',
      scannerName,
      config.workspaceParentDir
    );
  }

  const hostWorkspacePath = translateWorkerPathToHostDockerPath({
    pathInWorker: workspacePath,
    purpose: 'workspace',
    config,
    scannerName,
  });

  const outputHandle = await prepareEphemeralScannerOutputDir({
    scannerName,
    tempParentDir: config.workspaceParentDir,
    reportFilename,
  });

  let hostOutputPath: string;
  try {
    hostOutputPath = translateWorkerPathToHostDockerPath({
      pathInWorker: outputHandle.outputDir,
      purpose: 'output',
      config,
      scannerName,
    });
  } catch (error) {
    await outputHandle.cleanup().catch(() => undefined);
    throw error;
  }

  return {
    hostWorkspacePath,
    hostOutputPath,
    outputHandle,
    cleanup: outputHandle.cleanup,
  };
}

/**
 * Returns true when running inside a Linux container environment where host Docker daemon
 * bind mounts require host-path translation.
 */
export function isRunningInsideContainer(): boolean {
  return existsSync('/.dockerenv');
}
