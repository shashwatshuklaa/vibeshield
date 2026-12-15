import { execFile, spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { promisify } from 'node:util';
import type { WorkerLogger } from '../utils/logger.js';
import {
  assertSafeDockerMountSourcePath,
  assertSeparateWorkspaceAndOutputPaths,
} from './docker-paths.js';
import {
  ScannerExecutionError,
  type ScannerCommandExecutor,
  type ScannerCommandRequest,
  type ScannerCommandResult,
} from './types.js';

const execFileAsync = promisify(execFile);
const KILL_GRACE_MS = 2_000;
const DOCKER_FORCE_REMOVE_TIMEOUT_MS = 5_000;
const SAFE_SUBPROCESS_PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin';
const SAFE_CONTAINER_NAME_REGEX = /^vs-scan-[A-Za-z0-9_.-]{4,80}$/;
const SAFE_LABEL_VALUE_REGEX = /^[A-Za-z0-9_.-]{1,64}$/;

const activeDockerContainers = new Set<string>();

export function getTrackedDockerContainers(): string[] {
  return Array.from(activeDockerContainers);
}

export function extractDockerContainerName(
  command: string,
  args: readonly string[]
): string | null {
  if (command !== 'docker' && pathBasename(command) !== 'docker') {
    return null;
  }
  if (args[0] !== 'run') {
    return null;
  }
  for (let i = 1; i < args.length; i += 1) {
    const token = args[i];
    if (!token) {
      continue;
    }
    if (token === '--') {
      break;
    }
    if (token.startsWith('--name=')) {
      const candidate = token.slice('--name='.length);
      return SAFE_CONTAINER_NAME_REGEX.test(candidate) ? candidate : null;
    }
    if (token === '--name' && i + 1 < args.length) {
      const candidate = args[i + 1]!;
      return SAFE_CONTAINER_NAME_REGEX.test(candidate) ? candidate : null;
    }
  }
  return null;
}

function pathBasename(cmd: string): string {
  const idx = cmd.lastIndexOf('/');
  return idx === -1 ? cmd : cmd.slice(idx + 1);
}

/**
 * Forces termination and removal of a named VibeShield scanner container (`docker rm -f`).
 * Never throws; returns true when the command succeeded or container was already absent.
 */
export async function forceRemoveDockerContainer(
  containerName: string,
  logger?: WorkerLogger
): Promise<boolean> {
  if (!SAFE_CONTAINER_NAME_REGEX.test(containerName)) {
    return false;
  }
  try {
    await execFileAsync('docker', ['rm', '-f', containerName], {
      env: createScrubbedScannerEnv(),
      timeout: DOCKER_FORCE_REMOVE_TIMEOUT_MS,
      windowsHide: true,
    });
    activeDockerContainers.delete(containerName);
    return true;
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (message.includes('No such container')) {
      activeDockerContainers.delete(containerName);
      return true;
    }
    logger?.warn('Failed to force-remove scanner container cleanly.', {
      containerName,
      error: message.slice(0, 200),
    });
    return false;
  }
}

/**
 * Terminates and removes all scanner containers currently tracked by this worker process.
 */
export async function cleanupActiveDockerContainers(logger?: WorkerLogger): Promise<{
  attempted: number;
  removed: number;
}> {
  const names = Array.from(activeDockerContainers);
  if (names.length === 0) {
    return { attempted: 0, removed: 0 };
  }
  const results = await Promise.all(names.map((name) => forceRemoveDockerContainer(name, logger)));
  return {
    attempted: names.length,
    removed: results.filter(Boolean).length,
  };
}

/**
 * Sweeps orphaned VibeShield-managed scanner containers left in the Docker daemon from
 * crashed or forcefully killed worker runs once older than `maxAgeMs`.
 */
export async function cleanupOrphanedDockerContainers(options: {
  maxAgeMs: number;
  logger?: WorkerLogger;
}): Promise<{ inspected: number; removed: number; failed: number }> {
  const maxAgeMs = Math.max(5_000, options.maxAgeMs);
  try {
    const { stdout } = await execFileAsync(
      'docker',
      [
        'ps',
        '-a',
        '--filter',
        'label=vibeshield.managed=true',
        '--format',
        '{{.Names}}\t{{.CreatedAt}}',
      ],
      {
        env: createScrubbedScannerEnv(),
        timeout: DOCKER_FORCE_REMOVE_TIMEOUT_MS,
        windowsHide: true,
      }
    );

    const lines = stdout
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);
    let inspected = 0;
    let removed = 0;
    let failed = 0;
    const nowMs = Date.now();

    for (const line of lines.slice(0, 200)) {
      const [name, createdRaw] = line.split('\t');
      if (!name || !SAFE_CONTAINER_NAME_REGEX.test(name) || activeDockerContainers.has(name)) {
        continue;
      }
      inspected += 1;
      const createdMs = createdRaw ? Date.parse(createdRaw.replace(/\s+[A-Z]{2,5}$/, '')) : NaN;
      if (Number.isFinite(createdMs) && nowMs - createdMs < maxAgeMs) {
        continue;
      }
      const ok = await forceRemoveDockerContainer(name, options.logger);
      if (ok) {
        removed += 1;
      } else {
        failed += 1;
      }
    }

    if (removed > 0 || failed > 0) {
      options.logger?.info('Completed orphaned scanner container sweep.', {
        inspected,
        removed,
        failed,
      });
    }
    return { inspected, removed, failed };
  } catch {
    return { inspected: 0, removed: 0, failed: 0 };
  }
}

export interface IsolatedDockerRunOptions {
  image: string;
  workspacePath: string;
  /**
   * Separate controlled writable host directory mounted exclusively at `/output`.
   * Must never equal or overlap with `workspacePath`.
   */
  outputPath?: string;
  memory: string;
  cpus: string;
  pidsLimit: number;
  containerArgs: readonly string[];
  extraReadOnlyMounts?: readonly { source: string; target: string }[];
  /**
   * Ephemeral per-execution writable bind mounts (never used for shared host DBs or workspaces).
   */
  extraWritableMounts?: readonly { source: string; target: string }[];
  envVars?: Record<string, string>;
  /**
   * Optional explicit safe container name (`vs-scan-...`); auto-generated when omitted so every
   * scanner container can be force-terminated on timeout, abort, or shutdown.
   */
  containerName?: string;
  /**
   * Optional bounded non-sensitive Docker labels applied to the container.
   */
  labels?: Record<string, string>;
}

/**
 * Builds hardened, networkless, read-only, non-root `docker run` arguments for executing
 * untrusted-repository scanners in an isolated container sandbox.
 */
export function buildIsolatedDockerRunArgs(options: IsolatedDockerRunOptions): string[] {
  const safeWorkspacePath = assertSafeDockerMountSourcePath(
    options.workspacePath,
    'Docker workspace path'
  );
  let safeOutputPath: string | undefined;
  if (options.outputPath !== undefined) {
    safeOutputPath = assertSafeDockerMountSourcePath(options.outputPath, 'Docker output path');
    assertSeparateWorkspaceAndOutputPaths(safeWorkspacePath, safeOutputPath);
  }

  const hostUid = typeof process.getuid === 'function' ? process.getuid() : 65532;
  const hostGid = typeof process.getgid === 'function' ? process.getgid() : 65532;
  const containerUser = hostUid !== 0 ? `${hostUid}:${hostGid}` : '65532:65532';

  const containerName =
    options.containerName && SAFE_CONTAINER_NAME_REGEX.test(options.containerName)
      ? options.containerName
      : `vs-scan-${randomUUID().replace(/-/g, '').slice(0, 16)}`;

  const args: string[] = [
    'run',
    '--rm',
    '--init',
    `--name=${containerName}`,
    '--label=vibeshield.managed=true',
    '--network=none',
    '--read-only',
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges:true',
    `--pids-limit=${options.pidsLimit}`,
    `--memory=${options.memory}`,
    `--cpus=${options.cpus}`,
    `--user=${containerUser}`,
    '--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=64m',
    '--workdir=/workspace',
    `--mount=type=bind,src=${safeWorkspacePath},dst=/workspace,readonly`,
  ];

  if (options.labels) {
    for (const [key, value] of Object.entries(options.labels)) {
      if (SAFE_LABEL_VALUE_REGEX.test(key) && SAFE_LABEL_VALUE_REGEX.test(value)) {
        args.push(`--label=${key}=${value}`);
      }
    }
  }

  if (safeOutputPath !== undefined) {
    args.push(`--mount=type=bind,src=${safeOutputPath},dst=/output`);
  }

  if (options.extraReadOnlyMounts) {
    for (const mount of options.extraReadOnlyMounts) {
      const safeSource = assertSafeDockerMountSourcePath(
        mount.source,
        'Docker read-only mount source'
      );
      if (/[\0\r\n,]/.test(mount.target) || !mount.target.startsWith('/')) {
        throw new ScannerExecutionError(
          'semgrep',
          'SCANNER_EXECUTION_FAILED',
          'Docker mount target must be an absolute path without unsafe characters.'
        );
      }
      args.push(`--mount=type=bind,src=${safeSource},dst=${mount.target},readonly`);
    }
  }

  if (options.extraWritableMounts) {
    for (const mount of options.extraWritableMounts) {
      const safeSource = assertSafeDockerMountSourcePath(
        mount.source,
        'Docker writable mount source'
      );
      if (/[\0\r\n,]/.test(mount.target) || !mount.target.startsWith('/')) {
        throw new ScannerExecutionError(
          'semgrep',
          'SCANNER_EXECUTION_FAILED',
          'Docker writable mount target must be an absolute path without unsafe characters.'
        );
      }
      if (mount.target === '/workspace' || mount.target.startsWith('/workspace/')) {
        throw new ScannerExecutionError(
          'semgrep',
          'SCANNER_EXECUTION_FAILED',
          'Writable mounts must never target the read-only /workspace directory.'
        );
      }
      if (
        safeOutputPath !== undefined &&
        (mount.target === '/output' || mount.target.startsWith('/output/'))
      ) {
        throw new ScannerExecutionError(
          'semgrep',
          'SCANNER_EXECUTION_FAILED',
          'Extra writable mounts must not overlap with /output.'
        );
      }
      args.push(`--mount=type=bind,src=${safeSource},dst=${mount.target}`);
    }
  }

  if (options.envVars) {
    for (const [key, value] of Object.entries(options.envVars)) {
      args.push('-e', `${key}=${value}`);
    }
  }

  args.push(options.image, ...options.containerArgs);
  return args;
}

/**
 * Returns a minimal scrubbed subprocess environment containing no database URIs,
 * Redis credentials, GitHub tokens, or worker HMAC secrets.
 */
export function createScrubbedScannerEnv(extraEnv?: Record<string, string>): NodeJS.ProcessEnv {
  return {
    PATH: process.env.PATH ?? SAFE_SUBPROCESS_PATH,
    HOME: '/tmp',
    TMPDIR: '/tmp',
    LANG: 'C.UTF-8',
    LC_ALL: 'C.UTF-8',
    ...extraEnv,
  };
}

/**
 * Executes a scanner command with `shell: false`, scrubbed environment, hard timeout,
 * `AbortSignal` cancellation, and bounded stdout/stderr capture.
 */
export const defaultScannerCommandExecutor: ScannerCommandExecutor = (
  request: ScannerCommandRequest
): Promise<ScannerCommandResult> => {
  return new Promise((resolve, reject) => {
    if (request.signal?.aborted) {
      reject(
        new ScannerExecutionError(
          request.scannerName,
          'SCANNER_ABORTED',
          `Scanner ${request.scannerName} aborted before launch.`
        )
      );
      return;
    }

    const containerName = extractDockerContainerName(request.command, request.args);
    if (containerName) {
      activeDockerContainers.add(containerName);
    }

    const child = spawn(request.command, [...request.args], {
      cwd: request.cwd,
      env: createScrubbedScannerEnv(),
      shell: false,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let timedOut = false;
    let aborted = false;
    let outputExceeded = false;
    let settled = false;
    let killEscalationTimer: ReturnType<typeof setTimeout> | null = null;
    let containerTerminationPromise: Promise<boolean> | null = null;

    const cleanupTimers = (): void => {
      clearTimeout(timeoutTimer);
      if (killEscalationTimer !== null) {
        clearTimeout(killEscalationTimer);
        killEscalationTimer = null;
      }
      if (request.signal) {
        request.signal.removeEventListener('abort', onAbort);
      }
    };

    const ensureContainerTerminated = (): void => {
      if (containerName && containerTerminationPromise === null) {
        containerTerminationPromise = forceRemoveDockerContainer(containerName);
      }
    };

    const terminateChild = (): void => {
      ensureContainerTerminated();
      if (child.killed) {
        return;
      }
      try {
        child.kill('SIGTERM');
      } catch {
        // Ignore if already exited.
      }
      if (killEscalationTimer === null) {
        killEscalationTimer = setTimeout(() => {
          try {
            child.kill('SIGKILL');
          } catch {
            // Ignore if already exited.
          }
        }, KILL_GRACE_MS);
        killEscalationTimer.unref?.();
      }
    };

    const onAbort = (): void => {
      aborted = true;
      terminateChild();
    };

    const timeoutTimer = setTimeout(() => {
      timedOut = true;
      terminateChild();
    }, request.timeoutMs);
    timeoutTimer.unref?.();

    if (request.signal) {
      request.signal.addEventListener('abort', onAbort, { once: true });
    }

    child.stdout?.on('data', (chunk: Buffer) => {
      if (outputExceeded || settled) {
        return;
      }
      stdoutBytes += chunk.length;
      if (stdoutBytes > request.maxOutputBytes) {
        outputExceeded = true;
        ensureContainerTerminated();
        try {
          child.kill('SIGKILL');
        } catch {
          // Ignore if already exited.
        }
        return;
      }
      stdoutChunks.push(chunk);
    });

    child.stderr?.on('data', (chunk: Buffer) => {
      if (outputExceeded || settled) {
        return;
      }
      stderrBytes += chunk.length;
      if (stderrBytes > request.maxOutputBytes) {
        outputExceeded = true;
        ensureContainerTerminated();
        try {
          child.kill('SIGKILL');
        } catch {
          // Ignore if already exited.
        }
        return;
      }
      stderrChunks.push(chunk);
    });

    child.on('error', (error: NodeJS.ErrnoException) => {
      if (settled) {
        return;
      }
      settled = true;
      cleanupTimers();
      if (containerName) {
        activeDockerContainers.delete(containerName);
      }

      if (error.code === 'ENOENT') {
        reject(
          new ScannerExecutionError(
            request.scannerName,
            'SCANNER_BINARY_MISSING',
            `Scanner executable "${request.command}" was not found.`
          )
        );
        return;
      }

      reject(
        new ScannerExecutionError(
          request.scannerName,
          'SCANNER_EXECUTION_FAILED',
          `Failed to launch scanner ${request.scannerName}: ${error.message}`
        )
      );
    });

    child.on('close', (exitCode) => {
      if (settled) {
        return;
      }
      settled = true;
      cleanupTimers();

      const finalize = async (): Promise<void> => {
        if (containerTerminationPromise) {
          await containerTerminationPromise.catch(() => false);
        }
        if (containerName) {
          activeDockerContainers.delete(containerName);
        }
      };

      void finalize().then(() => {
        if (outputExceeded) {
          reject(
            new ScannerExecutionError(
              request.scannerName,
              'SCANNER_OUTPUT_TOO_LARGE',
              `Scanner ${request.scannerName} output exceeded ${request.maxOutputBytes} bytes.`,
              exitCode
            )
          );
          return;
        }

        resolve({
          exitCode,
          stdout: Buffer.concat(stdoutChunks).toString('utf8'),
          stderr: Buffer.concat(stderrChunks).toString('utf8'),
          timedOut,
          aborted,
        });
      });
    });
  });
};
