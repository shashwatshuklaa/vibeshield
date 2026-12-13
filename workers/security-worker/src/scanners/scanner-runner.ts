import { spawn } from 'node:child_process';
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

const KILL_GRACE_MS = 2_000;
const SAFE_SUBPROCESS_PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin';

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

  const args: string[] = [
    'run',
    '--rm',
    '--init',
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

    const terminateChild = (): void => {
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
};
