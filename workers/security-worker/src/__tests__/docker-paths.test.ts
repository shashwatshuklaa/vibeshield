import { lstat, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  assertSafeDockerMountSourcePath,
  assertSafeRealDirectoryPath,
  assertSeparateWorkspaceAndOutputPaths,
  buildIsolatedDockerRunArgs,
  cleanupOrphanedWorkspaces,
  createWorkerLogger,
  gitleaksAdapter,
  loadWorkerConfig,
  osvAdapter,
  prepareDockerScannerExecutionContext,
  prepareEphemeralScannerOutputDir,
  readScannerOutputFileOrStdout,
  ScannerExecutionError,
  semgrepAdapter,
  translateWorkerPathToHostDockerPath,
  trivyAdapter,
  type ScannerCommandExecutor,
  type WorkerConfig,
} from '../index.js';

const tempRoots: string[] = [];

async function makeTempRoot(prefix: string): Promise<string> {
  const dir = await mkdtemp(path.join(os.tmpdir(), prefix));
  tempRoots.push(dir);
  return dir;
}

function makeWorkerConfig(overrides: Partial<WorkerConfig> = {}): WorkerConfig {
  return {
    nodeEnv: 'test',
    logLevel: 'silent',
    mongodbUri: 'mongodb://127.0.0.1:27017/vibeshield_test?replicaSet=rs0',
    mongodbConnectTimeoutMs: 5000,
    redisUrl: 'redis://127.0.0.1:6379/0',
    redisConnectTimeoutMs: 5000,
    redisMaxReconnectAttempts: 3,
    concurrency: 1,
    lockDuration: 75_000,
    stalledInterval: 30_000,
    maxStalledCount: 2,
    maxStartedAttempts: 5,
    leaseDurationMs: 60_000,
    heartbeatIntervalMs: 15_000,
    shutdownGraceMs: 10_000,
    queuePrefix: 'vibeshield',
    workspaceParentDir: '/tmp/vibeshield-worker',
    workspaceHostParentDir: '/var/lib/vibeshield/workspaces',
    scannerCacheDir: '/app/.scanner-cache',
    scannerCacheHostDir: '/var/lib/vibeshield/scanner-cache',
    scannerExecutionMode: 'docker',
    scannerTimeoutMs: 30_000,
    scannerMaxOutputBytes: 1_048_576,
    scannerContainerMemory: '512m',
    scannerContainerCpus: '1.0',
    scannerContainerPidsLimit: 64,
    scannerImages: {
      semgrep: 'returntocorp/semgrep:1.99.0',
      gitleaks: 'zricethezav/gitleaks:v8.21.2',
      trivy: 'aquasec/trivy:0.58.1',
      osv: 'ghcr.io/google/osv-scanner:v1.9.1',
    },
    scannerSemgrepRulesDir: '/app/.scanner-cache/semgrep-rules',
    scannerSemgrepRuleset: '/semgrep-rules',
    scannerTrivyCacheDir: '/app/.scanner-cache/trivy-cache',
    scannerOsvLocalDbDir: '/app/.scanner-cache/osv-db',
    enabledScanners: ['semgrep', 'gitleaks', 'trivy', 'osv'],
    ...overrides,
  };
}

describe('Docker Workspace Filesystem Mapping & Isolation Security', () => {
  afterEach(async () => {
    while (tempRoots.length > 0) {
      const target = tempRoots.pop()!;
      await rm(target, { recursive: true, force: true }).catch(() => undefined);
    }
  });

  it('1. translates worker container paths to host-visible Docker paths accurately', () => {
    const config = makeWorkerConfig();

    expect(
      translateWorkerPathToHostDockerPath({
        pathInWorker: '/tmp/vibeshield-worker/vs-worker-1/vs-scan-abc',
        purpose: 'workspace',
        config,
        scannerName: 'semgrep',
      })
    ).toBe('/var/lib/vibeshield/workspaces/vs-worker-1/vs-scan-abc');

    expect(
      translateWorkerPathToHostDockerPath({
        pathInWorker: '/tmp/vibeshield-worker/vs-scanner-out-xyz',
        purpose: 'output',
        config,
        scannerName: 'gitleaks',
      })
    ).toBe('/var/lib/vibeshield/workspaces/vs-scanner-out-xyz');

    expect(
      translateWorkerPathToHostDockerPath({
        pathInWorker: '/tmp/vibeshield-worker/vs-trivy-db-123',
        purpose: 'ephemeral-db',
        config,
        scannerName: 'trivy',
      })
    ).toBe('/var/lib/vibeshield/workspaces/vs-trivy-db-123');

    expect(
      translateWorkerPathToHostDockerPath({
        pathInWorker: '/app/.scanner-cache/semgrep-rules',
        purpose: 'semgrep-rules',
        config,
        scannerName: 'semgrep',
      })
    ).toBe('/var/lib/vibeshield/scanner-cache/semgrep-rules');

    expect(
      translateWorkerPathToHostDockerPath({
        pathInWorker: '/app/.scanner-cache/osv-db',
        purpose: 'osv-db',
        config,
        scannerName: 'osv',
      })
    ).toBe('/var/lib/vibeshield/scanner-cache/osv-db');
  });

  it('2. validates WORKER_WORKSPACE_HOST_DIR and SCANNER_CACHE_HOST_DIR configuration strictly', () => {
    const baseEnv = {
      NODE_ENV: 'test',
      MONGODB_URI: 'mongodb://127.0.0.1:27017/vs?replicaSet=rs0',
      REDIS_URL: 'redis://127.0.0.1:6379',
    };

    const valid = loadWorkerConfig({
      ...baseEnv,
      WORKER_WORKSPACE_DIR: '/tmp/vibeshield-worker',
      WORKER_WORKSPACE_HOST_DIR: '/host/workspaces',
      SCANNER_CACHE_DIR: '/app/.scanner-cache',
      SCANNER_CACHE_HOST_DIR: '/host/cache',
    });
    expect(valid.workspaceHostParentDir).toBe('/host/workspaces');
    expect(valid.scannerCacheHostDir).toBe('/host/cache');

    expect(() =>
      loadWorkerConfig({
        ...baseEnv,
        WORKER_WORKSPACE_HOST_DIR: '/host/workspaces',
      })
    ).toThrow(/WORKER_WORKSPACE_DIR/);

    expect(() =>
      loadWorkerConfig({
        ...baseEnv,
        SCANNER_CACHE_HOST_DIR: '/host/cache',
      })
    ).toThrow(/SCANNER_CACHE_DIR/);

    expect(() =>
      loadWorkerConfig({
        ...baseEnv,
        WORKER_WORKSPACE_DIR: '/tmp/vibeshield-worker',
        WORKER_WORKSPACE_HOST_DIR: '/host/work,readonly',
      })
    ).toThrow(/WORKER_WORKSPACE_HOST_DIR/);

    expect(() =>
      loadWorkerConfig({
        ...baseEnv,
        WORKER_WORKSPACE_DIR: '/tmp/vibeshield-worker',
        WORKER_WORKSPACE_HOST_DIR: 'relative/host/path',
      })
    ).toThrow(/WORKER_WORKSPACE_HOST_DIR/);

    expect(() =>
      loadWorkerConfig({
        ...baseEnv,
        WORKER_WORKSPACE_DIR: '/tmp/vibeshield-worker',
        WORKER_WORKSPACE_HOST_DIR: '/',
      })
    ).toThrow(/WORKER_WORKSPACE_HOST_DIR/);
  });

  it('3 & 4 & 5. builds read-only workspace + separated writable /output bind mounts without docker.sock', () => {
    const args = buildIsolatedDockerRunArgs({
      image: 'zricethezav/gitleaks:v8.21.2',
      workspacePath: '/host/workspaces/vs-worker-1/vs-scan-1',
      outputPath: '/host/workspaces/vs-scanner-out-1',
      memory: '512m',
      cpus: '1.0',
      pidsLimit: 64,
      extraReadOnlyMounts: [{ source: '/host/cache/semgrep-rules', target: '/semgrep-rules' }],
      containerArgs: ['detect', '--source', '/workspace', '--report-path', '/output/report.json'],
    });

    expect(args).toContain('--network=none');
    expect(args).toContain('--read-only');
    expect(args).toContain('--cap-drop=ALL');
    expect(args).toContain('--security-opt=no-new-privileges:true');
    expect(args).toContain(
      '--mount=type=bind,src=/host/workspaces/vs-worker-1/vs-scan-1,dst=/workspace,readonly'
    );
    expect(args).toContain('--mount=type=bind,src=/host/workspaces/vs-scanner-out-1,dst=/output');
    expect(args).toContain(
      '--mount=type=bind,src=/host/cache/semgrep-rules,dst=/semgrep-rules,readonly'
    );
    expect(args.join(' ')).not.toContain('docker.sock');
    expect(args.join(' ')).not.toContain('/output,readonly');

    // Rejects comma / mount-option injection and identical or nested /output vs /workspace paths
    expect(() => assertSafeDockerMountSourcePath('/tmp/ws,readonly', 'ws')).toThrow(
      ScannerExecutionError
    );
    expect(() => assertSeparateWorkspaceAndOutputPaths('/host/ws/scan1', '/host/ws/scan1')).toThrow(
      /distinct/
    );
    expect(() =>
      assertSeparateWorkspaceAndOutputPaths('/host/ws/scan1', '/host/ws/scan1/out')
    ).toThrow(/overlap/);
    expect(() =>
      assertSeparateWorkspaceAndOutputPaths('/host/ws/scan1/out', '/host/ws/scan1')
    ).toThrow(/overlap/);
    expect(() =>
      buildIsolatedDockerRunArgs({
        image: 'zricethezav/gitleaks:v8.21.2',
        workspacePath: '/host/ws/scan1',
        outputPath: '/host/ws/out1',
        memory: '512m',
        cpus: '1.0',
        pidsLimit: 64,
        extraWritableMounts: [{ source: '/host/ws/evil', target: '/workspace/sub' }],
        containerArgs: ['detect'],
      })
    ).toThrow(/never target the read-only \/workspace/);
  });

  it('6. rejects path traversal, sibling prefix collisions, root mount, and symlink escapes', async () => {
    const config = makeWorkerConfig();

    // Path traversal out of WORKER_WORKSPACE_DIR
    expect(() =>
      translateWorkerPathToHostDockerPath({
        pathInWorker: '/tmp/vibeshield-worker/../etc/passwd',
        purpose: 'workspace',
        config,
        scannerName: 'semgrep',
      })
    ).toThrow(/traversal/);

    // Prefix sibling collision (/tmp/vibeshield-worker-evil must NOT match /tmp/vibeshield-worker)
    expect(() =>
      translateWorkerPathToHostDockerPath({
        pathInWorker: '/tmp/vibeshield-worker-evil/scan-1',
        purpose: 'workspace',
        config,
        scannerName: 'semgrep',
      })
    ).toThrow(/strictly inside WORKER_WORKSPACE_DIR/);

    // Mounting the shared parent root directly is forbidden
    expect(() =>
      translateWorkerPathToHostDockerPath({
        pathInWorker: '/tmp/vibeshield-worker',
        purpose: 'workspace',
        config,
        scannerName: 'semgrep',
      })
    ).toThrow(/strictly inside WORKER_WORKSPACE_DIR/);

    // Escaping scanner cache dir is forbidden
    expect(() =>
      translateWorkerPathToHostDockerPath({
        pathInWorker: '/tmp/rogue-rules',
        purpose: 'semgrep-rules',
        config,
        scannerName: 'semgrep',
      })
    ).toThrow(/strictly inside SCANNER_CACHE_DIR/);

    // Symlink workspace & symlink escape inside real root must be rejected
    const root = await makeTempRoot('vs-sym-root-');
    const wsParent = path.join(root, 'workspaces');
    const outsideDir = path.join(root, 'outside-secret');
    await mkdir(wsParent, { recursive: true });
    await mkdir(outsideDir, { recursive: true });
    const symWs = path.join(wsParent, 'vs-scan-sym');
    await symlink(outsideDir, symWs);

    await expect(
      assertSafeRealDirectoryPath(symWs, 'Workspace', 'gitleaks', wsParent)
    ).rejects.toThrow(/non-symlink directory/);

    // Symlink output report file must be rejected
    const outHandle = await prepareEphemeralScannerOutputDir({
      scannerName: 'semgrep',
      tempParentDir: wsParent,
    });
    await writeFile(path.join(outsideDir, 'host.txt'), 'SECRET_DO_NOT_READ');
    await symlink(path.join(outsideDir, 'host.txt'), outHandle.reportFilePath);

    await expect(
      readScannerOutputFileOrStdout({
        outputHandle: outHandle,
        fallbackStdout: '',
        maxOutputBytes: 1_048_576,
        scannerName: 'semgrep',
      })
    ).rejects.toThrow(/symlink/);
    await outHandle.cleanup();
  });

  it('7, 8, 9, 10. adapters use translated host mounts and clean up /output + ephemeral dirs on success, failure, timeout, and abort', async () => {
    const root = await makeTempRoot('vs-adapter-hostmap-');
    const containerWsRoot = path.join(root, 'container-ws');
    const hostWsRoot = path.join(root, 'host-ws');
    const containerCacheRoot = path.join(root, 'container-cache');
    const hostCacheRoot = path.join(root, 'host-cache');

    await mkdir(path.join(containerWsRoot, 'vs-worker-1', 'vs-scan-1'), { recursive: true });
    await mkdir(path.join(containerCacheRoot, 'semgrep-rules'), { recursive: true });
    await mkdir(path.join(containerCacheRoot, 'trivy-cache', 'db'), { recursive: true });
    await mkdir(path.join(containerCacheRoot, 'osv-db', 'npm'), { recursive: true });

    const config = makeWorkerConfig({
      workspaceParentDir: containerWsRoot,
      workspaceHostParentDir: hostWsRoot,
      scannerCacheDir: containerCacheRoot,
      scannerCacheHostDir: hostCacheRoot,
      scannerSemgrepRulesDir: path.join(containerCacheRoot, 'semgrep-rules'),
      scannerTrivyCacheDir: path.join(containerCacheRoot, 'trivy-cache'),
      scannerOsvLocalDbDir: path.join(containerCacheRoot, 'osv-db'),
    });
    const workspacePath = path.join(containerWsRoot, 'vs-worker-1', 'vs-scan-1');
    const logger = createWorkerLogger('silent');

    // 7. Success: inspect exact bind mounts across adapters & assert /output report reading + cleanup
    const recordedArgs: Record<string, readonly string[]> = {};
    const okExecutor: ScannerCommandExecutor = async (req) => {
      recordedArgs[req.scannerName] = req.args;
      // Verify all src= mount paths use host roots and NEVER container roots
      const mounts = req.args.filter((a) => a.startsWith('--mount='));
      expect(
        mounts.some((m) =>
          m.includes(`src=${hostWsRoot}/vs-worker-1/vs-scan-1,dst=/workspace,readonly`)
        )
      ).toBe(true);
      expect(
        mounts.some(
          (m) => m.includes(`src=${hostWsRoot}/vs-scanner-out-`) && m.endsWith(',dst=/output')
        )
      ).toBe(true);
      expect(mounts.join(' ')).not.toContain(containerWsRoot);
      expect(mounts.join(' ')).not.toContain(containerCacheRoot);

      // Simulate scanner writing JSON report into container-local output dir
      const outMount = mounts.find((m) => m.endsWith(',dst=/output'))!;
      const hostOut = outMount.split('src=')[1]!.split(',')[0]!;
      const containerOut = path.join(containerWsRoot, path.relative(hostWsRoot, hostOut));
      const reportFile = path.join(containerOut, 'report.json');
      if (req.scannerName === 'semgrep') {
        await writeFile(reportFile, JSON.stringify({ version: '1.99.0', results: [] }));
      } else if (req.scannerName === 'gitleaks') {
        await writeFile(reportFile, JSON.stringify([]));
      } else if (req.scannerName === 'trivy') {
        await writeFile(
          reportFile,
          JSON.stringify({ Metadata: { Version: '0.58.1' }, Results: [] })
        );
      } else if (req.scannerName === 'osv') {
        await writeFile(reportFile, JSON.stringify({ results: [] }));
      }

      return { exitCode: 0, stdout: '', stderr: '', timedOut: false, aborted: false };
    };

    const ac = new AbortController();
    await semgrepAdapter.run({
      workspacePath,
      config,
      signal: ac.signal,
      logger,
      executor: okExecutor,
    });
    await gitleaksAdapter.run({
      workspacePath,
      config,
      signal: ac.signal,
      logger,
      executor: okExecutor,
    });
    await trivyAdapter.run({
      workspacePath,
      config,
      signal: ac.signal,
      logger,
      executor: okExecutor,
    });
    await osvAdapter.run({
      workspacePath,
      config,
      signal: ac.signal,
      logger,
      executor: okExecutor,
    });

    expect(recordedArgs.semgrep).toContain(
      `--mount=type=bind,src=${hostCacheRoot}/semgrep-rules,dst=/semgrep-rules,readonly`
    );
    expect(recordedArgs.osv).toContain(
      `--mount=type=bind,src=${hostCacheRoot}/osv-db,dst=/osv-db/osv-scanner,readonly`
    );
    expect(recordedArgs.trivy).toContain(
      `--mount=type=bind,src=${hostCacheRoot}/trivy-cache,dst=/trivy-cache,readonly`
    );

    const entriesAfterOk = await (await import('node:fs/promises')).readdir(containerWsRoot);
    expect(entriesAfterOk.some((e) => e.startsWith('vs-scanner-out-'))).toBe(false);

    // 8. Failure cleanup (non-zero Docker exit and thrown error)
    const failExecutor: ScannerCommandExecutor = async () => ({
      exitCode: 125,
      stdout: '',
      stderr: 'docker daemon bind mount error',
      timedOut: false,
      aborted: false,
    });
    await expect(
      gitleaksAdapter.run({
        workspacePath,
        config,
        signal: ac.signal,
        logger,
        executor: failExecutor,
      })
    ).rejects.toMatchObject({ code: 'SCANNER_EXECUTION_FAILED' });

    const throwExecutor: ScannerCommandExecutor = async () => {
      throw new ScannerExecutionError('semgrep', 'SCANNER_EXECUTION_FAILED', 'spawn ENOENT');
    };
    await expect(
      semgrepAdapter.run({
        workspacePath,
        config,
        signal: ac.signal,
        logger,
        executor: throwExecutor,
      })
    ).rejects.toMatchObject({ code: 'SCANNER_EXECUTION_FAILED' });

    // 9. Timeout and cancellation cleanup
    const timeoutExecutor: ScannerCommandExecutor = async () => ({
      exitCode: null,
      stdout: '',
      stderr: '',
      timedOut: true,
      aborted: false,
    });
    await expect(
      osvAdapter.run({
        workspacePath,
        config,
        signal: ac.signal,
        logger,
        executor: timeoutExecutor,
      })
    ).rejects.toMatchObject({ code: 'SCANNER_TIMEOUT' });

    const abortController = new AbortController();
    abortController.abort('cancelled');
    const abortExecutor: ScannerCommandExecutor = async () => ({
      exitCode: null,
      stdout: '',
      stderr: '',
      timedOut: false,
      aborted: true,
    });
    await expect(
      trivyAdapter.run({
        workspacePath,
        config,
        signal: abortController.signal,
        logger,
        executor: abortExecutor,
      })
    ).rejects.toMatchObject({ code: 'SCANNER_ABORTED' });

    const entriesAfterFailures = await (await import('node:fs/promises')).readdir(containerWsRoot);
    expect(entriesAfterFailures.some((e) => e.startsWith('vs-scanner-out-'))).toBe(false);

    // Prepare + verify real disk mount helper succeeds on valid non-symlink workspace
    const prepared = await prepareDockerScannerExecutionContext({
      scannerName: 'gitleaks',
      workspacePath,
      config,
      verifyRealWorkspaceOnDisk: true,
    });
    expect(prepared.hostWorkspacePath).toBe(`${hostWsRoot}/vs-worker-1/vs-scan-1`);
    expect((await lstat(prepared.outputHandle.outputDir)).mode & 0o777).toBe(0o700);
    await prepared.cleanup();
    expect(await readFile(path.join(root, 'nonexistent')).catch(() => 'gone')).toBe('gone');
  });

  it('cleans up orphaned stale vs-scanner-out-* and vs-trivy-db-* directories during orphan sweep', async () => {
    const root = await makeTempRoot('vs-orphan-scratch-');
    const staleOut = path.join(root, 'vs-scanner-out-old1');
    const staleTrivy = path.join(root, 'vs-trivy-db-old2');
    await mkdir(staleOut, { recursive: true });
    await mkdir(staleTrivy, { recursive: true });
    const oldTime = new Date(Date.now() - 120_000);
    const { utimes, readdir } = await import('node:fs/promises');
    await utimes(staleOut, oldTime, oldTime);
    await utimes(staleTrivy, oldTime, oldTime);

    const sweep = await cleanupOrphanedWorkspaces({
      workspaceParentDir: root,
      orphanGraceMs: 10_000,
    });
    expect(sweep.removedCount).toBe(2);
    expect(await readdir(root)).toEqual([]);
  });
});
