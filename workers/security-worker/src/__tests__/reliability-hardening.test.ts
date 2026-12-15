import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildIsolatedDockerRunArgs,
  checkSufficientDiskSpace,
  cleanupOrphanedWorkspaces,
  defaultScannerCommandExecutor,
  extractDockerContainerName,
  prepareEphemeralTrivyDbCopy,
} from '../index.js';

describe('Worker & Scanner Reliability Hardening', () => {
  const tempRoots: string[] = [];

  afterEach(async () => {
    for (const root of tempRoots.splice(0)) {
      await rm(root, { recursive: true, force: true }).catch(() => undefined);
    }
  });

  it('assigns unique managed container name and label in buildIsolatedDockerRunArgs while preserving isolation flags', () => {
    const args = buildIsolatedDockerRunArgs({
      image: 'aquasec/trivy:0.58.1',
      workspacePath: '/tmp/vs-ws-1',
      outputPath: '/tmp/vs-out-1',
      memory: '1024m',
      cpus: '1.0',
      pidsLimit: 64,
      containerArgs: ['fs', '/workspace'],
    });

    const containerName = extractDockerContainerName('docker', args);
    expect(containerName).toMatch(/^vs-scan-[a-f0-9]{16}$/);
    expect(args).toContain('--label=vibeshield.managed=true');
    expect(args).toContain('--network=none');
    expect(args).toContain('--read-only');
    expect(args).toContain('--cap-drop=ALL');
    expect(args).toContain('--security-opt=no-new-privileges:true');
    expect(args).toContain('--mount=type=bind,src=/tmp/vs-ws-1,dst=/workspace,readonly');
    expect(args).toContain('--mount=type=bind,src=/tmp/vs-out-1,dst=/output');
  });

  it('forces docker rm -f on named container when command times out or aborts', async () => {
    const tempDir = await mkdtemp(path.join(os.tmpdir(), 'vs-fake-docker-'));
    tempRoots.push(tempDir);

    const logFile = path.join(tempDir, 'docker-calls.log');
    const fakeDocker = path.join(tempDir, 'docker');
    await writeFile(
      fakeDocker,
      `#!/usr/bin/env node
const fs = require('node:fs');
const args = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(logFile)}, args.join(' ') + '\\n');
if (args[0] === 'run') {
  setTimeout(() => {}, 10000);
} else if (args[0] === 'rm') {
  process.exit(0);
}
`,
      'utf8'
    );
    await chmod(fakeDocker, 0o755);

    const prevPath = process.env.PATH ?? '';
    process.env.PATH = `${tempDir}:${prevPath}`;

    try {
      const containerName = 'vs-scan-testtimeout1234';
      const result = await defaultScannerCommandExecutor({
        scannerName: 'trivy',
        command: 'docker',
        args: ['run', `--name=${containerName}`, 'aquasec/trivy:0.58.1'],
        cwd: tempDir,
        timeoutMs: 120,
        maxOutputBytes: 65_536,
      });

      expect(result.timedOut).toBe(true);
      const calls = await readFile(logFile, 'utf8');
      expect(calls).toContain(`rm -f ${containerName}`);
    } finally {
      process.env.PATH = prevPath;
    }
  });

  it('checks disk space and performs single-pass source SHA-256 verification for Trivy DB copy', async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), 'vs-disk-trivy-'));
    tempRoots.push(root);

    const diskOk = await checkSufficientDiskSpace(root, 1024);
    expect(diskOk.ok).toBe(true);

    const impossibleCheck = await checkSufficientDiskSpace(root, Number.MAX_SAFE_INTEGER);
    expect(impossibleCheck.ok).toBe(false);

    const cacheDir = path.join(root, 'trivy-cache');
    const tempParent = path.join(root, 'tmp');
    await mkdir(path.join(cacheDir, 'db'), { recursive: true });
    await mkdir(tempParent, { recursive: true });
    await writeFile(path.join(cacheDir, 'db', 'trivy.db'), 'A'.repeat(64 * 1024));
    await writeFile(path.join(cacheDir, 'db', 'metadata.json'), '{"Version":2}');

    const handle = await prepareEphemeralTrivyDbCopy({
      sourceCacheDir: cacheDir,
      tempParentDir: tempParent,
    });
    expect(handle.sourceDbSha256).toHaveLength(64);
    await handle.cleanup();
  });

  it('cleans up orphaned scanner scratch directories inside expired worker roots', async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), 'vs-orphan-passa-'));
    tempRoots.push(root);

    const expiredWorkerDir = path.join(root, 'vs-worker-old-worker-1');
    const scratchOut = path.join(expiredWorkerDir, 'vs-scanner-out-123');
    const scratchTrivy = path.join(expiredWorkerDir, 'vs-trivy-db-456');
    await mkdir(scratchOut, { recursive: true });
    await mkdir(scratchTrivy, { recursive: true });
    await writeFile(path.join(scratchOut, 'report.json'), '{}');

    const result = await cleanupOrphanedWorkspaces({
      workspaceParentDir: root,
      currentWorkerId: 'active-worker-2',
      orphanGraceMs: 0,
      hasActiveWorkerLeaseInDb: async () => false,
      hasActiveScanLeaseInDb: async () => false,
    });

    expect(result.removedCount).toBeGreaterThanOrEqual(2);
    expect(result.failedCount).toBe(0);
  });
});
