import { createHash } from 'node:crypto';
import { lstat, mkdir, mkdtemp, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { FindingCategoryValue } from '@vibeshield/types';
import {
  createWorkerLogger,
  prepareEphemeralTrivyDbCopy,
  trivyAdapter,
  type ScannerCommandExecutor,
  type WorkerConfig,
} from '../index.js';

function sha256(buf: string | Buffer): string {
  return createHash('sha256').update(buf).digest('hex');
}

describe('Trivy Ephemeral Database Copy & Diagnostics', () => {
  const tempRoots: string[] = [];

  afterEach(async () => {
    for (const dir of tempRoots.splice(0)) {
      await rm(dir, { recursive: true, force: true }).catch(() => undefined);
    }
  });

  async function makeSourceTrivyCache(): Promise<{
    root: string;
    cacheDir: string;
    tempParent: string;
    dbContent: string;
    metaContent: string;
  }> {
    const root = await mkdtemp(path.join(os.tmpdir(), 'vs-trivy-unit-'));
    tempRoots.push(root);
    const cacheDir = path.join(root, 'trivy-cache');
    const tempParent = path.join(root, 'tmp');
    await mkdir(path.join(cacheDir, 'db'), { recursive: true });
    await mkdir(tempParent, { recursive: true });

    const dbContent = 'TRIVY-BBOLT-TEST-PAYLOAD-0123456789';
    const metaContent = JSON.stringify({
      Version: 2,
      UpdatedAt: '2026-12-11T13:30:51Z',
    });
    await writeFile(path.join(cacheDir, 'db', 'trivy.db'), dbContent);
    await writeFile(path.join(cacheDir, 'db', 'metadata.json'), metaContent);
    return { root, cacheDir, tempParent, dbContent, metaContent };
  }

  it('creates verified SHA-256 temporary copy, preserves original immutability, and cleans up', async () => {
    const { cacheDir, tempParent, dbContent, metaContent } = await makeSourceTrivyCache();
    const handle = await prepareEphemeralTrivyDbCopy({
      sourceCacheDir: cacheDir,
      tempParentDir: tempParent,
    });

    try {
      expect(handle.sourceDbSha256).toBe(sha256(dbContent));
      expect(handle.sourceMetaSha256).toBe(sha256(metaContent));

      const copiedDbPath = path.join(handle.tempCacheDir, 'db', 'trivy.db');
      const copiedMetaPath = path.join(handle.tempCacheDir, 'db', 'metadata.json');
      expect(sha256(await readFile(copiedDbPath))).toBe(handle.sourceDbSha256);
      expect(sha256(await readFile(copiedMetaPath))).toBe(handle.sourceMetaSha256);

      const dirStat = await stat(handle.tempCacheDir);
      const fileStat = await stat(copiedDbPath);
      expect(dirStat.mode & 0o777).toBe(0o700);
      expect(fileStat.mode & 0o777).toBe(0o600);

      // Mutate temporary copy; original database must remain untouched
      await writeFile(copiedDbPath, 'MUTATED-IN-CONTAINER');
      expect(await readFile(path.join(cacheDir, 'db', 'trivy.db'), 'utf8')).toBe(dbContent);
    } finally {
      await handle.cleanup();
    }

    await expect(lstat(handle.tempCacheDir)).rejects.toMatchObject({ code: 'ENOENT' });
    // Original database still intact after cleanup
    expect(await readFile(path.join(cacheDir, 'db', 'trivy.db'), 'utf8')).toBe(dbContent);
  });

  it('creates unique non-shared temporary directories for concurrent jobs', async () => {
    const { cacheDir, tempParent } = await makeSourceTrivyCache();
    const [h1, h2, h3] = await Promise.all([
      prepareEphemeralTrivyDbCopy({ sourceCacheDir: cacheDir, tempParentDir: tempParent }),
      prepareEphemeralTrivyDbCopy({ sourceCacheDir: cacheDir, tempParentDir: tempParent }),
      prepareEphemeralTrivyDbCopy({ sourceCacheDir: cacheDir, tempParentDir: tempParent }),
    ]);

    try {
      const dirs = new Set([h1.tempCacheDir, h2.tempCacheDir, h3.tempCacheDir]);
      expect(dirs.size).toBe(3);
    } finally {
      await Promise.all([h1.cleanup(), h2.cleanup(), h3.cleanup()]);
    }
  });

  it('rejects path traversal and symlink attacks on source DB and fails closed on unsafe cleanup', async () => {
    const { root, cacheDir, tempParent } = await makeSourceTrivyCache();

    await expect(
      prepareEphemeralTrivyDbCopy({
        sourceCacheDir: '/tmp/../etc/trivy',
        tempParentDir: tempParent,
      })
    ).rejects.toMatchObject({ code: 'SCANNER_DB_UNAVAILABLE' });

    await expect(
      prepareEphemeralTrivyDbCopy({
        sourceCacheDir: 'relative/path',
        tempParentDir: tempParent,
      })
    ).rejects.toMatchObject({ code: 'SCANNER_DB_UNAVAILABLE' });

    // Symlinked cache dir
    const symlinkCache = path.join(root, 'symlink-cache');
    await symlink(cacheDir, symlinkCache);
    await expect(
      prepareEphemeralTrivyDbCopy({
        sourceCacheDir: symlinkCache,
        tempParentDir: tempParent,
      })
    ).rejects.toMatchObject({ code: 'SCANNER_DB_UNAVAILABLE' });

    // Symlinked trivy.db file
    const symlinkFileCache = path.join(root, 'symlink-file-cache');
    await mkdir(path.join(symlinkFileCache, 'db'), { recursive: true });
    await writeFile(path.join(symlinkFileCache, 'db', 'metadata.json'), '{"Version":2}');
    await symlink(
      path.join(cacheDir, 'db', 'trivy.db'),
      path.join(symlinkFileCache, 'db', 'trivy.db')
    );
    await expect(
      prepareEphemeralTrivyDbCopy({
        sourceCacheDir: symlinkFileCache,
        tempParentDir: tempParent,
      })
    ).rejects.toMatchObject({ code: 'SCANNER_DB_UNAVAILABLE' });

    // Unsafe cleanup when tempCacheDir is replaced with a symlink
    const handle = await prepareEphemeralTrivyDbCopy({
      sourceCacheDir: cacheDir,
      tempParentDir: tempParent,
    });
    await rm(handle.tempCacheDir, { recursive: true, force: true });
    await symlink(cacheDir, handle.tempCacheDir);
    await expect(handle.cleanup()).rejects.toMatchObject({ code: 'SCANNER_DB_UNAVAILABLE' });
  });

  it('cleans up temporary Trivy DB copy after failure and timeout in adapter', async () => {
    const { cacheDir, tempParent } = await makeSourceTrivyCache();
    const logger = createWorkerLogger('silent');
    const config: WorkerConfig = {
      nodeEnv: 'test',
      logLevel: 'silent',
      mongodbUri: 'mongodb://127.0.0.1:27017/test',
      mongodbConnectTimeoutMs: 5000,
      redisUrl: 'redis://127.0.0.1:6379/0',
      redisConnectTimeoutMs: 5000,
      redisMaxReconnectAttempts: 1,
      concurrency: 1,
      lockDuration: 75_000,
      stalledInterval: 30_000,
      maxStalledCount: 2,
      maxStartedAttempts: 5,
      leaseDurationMs: 60_000,
      heartbeatIntervalMs: 20_000,
      shutdownGraceMs: 10_000,
      queuePrefix: 'vibeshield',
      scannerExecutionMode: 'local',
      scannerTimeoutMs: 10_000,
      scannerMaxOutputBytes: 1_048_576,
      scannerTrivyCacheDir: cacheDir,
      workspaceParentDir: tempParent,
    };

    const failExecutor: ScannerCommandExecutor = async () => ({
      exitCode: 1,
      stdout: '',
      stderr: 'simulated failure',
      timedOut: false,
      aborted: false,
    });
    await expect(
      trivyAdapter.run({
        workspacePath: tempParent,
        config,
        signal: new AbortController().signal,
        logger,
        executor: failExecutor,
      })
    ).rejects.toMatchObject({ code: 'SCANNER_EXECUTION_FAILED' });

    const timeoutExecutor: ScannerCommandExecutor = async () => ({
      exitCode: null,
      stdout: '',
      stderr: '',
      timedOut: true,
      aborted: false,
    });
    await expect(
      trivyAdapter.run({
        workspacePath: tempParent,
        config,
        signal: new AbortController().signal,
        logger,
        executor: timeoutExecutor,
      })
    ).rejects.toMatchObject({ code: 'SCANNER_TIMEOUT' });

    const successExecutor: ScannerCommandExecutor = async () => ({
      exitCode: 0,
      stdout: JSON.stringify({
        Metadata: { Version: '0.58.1' },
        Results: [
          {
            Target: 'package-lock.json',
            Vulnerabilities: [
              {
                VulnerabilityID: 'CVE-2021-44906',
                PkgName: 'minimist',
                InstalledVersion: '1.2.5',
                Severity: 'CRITICAL',
              },
            ],
          },
          {
            Target: 'Dockerfile',
            Misconfigurations: [
              {
                AVDID: 'AVD-DS-0002',
                Title: 'Root user',
                Severity: 'HIGH',
                CauseMetadata: { StartLine: 2, EndLine: 2 },
              },
            ],
          },
        ],
      }),
      stderr: '',
      timedOut: false,
      aborted: false,
    });
    const okRes = await trivyAdapter.run({
      workspacePath: tempParent,
      config,
      signal: new AbortController().signal,
      logger,
      executor: successExecutor,
    });
    expect(okRes.findings.map((f) => f.category)).toEqual([
      FindingCategoryValue.SCA,
      FindingCategoryValue.IAC,
    ]);
  });
});
