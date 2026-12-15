import { createHash } from 'node:crypto';
import { createReadStream, createWriteStream } from 'node:fs';
import { chmod, lstat, mkdir, mkdtemp, realpath, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { checkSufficientDiskSpace } from '../utils/disk-space.js';
import { ScannerExecutionError } from './types.js';

const EPHEMERAL_TRIVY_PREFIX = 'vs-trivy-db-';

export interface EphemeralTrivyDbHandle {
  readonly tempCacheDir: string;
  readonly sourceDbSha256: string;
  readonly sourceMetaSha256: string;
  cleanup(): Promise<void>;
}

function assertSafePathInput(rawPath: string, label: string): string {
  if (typeof rawPath !== 'string' || rawPath.trim().length === 0 || rawPath.includes('\0')) {
    throw new ScannerExecutionError('trivy', 'SCANNER_DB_UNAVAILABLE', `Invalid ${label} path.`);
  }
  const trimmed = rawPath.trim();
  if (!path.isAbsolute(trimmed)) {
    throw new ScannerExecutionError(
      'trivy',
      'SCANNER_DB_UNAVAILABLE',
      `${label} must be an absolute path.`
    );
  }
  const segments = trimmed.split(/[\\/]+/);
  if (segments.includes('..')) {
    throw new ScannerExecutionError(
      'trivy',
      'SCANNER_DB_UNAVAILABLE',
      `${label} must not contain path traversal segments.`
    );
  }
  return path.resolve(trimmed);
}

async function assertRealNonSymlinkDir(dirPath: string, label: string): Promise<void> {
  let st;
  try {
    st = await lstat(dirPath);
  } catch {
    throw new ScannerExecutionError(
      'trivy',
      'SCANNER_DB_UNAVAILABLE',
      `${label} does not exist or is unreadable.`
    );
  }
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new ScannerExecutionError(
      'trivy',
      'SCANNER_DB_UNAVAILABLE',
      `${label} must be a real non-symlink directory.`
    );
  }
}

async function assertRealNonSymlinkFile(filePath: string, label: string): Promise<number> {
  let st;
  try {
    st = await lstat(filePath);
  } catch {
    throw new ScannerExecutionError(
      'trivy',
      'SCANNER_DB_UNAVAILABLE',
      `${label} does not exist or is unreadable.`
    );
  }
  if (st.isSymbolicLink() || !st.isFile() || st.size === 0) {
    throw new ScannerExecutionError(
      'trivy',
      'SCANNER_DB_UNAVAILABLE',
      `${label} must be a non-empty regular non-symlink file.`
    );
  }
  return st.size;
}

async function hashFileSha256(filePath: string): Promise<string> {
  const hash = createHash('sha256');
  const stream = createReadStream(filePath);
  for await (const chunk of stream) {
    hash.update(chunk as Buffer);
  }
  return hash.digest('hex');
}

async function copyAndVerifyFile(srcPath: string, dstPath: string, label: string): Promise<string> {
  const srcHasher = createHash('sha256');
  const hashTap = new Transform({
    transform(chunk: Buffer, _encoding, callback) {
      srcHasher.update(chunk);
      callback(null, chunk);
    },
  });
  await pipeline(createReadStream(srcPath), hashTap, createWriteStream(dstPath, { mode: 0o600 }));
  const srcHash = srcHasher.digest('hex');
  await chmod(dstPath, 0o600);
  const dstHash = await hashFileSha256(dstPath);
  if (srcHash !== dstHash) {
    throw new ScannerExecutionError(
      'trivy',
      'SCANNER_DB_UNAVAILABLE',
      `Temporary Trivy ${label} copy failed SHA-256 verification.`
    );
  }
  return srcHash;
}

/**
 * Creates a unique, unpredictable, per-execution temporary working copy of the provisioned
 * Trivy vulnerability database (`db/trivy.db` + `db/metadata.json`), verifies SHA-256 integrity
 * before use, leaves the original database untouched, and provides a containment-checked cleanup().
 */
export async function prepareEphemeralTrivyDbCopy(options: {
  sourceCacheDir: string;
  tempParentDir?: string;
}): Promise<EphemeralTrivyDbHandle> {
  const sourceCacheDir = assertSafePathInput(options.sourceCacheDir, 'Trivy cache directory');
  const tempParentInput = assertSafePathInput(
    options.tempParentDir ?? os.tmpdir(),
    'Trivy temp parent directory'
  );

  await assertRealNonSymlinkDir(sourceCacheDir, 'Trivy cache directory');
  const sourceDbDir = path.join(sourceCacheDir, 'db');
  await assertRealNonSymlinkDir(sourceDbDir, 'Trivy db directory');

  const sourceDbFile = path.join(sourceDbDir, 'trivy.db');
  const sourceMetaFile = path.join(sourceDbDir, 'metadata.json');
  const dbBytes = await assertRealNonSymlinkFile(sourceDbFile, 'Trivy db/trivy.db');
  const metaBytes = await assertRealNonSymlinkFile(sourceMetaFile, 'Trivy db/metadata.json');

  const resolvedTempParent = await realpath(tempParentInput);
  const requiredDiskBytes = dbBytes + metaBytes + 16 * 1024 * 1024;
  const diskCheck = await checkSufficientDiskSpace(resolvedTempParent, requiredDiskBytes);
  if (!diskCheck.ok) {
    throw new ScannerExecutionError(
      'trivy',
      'SCANNER_DB_UNAVAILABLE',
      'Insufficient free disk space to prepare temporary Trivy vulnerability database.'
    );
  }
  const tempCacheDir = await mkdtemp(path.join(resolvedTempParent, EPHEMERAL_TRIVY_PREFIX));

  let cleaned = false;
  const cleanup = async (): Promise<void> => {
    if (cleaned) {
      return;
    }

    let st;
    try {
      st = await lstat(tempCacheDir);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'ENOENT') {
        cleaned = true;
        return;
      }
      throw new ScannerExecutionError(
        'trivy',
        'SCANNER_DB_UNAVAILABLE',
        'Failed to inspect temporary Trivy DB directory during cleanup.'
      );
    }

    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new ScannerExecutionError(
        'trivy',
        'SCANNER_DB_UNAVAILABLE',
        'Refused cleanup: temporary Trivy DB path is not a regular directory.'
      );
    }

    const resolvedTarget = await realpath(tempCacheDir);
    const resolvedSource = await realpath(sourceCacheDir);
    const expectedPrefix = `${resolvedTempParent}${path.sep}${EPHEMERAL_TRIVY_PREFIX}`;
    if (!resolvedTarget.startsWith(expectedPrefix) || resolvedTarget === resolvedSource) {
      throw new ScannerExecutionError(
        'trivy',
        'SCANNER_DB_UNAVAILABLE',
        'Refused cleanup: temporary Trivy DB path failed containment check.'
      );
    }

    await rm(tempCacheDir, { recursive: true, force: true });
    cleaned = true;
  };

  try {
    await chmod(tempCacheDir, 0o700);
    const tempDbDir = path.join(tempCacheDir, 'db');
    await mkdir(tempDbDir, { mode: 0o700 });
    await chmod(tempDbDir, 0o700);

    const sourceMetaSha256 = await copyAndVerifyFile(
      sourceMetaFile,
      path.join(tempDbDir, 'metadata.json'),
      'metadata.json'
    );
    const sourceDbSha256 = await copyAndVerifyFile(
      sourceDbFile,
      path.join(tempDbDir, 'trivy.db'),
      'trivy.db'
    );

    return {
      tempCacheDir,
      sourceDbSha256,
      sourceMetaSha256,
      cleanup,
    };
  } catch (error) {
    await cleanup().catch(() => undefined);
    throw error;
  }
}
