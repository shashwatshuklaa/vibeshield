import { randomUUID } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { lstat, mkdir, open, readdir, realpath, rename, rm, rmdir, unlink } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { isDatabaseConnected, ScanModel } from '@vibeshield/database';
import { formatSafeWorkerMessage, type WorkerLogger } from '../utils/logger.js';
import {
  ArchiveExtractionError,
  cleanupWorkspaceDirectory,
  DEFAULT_WORKSPACE_ROOT_DIRNAME,
  WORKSPACE_DIR_PREFIX,
} from './archive-extractor.js';

export const WORKER_WORKSPACE_ROOT_PREFIX = 'vs-worker-';
export const WORKER_LEASE_FILE_SUFFIX = '.lease.json';
export const WORKER_LEASE_TMP_INFIX = '.lease.json.tmp-';
const MAX_CLEANUP_SCAN_ENTRIES = 500;
const MAX_LEASE_FILE_BYTES = 4096;
const SAFE_WORKER_ID_REGEX = /^[a-zA-Z0-9._-]{1,128}$/;
const WORKSPACE_SCAN_ID_PREFIX_REGEX = new RegExp(`^${WORKSPACE_DIR_PREFIX}([a-f0-9]{24})-`);

export interface WorkerWorkspaceLeaseRecord {
  readonly workerId: string;
  readonly leaseTokenNonce: string;
  readonly acquiredAt: string;
  readonly heartbeatAt: string;
  readonly expiresAt: string;
}

export interface WorkerWorkspaceOwnershipHandle {
  readonly workerId: string;
  readonly baseWorkspaceParentDir: string;
  readonly workerWorkspaceDir: string;
  readonly leaseFilePath: string;
  renew(): Promise<void>;
  release(): Promise<void>;
}

export interface AcquireWorkerWorkspaceLeaseOptions {
  workerId: string;
  workspaceParentDir?: string;
  leaseDurationMs: number;
  heartbeatIntervalMs: number;
  logger?: WorkerLogger;
}

export interface CleanupOrphanedWorkspacesOptions {
  workspaceParentDir?: string;
  currentWorkerId?: string;
  orphanGraceMs?: number;
  maxEntriesToInspect?: number;
  hasActiveWorkerLeaseInDb?: (workerId: string) => Promise<boolean>;
  hasActiveScanLeaseInDb?: (scanId: string) => Promise<boolean>;
  logger?: WorkerLogger;
}

type LeaseReadResult =
  | { status: 'MISSING' }
  | { status: 'VALID'; record: WorkerWorkspaceLeaseRecord; mtimeMs: number }
  | { status: 'CORRUPT'; mtimeMs: number };

function isLeaseStagingEntry(entryName: string): boolean {
  return (
    entryName.startsWith(WORKER_WORKSPACE_ROOT_PREFIX) && entryName.includes(WORKER_LEASE_TMP_INFIX)
  );
}

function isLeaseFileEntry(entryName: string): boolean {
  return (
    entryName.startsWith(WORKER_WORKSPACE_ROOT_PREFIX) &&
    entryName.endsWith(WORKER_LEASE_FILE_SUFFIX) &&
    !entryName.includes(WORKER_LEASE_TMP_INFIX)
  );
}

function assertSafeWorkerIdForPath(workerId: string): string {
  const trimmed = typeof workerId === 'string' ? workerId.trim() : '';
  if (
    !SAFE_WORKER_ID_REGEX.test(trimmed) ||
    trimmed === '.' ||
    trimmed === '..' ||
    trimmed.includes('..')
  ) {
    throw new ArchiveExtractionError(
      'INVALID_EXTRACTION_CONFIG',
      'Worker identity contains unsafe characters for filesystem isolation.'
    );
  }
  return trimmed;
}

function resolveBaseWorkspaceParentDir(rawParentDir?: string): string {
  const candidate = rawParentDir ?? path.join(os.tmpdir(), DEFAULT_WORKSPACE_ROOT_DIRNAME);
  if (typeof candidate !== 'string' || candidate.trim().length === 0 || candidate.includes('\0')) {
    throw new ArchiveExtractionError(
      'INVALID_EXTRACTION_CONFIG',
      'Workspace parent directory must be a non-empty path.'
    );
  }
  const resolved = path.resolve(candidate.trim());
  if (resolved === path.parse(resolved).root) {
    throw new ArchiveExtractionError(
      'INVALID_EXTRACTION_CONFIG',
      'Workspace parent directory must not be the filesystem root.'
    );
  }
  return resolved;
}

function assertOwnedNonSymlink(
  statInfo: Awaited<ReturnType<typeof lstat>>,
  expectedType: 'directory' | 'file',
  pathsToRedact: readonly string[]
): void {
  if (statInfo.isSymbolicLink()) {
    throw new ArchiveExtractionError(
      'WORKSPACE_CONTAINMENT_ERROR',
      'Refusing workspace ownership operation on symbolic link.',
      pathsToRedact
    );
  }
  if (expectedType === 'directory' && !statInfo.isDirectory()) {
    throw new ArchiveExtractionError(
      'WORKSPACE_CONTAINMENT_ERROR',
      'Expected directory during workspace ownership validation.',
      pathsToRedact
    );
  }
  if (expectedType === 'file' && !statInfo.isFile()) {
    throw new ArchiveExtractionError(
      'WORKSPACE_CONTAINMENT_ERROR',
      'Expected regular file during workspace ownership validation.',
      pathsToRedact
    );
  }
  if (typeof process.getuid === 'function' && statInfo.uid !== process.getuid()) {
    throw new ArchiveExtractionError(
      'WORKSPACE_CONTAINMENT_ERROR',
      'Workspace ownership entry is not owned by the current worker user.',
      pathsToRedact
    );
  }
}

async function ensureTrustedDirectory(
  targetDir: string,
  expectedParentRealpath?: string
): Promise<string> {
  await mkdir(targetDir, { recursive: true, mode: 0o700 });
  const statInfo = await lstat(targetDir);
  if (statInfo.isSymbolicLink() || !statInfo.isDirectory()) {
    throw new ArchiveExtractionError(
      'WORKSPACE_CONTAINMENT_ERROR',
      'Workspace directory failed non-symlink directory check.',
      [targetDir]
    );
  }

  if (typeof process.getuid === 'function') {
    const modeBits = Number(statInfo.mode) & 0o7777;
    const isOwned = Number(statInfo.uid) === process.getuid();
    const isStickyRoot = Number(statInfo.uid) === 0 && (modeBits & 0o1000) !== 0;
    const hasUnsafeWrite =
      ((modeBits & 0o020) !== 0 || (modeBits & 0o002) !== 0) && (modeBits & 0o1000) === 0;
    if ((!isOwned && !isStickyRoot) || hasUnsafeWrite) {
      throw new ArchiveExtractionError(
        'WORKSPACE_CONTAINMENT_ERROR',
        'Workspace directory permissions or ownership check failed.',
        [targetDir]
      );
    }
  }

  const realTarget = await realpath(targetDir);
  if (expectedParentRealpath) {
    if (path.dirname(realTarget) !== expectedParentRealpath) {
      throw new ArchiveExtractionError(
        'WORKSPACE_CONTAINMENT_ERROR',
        'Worker workspace directory escaped base workspace root.',
        [expectedParentRealpath, realTarget]
      );
    }
  }
  return realTarget;
}

async function writeAllToFileHandle(
  fh: Awaited<ReturnType<typeof open>>,
  buffer: Buffer
): Promise<void> {
  let offset = 0;
  while (offset < buffer.byteLength) {
    const { bytesWritten } = await fh.write(buffer, offset, buffer.byteLength - offset);
    if (bytesWritten <= 0) {
      throw new ArchiveExtractionError(
        'WORKSPACE_ERROR',
        'Failed to write complete workspace ownership lease record.'
      );
    }
    offset += bytesWritten;
  }
}

async function assertTargetLeaseFileSafeIfPresent(
  leaseFilePath: string,
  baseParentRealpath: string
): Promise<void> {
  try {
    const existingStat = await lstat(leaseFilePath);
    assertOwnedNonSymlink(existingStat, 'file', [baseParentRealpath, leaseFilePath]);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') {
      throw err;
    }
  }
}

/**
 * Atomically writes or renews a lease file via exclusive staging file (`O_CREAT | O_EXCL | O_NOFOLLOW`),
 * full write + `fsync`, and atomic `rename` so concurrent readers never observe a truncated 0-byte file.
 */
async function writeLeaseFileSafely(
  leaseFilePath: string,
  baseParentRealpath: string,
  record: WorkerWorkspaceLeaseRecord
): Promise<void> {
  const noFollowFlag = fsConstants.O_NOFOLLOW ?? 0;
  await assertTargetLeaseFileSafeIfPresent(leaseFilePath, baseParentRealpath);

  const stagingPath = `${leaseFilePath}.tmp-${randomUUID()}`;
  const serializedBuffer = Buffer.from(JSON.stringify(record), 'utf8');
  let renamed = false;

  try {
    const fh = await open(
      stagingPath,
      fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | noFollowFlag,
      0o600
    );
    try {
      await writeAllToFileHandle(fh, serializedBuffer);
      await fh.chmod(0o600).catch(() => undefined);
      await fh.sync();
    } finally {
      await fh.close().catch(() => undefined);
    }

    await assertTargetLeaseFileSafeIfPresent(leaseFilePath, baseParentRealpath);
    await rename(stagingPath, leaseFilePath);
    renamed = true;

    const dirFh = await open(baseParentRealpath, fsConstants.O_RDONLY | noFollowFlag).catch(
      () => null
    );
    if (dirFh) {
      try {
        await dirFh.sync().catch(() => undefined);
      } finally {
        await dirFh.close().catch(() => undefined);
      }
    }
  } finally {
    if (!renamed) {
      await unlink(stagingPath).catch(() => undefined);
    }
  }
}

async function readLeaseFileSafely(
  leaseFilePath: string,
  baseParentRealpath: string
): Promise<LeaseReadResult> {
  let statInfo;
  try {
    statInfo = await lstat(leaseFilePath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
      return { status: 'MISSING' };
    }
    throw err;
  }

  assertOwnedNonSymlink(statInfo, 'file', [baseParentRealpath, leaseFilePath]);
  if (statInfo.size > MAX_LEASE_FILE_BYTES) {
    return { status: 'CORRUPT', mtimeMs: statInfo.mtimeMs };
  }

  const noFollowFlag = fsConstants.O_NOFOLLOW ?? 0;
  const fh = await open(leaseFilePath, fsConstants.O_RDONLY | noFollowFlag);
  let raw = '';
  try {
    const buf = Buffer.alloc(MAX_LEASE_FILE_BYTES);
    const { bytesRead } = await fh.read(buf, 0, MAX_LEASE_FILE_BYTES, 0);
    raw = buf.subarray(0, bytesRead).toString('utf8');
  } finally {
    await fh.close().catch(() => undefined);
  }

  try {
    const parsed = JSON.parse(raw) as Partial<WorkerWorkspaceLeaseRecord>;
    if (
      parsed &&
      typeof parsed.workerId === 'string' &&
      typeof parsed.expiresAt === 'string' &&
      Number.isFinite(Date.parse(parsed.expiresAt))
    ) {
      return {
        status: 'VALID',
        record: parsed as WorkerWorkspaceLeaseRecord,
        mtimeMs: statInfo.mtimeMs,
      };
    }
    return { status: 'CORRUPT', mtimeMs: statInfo.mtimeMs };
  } catch {
    return { status: 'CORRUPT', mtimeMs: statInfo.mtimeMs };
  }
}

async function defaultHasActiveWorkerLeaseInDb(workerId: string): Promise<boolean> {
  if (!isDatabaseConnected()) {
    throw new Error('MongoDB connection unavailable for worker workspace lease verification.');
  }
  const now = new Date();
  const match = await ScanModel.exists({
    isActive: true,
    'lease.workerId': workerId,
    'lease.expiresAt': { $gt: now },
  });
  return match !== null;
}

async function defaultHasActiveScanLeaseInDb(scanId: string): Promise<boolean> {
  if (!isDatabaseConnected()) {
    throw new Error('MongoDB connection unavailable for scan workspace lease verification.');
  }
  const now = new Date();
  const match = await ScanModel.exists({
    _id: scanId,
    isActive: true,
    lease: { $ne: null },
    'lease.expiresAt': { $gt: now },
  });
  return match !== null;
}

/**
 * Establishes and heartbeats an explicit worker-scoped workspace root (`vs-worker-<workerId>`)
 * and atomically renewed non-symlink lease marker inside `workspaceParentDir` so concurrent
 * workers sharing a host or scratch volume never delete each other's active workspaces.
 */
export async function acquireWorkerWorkspaceLease(
  options: AcquireWorkerWorkspaceLeaseOptions
): Promise<WorkerWorkspaceOwnershipHandle> {
  const safeWorkerId = assertSafeWorkerIdForPath(options.workerId);
  const resolvedBase = resolveBaseWorkspaceParentDir(options.workspaceParentDir);
  const baseRealpath = await ensureTrustedDirectory(resolvedBase);

  const workerDirName = `${WORKER_WORKSPACE_ROOT_PREFIX}${safeWorkerId}`;
  const workerWorkspaceDir = await ensureTrustedDirectory(
    path.join(baseRealpath, workerDirName),
    baseRealpath
  );
  const leaseFilePath = path.join(baseRealpath, `${workerDirName}${WORKER_LEASE_FILE_SUFFIX}`);
  const leaseTokenNonce = randomUUID();
  const acquiredAt = new Date().toISOString();

  let timer: ReturnType<typeof setInterval> | null = null;
  let inFlightRenewal: Promise<void> | null = null;
  let released = false;

  const writeCurrentLease = async (): Promise<void> => {
    if (released) {
      return;
    }
    const now = new Date();
    await writeLeaseFileSafely(leaseFilePath, baseRealpath, {
      workerId: safeWorkerId,
      leaseTokenNonce,
      acquiredAt,
      heartbeatAt: now.toISOString(),
      expiresAt: new Date(now.getTime() + options.leaseDurationMs).toISOString(),
    });
  };

  await writeCurrentLease();

  const renewIntervalMs = Math.max(
    500,
    Math.min(options.heartbeatIntervalMs, options.leaseDurationMs / 2)
  );
  timer = setInterval(() => {
    if (released || inFlightRenewal !== null) {
      return;
    }
    inFlightRenewal = writeCurrentLease()
      .catch((err) => {
        options.logger?.warn('Failed to renew worker workspace ownership lease.', {
          workerId: safeWorkerId,
          error: formatSafeWorkerMessage(err),
        });
      })
      .finally(() => {
        inFlightRenewal = null;
      });
  }, renewIntervalMs);
  timer.unref?.();

  return {
    workerId: safeWorkerId,
    baseWorkspaceParentDir: baseRealpath,
    workerWorkspaceDir,
    leaseFilePath,

    async renew(): Promise<void> {
      await writeCurrentLease();
    },

    async release(): Promise<void> {
      if (released) {
        return;
      }
      released = true;
      if (timer !== null) {
        clearInterval(timer);
        timer = null;
      }
      if (inFlightRenewal) {
        await inFlightRenewal.catch(() => undefined);
      }

      // Remove stale lease marker safely; remove worker dir only if empty.
      try {
        const leaseStat = await lstat(leaseFilePath);
        assertOwnedNonSymlink(leaseStat, 'file', [baseRealpath, leaseFilePath]);
        await unlink(leaseFilePath);
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') {
          options.logger?.warn('Failed to remove worker workspace lease file during shutdown.', {
            workerId: safeWorkerId,
            error: formatSafeWorkerMessage(err),
          });
        }
      }

      try {
        const dirStat = await lstat(workerWorkspaceDir);
        assertOwnedNonSymlink(dirStat, 'directory', [baseRealpath, workerWorkspaceDir]);
        const remaining = await readdir(workerWorkspaceDir);
        if (remaining.length === 0) {
          await rmdir(workerWorkspaceDir);
        }
      } catch {
        // Non-fatal: directory already gone or contains active remnants to be recovered safely.
      }
    },
  };
}

function isCleanupOptionsObject(
  input: string | CleanupOrphanedWorkspacesOptions | undefined
): input is CleanupOrphanedWorkspacesOptions {
  return typeof input === 'object' && input !== null && !Array.isArray(input);
}

/**
 * Safely removes abandoned workspace directories at worker startup without disturbing workspaces
 * owned by live sibling workers (verified via atomic non-symlink lease markers + fail-closed MongoDB leases).
 */
export async function cleanupOrphanedWorkspaces(
  workspaceParentDirOrOptions?: string | CleanupOrphanedWorkspacesOptions,
  legacyLogger?: WorkerLogger
): Promise<{ removedCount: number; failedCount: number; skippedActiveCount: number }> {
  const opts: CleanupOrphanedWorkspacesOptions = isCleanupOptionsObject(workspaceParentDirOrOptions)
    ? workspaceParentDirOrOptions
    : {
        workspaceParentDir: workspaceParentDirOrOptions,
        logger: legacyLogger,
      };

  const parentInput = resolveBaseWorkspaceParentDir(opts.workspaceParentDir);
  const logger = opts.logger;
  const maxEntries = opts.maxEntriesToInspect ?? MAX_CLEANUP_SCAN_ENTRIES;
  const orphanGraceMs = opts.orphanGraceMs ?? 60_000;
  const usingDefaultScanVerifier = opts.hasActiveScanLeaseInDb === undefined;
  const hasActiveWorkerLeaseInDb = opts.hasActiveWorkerLeaseInDb ?? defaultHasActiveWorkerLeaseInDb;
  const hasActiveScanLeaseInDb = opts.hasActiveScanLeaseInDb ?? defaultHasActiveScanLeaseInDb;

  let baseStat;
  try {
    baseStat = await lstat(parentInput);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
      return { removedCount: 0, failedCount: 0, skippedActiveCount: 0 };
    }
    logger?.warn('Unable to inspect worker workspace root for orphaned directories.', {
      error: formatSafeWorkerMessage(err),
    });
    return { removedCount: 0, failedCount: 1, skippedActiveCount: 0 };
  }

  let baseRealpath: string;
  try {
    if (baseStat.isSymbolicLink() || !baseStat.isDirectory()) {
      throw new ArchiveExtractionError(
        'WORKSPACE_CONTAINMENT_ERROR',
        'Workspace root path failed non-symlink directory validation.',
        [parentInput]
      );
    }
    baseRealpath = await ensureTrustedDirectory(parentInput);
  } catch (err) {
    logger?.warn('Refusing startup workspace cleanup on untrusted workspace root.', {
      error: formatSafeWorkerMessage(err),
    });
    return { removedCount: 0, failedCount: 1, skippedActiveCount: 0 };
  }

  let entries: string[];
  try {
    entries = (await readdir(baseRealpath)).slice(0, maxEntries);
  } catch (err) {
    logger?.warn('Unable to enumerate worker workspace root during orphan cleanup.', {
      error: formatSafeWorkerMessage(err),
    });
    return { removedCount: 0, failedCount: 1, skippedActiveCount: 0 };
  }

  const entrySet = new Set(entries);
  let removedCount = 0;
  let failedCount = 0;
  let skippedActiveCount = 0;

  for (const entry of entries) {
    // Pass S: Stale lease staging files (`vs-worker-<id>.lease.json.tmp-<uuid>`)
    if (isLeaseStagingEntry(entry)) {
      const stagingPath = path.join(baseRealpath, entry);
      try {
        const stagingStat = await lstat(stagingPath);
        assertOwnedNonSymlink(stagingStat, 'file', [baseRealpath, stagingPath]);
        if (Date.now() - stagingStat.mtimeMs < orphanGraceMs) {
          skippedActiveCount += 1;
          continue;
        }
        await unlink(stagingPath);
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') {
          failedCount += 1;
          logger?.warn('Failed to clean up stale lease staging file.', {
            stagingFileName: entry,
            error: formatSafeWorkerMessage(err),
          });
        }
      }
      continue;
    }

    // Pass A: Worker-scoped workspace directories (`vs-worker-<workerId>`)
    if (entry.startsWith(WORKER_WORKSPACE_ROOT_PREFIX) && !isLeaseFileEntry(entry)) {
      const candidateWorkerId = entry.slice(WORKER_WORKSPACE_ROOT_PREFIX.length);
      if (opts.currentWorkerId && candidateWorkerId === opts.currentWorkerId) {
        skippedActiveCount += 1;
        continue;
      }

      const candidateDirPath = path.join(baseRealpath, entry);
      const leaseFilePath = path.join(baseRealpath, `${entry}${WORKER_LEASE_FILE_SUFFIX}`);

      try {
        const dirStat = await lstat(candidateDirPath);
        assertOwnedNonSymlink(dirStat, 'directory', [baseRealpath, candidateDirPath]);
        const dirRealpath = await realpath(candidateDirPath);
        if (path.dirname(dirRealpath) !== baseRealpath) {
          throw new ArchiveExtractionError(
            'WORKSPACE_CONTAINMENT_ERROR',
            'Worker workspace directory escaped base workspace root.',
            [baseRealpath, dirRealpath]
          );
        }

        const leaseState = await readLeaseFileSafely(leaseFilePath, baseRealpath);
        const nowMs = Date.now();
        if (leaseState.status === 'VALID') {
          if (Date.parse(leaseState.record.expiresAt) > nowMs) {
            skippedActiveCount += 1;
            continue;
          }
        } else if (leaseState.status === 'CORRUPT') {
          if (nowMs - leaseState.mtimeMs < orphanGraceMs) {
            skippedActiveCount += 1;
            continue;
          }
        } else if (nowMs - dirStat.mtimeMs < orphanGraceMs) {
          // Recently created without a lease file yet — avoid racing a sibling worker mid-boot.
          skippedActiveCount += 1;
          continue;
        }

        if (await hasActiveWorkerLeaseInDb(candidateWorkerId)) {
          skippedActiveCount += 1;
          continue;
        }

        const children = (await readdir(dirRealpath)).slice(0, maxEntries);
        let workerDirClean = true;
        for (const child of children) {
          const isChildWorkspace = child.startsWith(WORKSPACE_DIR_PREFIX);
          const isChildScratch =
            child.startsWith('vs-scanner-out-') || child.startsWith('vs-trivy-db-');
          if (!isChildWorkspace && !isChildScratch) {
            workerDirClean = false;
            continue;
          }
          const childPath = path.join(dirRealpath, child);
          if (isChildWorkspace) {
            const outcome = await cleanupWorkspaceDirectory(childPath, dirRealpath);
            if (!outcome.alreadyCleaned) {
              removedCount += 1;
            }
          } else {
            const childStat = await lstat(childPath);
            assertOwnedNonSymlink(childStat, 'directory', [dirRealpath, childPath]);
            const childRealpath = await realpath(childPath);
            if (path.dirname(childRealpath) !== dirRealpath) {
              throw new ArchiveExtractionError(
                'WORKSPACE_CONTAINMENT_ERROR',
                'Scanner scratch directory escaped worker workspace root.',
                [dirRealpath, childRealpath]
              );
            }
            await rm(childRealpath, { recursive: true, force: false });
            removedCount += 1;
          }
        }

        // Remove expired/corrupt lease marker if present.
        try {
          const leaseStat = await lstat(leaseFilePath);
          assertOwnedNonSymlink(leaseStat, 'file', [baseRealpath, leaseFilePath]);
          await unlink(leaseFilePath);
        } catch (leaseErr) {
          if ((leaseErr as NodeJS.ErrnoException)?.code !== 'ENOENT') {
            workerDirClean = false;
            throw leaseErr;
          }
        }

        if (workerDirClean) {
          const afterChildren = await readdir(dirRealpath);
          if (afterChildren.length === 0) {
            await rmdir(dirRealpath);
          }
        }
      } catch (err) {
        failedCount += 1;
        logger?.warn('Failed to clean up orphaned worker workspace root safely.', {
          workerWorkspaceDirName: entry,
          error: formatSafeWorkerMessage(err),
        });
      }
      continue;
    }

    // Pass B: Orphaned standalone lease file whose worker directory no longer exists
    if (isLeaseFileEntry(entry)) {
      const dirName = entry.slice(0, -WORKER_LEASE_FILE_SUFFIX.length);
      if (entrySet.has(dirName)) {
        continue;
      }
      const candidateWorkerId = dirName.slice(WORKER_WORKSPACE_ROOT_PREFIX.length);
      if (opts.currentWorkerId && candidateWorkerId === opts.currentWorkerId) {
        continue;
      }
      const leaseFilePath = path.join(baseRealpath, entry);
      try {
        const leaseState = await readLeaseFileSafely(leaseFilePath, baseRealpath);
        const nowMs = Date.now();
        if (leaseState.status === 'VALID' && Date.parse(leaseState.record.expiresAt) > nowMs) {
          skippedActiveCount += 1;
          continue;
        }
        if (leaseState.status === 'CORRUPT' && nowMs - leaseState.mtimeMs < orphanGraceMs) {
          skippedActiveCount += 1;
          continue;
        }
        if (await hasActiveWorkerLeaseInDb(candidateWorkerId)) {
          skippedActiveCount += 1;
          continue;
        }
        await unlink(leaseFilePath);
      } catch (err) {
        failedCount += 1;
        logger?.warn('Failed to clean up orphaned worker lease file.', {
          leaseFileName: entry,
          error: formatSafeWorkerMessage(err),
        });
      }
      continue;
    }

    // Pass C: Direct/legacy `vs-ws-*` workspace directories and expired scanner scratch dirs in base root
    const isLegacyScanWorkspace = entry.startsWith(WORKSPACE_DIR_PREFIX);
    const isEphemeralScannerScratch =
      entry.startsWith('vs-scanner-out-') || entry.startsWith('vs-trivy-db-');

    if (!isLegacyScanWorkspace && !isEphemeralScannerScratch) {
      continue;
    }

    const candidatePath = path.join(baseRealpath, entry);
    try {
      const dirStat = await lstat(candidatePath);
      assertOwnedNonSymlink(dirStat, 'directory', [baseRealpath, candidatePath]);
      if (Date.now() - dirStat.mtimeMs < orphanGraceMs) {
        skippedActiveCount += 1;
        continue;
      }

      if (isLegacyScanWorkspace) {
        const scanMatch = WORKSPACE_SCAN_ID_PREFIX_REGEX.exec(entry);
        if (scanMatch) {
          if (await hasActiveScanLeaseInDb(scanMatch[1]!)) {
            skippedActiveCount += 1;
            continue;
          }
        } else if (usingDefaultScanVerifier && !isDatabaseConnected()) {
          throw new Error('MongoDB connection unavailable for workspace lease verification.');
        }

        const outcome = await cleanupWorkspaceDirectory(candidatePath, baseRealpath);
        if (!outcome.alreadyCleaned) {
          removedCount += 1;
        }
      } else {
        const scratchRealpath = await realpath(candidatePath);
        if (path.dirname(scratchRealpath) !== baseRealpath) {
          throw new ArchiveExtractionError(
            'WORKSPACE_CONTAINMENT_ERROR',
            'Scanner scratch directory escaped base workspace root.',
            [baseRealpath, scratchRealpath]
          );
        }
        await rm(scratchRealpath, { recursive: true, force: false });
        removedCount += 1;
      }
    } catch (error) {
      failedCount += 1;
      logger?.warn('Failed to clean up orphaned workspace directory.', {
        workspaceDirName: entry,
        error: formatSafeWorkerMessage(error),
      });
    }
  }

  return { removedCount, failedCount, skippedActiveCount };
}
