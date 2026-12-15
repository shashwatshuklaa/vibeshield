import { statfs } from 'node:fs/promises';

export const DEFAULT_MIN_FREE_DISK_BYTES = 128 * 1024 * 1024; // 128 MiB

export interface DiskSpaceCheckResult {
  ok: boolean;
  availableBytes: number | null;
  requiredBytes: number;
}

/**
 * Checks available unprivileged disk space (`bavail * bsize`) for a target directory.
 * Returns `availableBytes: null` and `ok: true` only if the platform does not expose `statfs`.
 */
export async function checkSufficientDiskSpace(
  targetDir: string,
  requiredBytes: number
): Promise<DiskSpaceCheckResult> {
  if (!Number.isFinite(requiredBytes) || requiredBytes <= 0) {
    return {
      ok: true,
      availableBytes: null,
      requiredBytes: 0,
    };
  }

  try {
    const stats = await statfs(targetDir);
    const bavail = Number(stats.bavail);
    const bsize = Number(stats.bsize);
    if (!Number.isFinite(bavail) || !Number.isFinite(bsize) || bavail < 0 || bsize <= 0) {
      return {
        ok: true,
        availableBytes: null,
        requiredBytes,
      };
    }

    const availableBytes = bavail * bsize;
    return {
      ok: availableBytes >= requiredBytes,
      availableBytes,
      requiredBytes,
    };
  } catch (error) {
    const code = (error as NodeJS.ErrnoException | undefined)?.code;
    if (code === 'ENOSYS' || code === 'ENOTSUP') {
      return {
        ok: true,
        availableBytes: null,
        requiredBytes,
      };
    }
    throw error;
  }
}
