import { createHash, timingSafeEqual } from 'node:crypto';
import type { StructuredRemediationPatch } from '@vibeshield/database';

export const MAX_PATCH_FILES = 10;
export const MAX_FILE_DIFF_BYTES = 16 * 1024;
export const MAX_PATCH_TOTAL_BYTES = 64 * 1024;

const SHA256_HEX_REGEX = /^[a-f0-9]{64}$/i;
const WINDOWS_DRIVE_REGEX = /^[A-Za-z]:/;
const BINARY_OR_MODE_PATTERN =
  /(^|\n)(GIT binary patch|Binary files .+ differ|old mode |new mode |deleted file mode |new file mode |120000|100755)/m;

export interface PatchValidationResult {
  valid: boolean;
  errors: string[];
  warnings: string[];
}

export function validateSafeRelativeRepoPath(rawPath: string): { valid: boolean; reason?: string } {
  if (typeof rawPath !== 'string' || rawPath.trim().length === 0) {
    return { valid: false, reason: 'File path must be a non-empty string' };
  }
  if (rawPath.includes('\0')) {
    return { valid: false, reason: 'File path contains NUL byte' };
  }
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1f\x7f]/.test(rawPath)) {
    return { valid: false, reason: 'File path contains control characters' };
  }
  if (rawPath.includes('\\') || WINDOWS_DRIVE_REGEX.test(rawPath)) {
    return { valid: false, reason: 'Backslashes and Windows drive paths are forbidden' };
  }
  if (rawPath.startsWith('/') || rawPath.endsWith('/')) {
    return { valid: false, reason: 'Absolute paths and trailing slashes are forbidden' };
  }
  if (rawPath.length > 500) {
    return { valid: false, reason: 'File path exceeds 500 characters' };
  }

  const segments = rawPath.split('/');
  for (const seg of segments) {
    if (seg.length === 0 || seg === '.' || seg === '..') {
      return { valid: false, reason: 'Path traversal or empty path segments are forbidden' };
    }
    if (seg === '.git') {
      return { valid: false, reason: 'Modifications inside .git are forbidden' };
    }
  }

  return { valid: true };
}

export function validateStructuredPatch(
  patch: StructuredRemediationPatch | null | undefined
): PatchValidationResult {
  if (!patch) {
    return { valid: false, errors: ['No structured patch available'], warnings: [] };
  }

  const errors: string[] = [];
  const warnings: string[] = [];

  if (!Number.isInteger(patch.version) || patch.version < 1) {
    errors.push('Patch version must be a positive integer');
  }

  if (!Array.isArray(patch.files) || patch.files.length === 0) {
    errors.push('Structured patch must contain at least one file change');
    return { valid: false, errors, warnings };
  }

  if (patch.files.length > MAX_PATCH_FILES) {
    errors.push(`Patch exceeds maximum file count (${MAX_PATCH_FILES})`);
  }

  const totalBytes = Buffer.byteLength(JSON.stringify(patch), 'utf8');
  if (totalBytes > MAX_PATCH_TOTAL_BYTES) {
    errors.push(`Patch exceeds maximum total size (${MAX_PATCH_TOTAL_BYTES} bytes)`);
  }

  const seenPaths = new Set<string>();
  for (const file of patch.files) {
    const pathCheck = validateSafeRelativeRepoPath(file.filePath);
    if (!pathCheck.valid) {
      errors.push(`Unsafe path "${file.filePath}": ${pathCheck.reason}`);
    } else if (seenPaths.has(file.filePath)) {
      errors.push(`Duplicate or overlapping change for "${file.filePath}"`);
    } else {
      seenPaths.add(file.filePath);
    }

    if (file.operation !== 'MODIFY') {
      errors.push(`Unsupported file operation for "${file.filePath}"`);
    }

    if (file.expectedBaseSha256 !== null && !SHA256_HEX_REGEX.test(file.expectedBaseSha256)) {
      errors.push(`Invalid expectedBaseSha256 format for "${file.filePath}"`);
    } else if (file.expectedBaseSha256 === null) {
      warnings.push(
        `No expectedBaseSha256 recorded for "${file.filePath}"; stale-content verification requires base hash.`
      );
    }

    const diffBytes = Buffer.byteLength(file.unifiedDiff ?? '', 'utf8');
    if (diffBytes === 0) {
      errors.push(`Empty diff for "${file.filePath}"`);
    } else if (diffBytes > MAX_FILE_DIFF_BYTES) {
      errors.push(`Diff for "${file.filePath}" exceeds ${MAX_FILE_DIFF_BYTES} bytes`);
    }

    if (BINARY_OR_MODE_PATTERN.test(file.unifiedDiff ?? '')) {
      errors.push(
        `Binary patches, symlink modes, and executable-bit mode changes are forbidden ("${file.filePath}")`
      );
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
  };
}

export function verifyExpectedBaseContentHash(
  actualContent: string,
  expectedBaseSha256: string | null
): { matches: boolean; actualSha256: string } {
  const actualSha256 = createHash('sha256').update(actualContent, 'utf8').digest('hex');
  if (!expectedBaseSha256 || !SHA256_HEX_REGEX.test(expectedBaseSha256)) {
    return { matches: false, actualSha256 };
  }
  const actualBuf = Buffer.from(actualSha256.toLowerCase(), 'utf8');
  const expectedBuf = Buffer.from(expectedBaseSha256.toLowerCase(), 'utf8');
  return {
    matches: actualBuf.length === expectedBuf.length && timingSafeEqual(actualBuf, expectedBuf),
    actualSha256,
  };
}
