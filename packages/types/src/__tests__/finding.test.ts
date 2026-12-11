import { describe, expect, it } from 'vitest';
import {
  FINDING_CATEGORIES,
  FINDING_CONFIDENCES,
  FINDING_STATUSES,
  hasLoneSurrogate,
  hasUnsafeUnicodeOrControl,
  isSafeRepositoryRelativePath,
  isSafeScannerIdentifier,
  isSha256Hex,
  isValidFindingCategory,
  isValidFindingConfidence,
  isValidFindingSeverity,
  isValidFindingStatus,
  isValidScannerStageStatus,
  MAX_EVIDENCE_EXCERPT_LENGTH,
  MAX_FINDING_PATH_LENGTH,
  MAX_FINDINGS_PER_SCAN,
  SCANNER_STAGE_STATUSES,
  Severity,
  stripInvisibleAndBidiChars,
} from '../index.js';

describe('@vibeshield/types finding contracts & validation helpers', () => {
  it('validates canonical repository-relative paths and rejects traversal/absolute/control inputs', () => {
    expect(isSafeRepositoryRelativePath('src/index.ts')).toBe(true);
    expect(isSafeRepositoryRelativePath('apps/api/package.json')).toBe(true);
    expect(isSafeRepositoryRelativePath('.github/workflows/ci.yml')).toBe(true);

    expect(isSafeRepositoryRelativePath('')).toBe(false);
    expect(isSafeRepositoryRelativePath('/etc/passwd')).toBe(false);
    expect(isSafeRepositoryRelativePath('C:\\repo\\file.ts')).toBe(false);
    expect(isSafeRepositoryRelativePath('src\\index.ts')).toBe(false);
    expect(isSafeRepositoryRelativePath('../secret.txt')).toBe(false);
    expect(isSafeRepositoryRelativePath('src/../../etc/passwd')).toBe(false);
    expect(isSafeRepositoryRelativePath('./src/index.ts')).toBe(false);
    expect(isSafeRepositoryRelativePath('src//index.ts')).toBe(false);
    expect(isSafeRepositoryRelativePath('src/')).toBe(false);
    expect(isSafeRepositoryRelativePath('src/file\0.ts')).toBe(false);
    expect(isSafeRepositoryRelativePath('src/file\n.ts')).toBe(false);
    expect(isSafeRepositoryRelativePath('src/file.ts ')).toBe(false);
    expect(isSafeRepositoryRelativePath(' src/file.ts')).toBe(false);
    expect(isSafeRepositoryRelativePath('src/\u202Egp.ts')).toBe(false);
    expect(isSafeRepositoryRelativePath('src/\u200Bfile.ts')).toBe(false);
    expect(isSafeRepositoryRelativePath('src/\u009Bfile.ts')).toBe(false);
    expect(isSafeRepositoryRelativePath('src/\uD800file.ts')).toBe(false);
    expect(isSafeRepositoryRelativePath('src/café/日本語.ts')).toBe(true);
    expect(isSafeRepositoryRelativePath('a'.repeat(MAX_FINDING_PATH_LENGTH + 1))).toBe(false);

    expect(hasLoneSurrogate('abc\uD800')).toBe(true);
    expect(hasLoneSurrogate('🔒')).toBe(false);
    expect(hasUnsafeUnicodeOrControl('hello\u202Eworld')).toBe(true);
    expect(hasUnsafeUnicodeOrControl('hello\u200Bworld')).toBe(true);
    expect(hasUnsafeUnicodeOrControl('hello\x9b31m')).toBe(true);
    expect(hasUnsafeUnicodeOrControl('line1\n\tline2', { allowNewlinesAndTabs: true })).toBe(false);
    expect(hasUnsafeUnicodeOrControl('café 日本語 🔒')).toBe(false);
    expect(stripInvisibleAndBidiChars('ghp_\u200B\u202Eabc\uFEFF')).toBe('ghp_abc');
    expect(stripInvisibleAndBidiChars('ghp_\uFE0F\u180E\u3164\u{E0001}abc')).toBe('ghp_abc');
    expect(hasUnsafeUnicodeOrControl('ghp_\u{E0001}abc')).toBe(true);
    expect(stripInvisibleAndBidiChars('café 日本語 🔒')).toBe('café 日本語 🔒');
  });

  it('validates SHA-256 digests, scanner identifiers, and finding enums', () => {
    expect(isSha256Hex('a'.repeat(64))).toBe(true);
    expect(isSha256Hex('A'.repeat(64))).toBe(false);
    expect(isSha256Hex('a'.repeat(63))).toBe(false);

    expect(isSafeScannerIdentifier('semgrep')).toBe(true);
    expect(isSafeScannerIdentifier('trivy-fs_1')).toBe(true);
    expect(isSafeScannerIdentifier('Semgrep')).toBe(false);
    expect(isSafeScannerIdentifier('../semgrep')).toBe(false);

    expect(isValidFindingSeverity(Severity.HIGH)).toBe(true);
    expect(isValidFindingSeverity('EXTREME')).toBe(false);

    for (const c of FINDING_CONFIDENCES) {
      expect(isValidFindingConfidence(c)).toBe(true);
    }
    expect(isValidFindingConfidence('CERTAIN')).toBe(false);

    for (const cat of FINDING_CATEGORIES) {
      expect(isValidFindingCategory(cat)).toBe(true);
    }
    expect(isValidFindingCategory('DAST')).toBe(false);

    for (const status of FINDING_STATUSES) {
      expect(isValidFindingStatus(status)).toBe(true);
    }
    expect(isValidFindingStatus('PARTIAL')).toBe(false);

    for (const st of SCANNER_STAGE_STATUSES) {
      expect(isValidScannerStageStatus(st)).toBe(true);
    }
    expect(isValidScannerStageStatus('UNKNOWN')).toBe(false);

    expect(MAX_FINDINGS_PER_SCAN).toBe(5_000);
    expect(MAX_EVIDENCE_EXCERPT_LENGTH).toBe(500);
  });
});
