import { Severity } from './severity.js';

export const FINDING_CONFIDENCES = ['HIGH', 'MEDIUM', 'LOW'] as const;
export type FindingConfidence = (typeof FINDING_CONFIDENCES)[number];

export const FindingConfidenceValue = {
  HIGH: 'HIGH',
  MEDIUM: 'MEDIUM',
  LOW: 'LOW',
} as const satisfies Record<FindingConfidence, FindingConfidence>;

export const FINDING_CATEGORIES = ['SAST', 'SECRET', 'SCA', 'IAC'] as const;
export type FindingCategory = (typeof FINDING_CATEGORIES)[number];

export const FindingCategoryValue = {
  SAST: 'SAST',
  SECRET: 'SECRET',
  SCA: 'SCA',
  IAC: 'IAC',
} as const satisfies Record<FindingCategory, FindingCategory>;

export const FINDING_STATUSES = ['OPEN', 'RESOLVED', 'DISMISSED', 'FALSE_POSITIVE'] as const;
export type FindingStatus = (typeof FINDING_STATUSES)[number];

export const FindingStatusValue = {
  OPEN: 'OPEN',
  RESOLVED: 'RESOLVED',
  DISMISSED: 'DISMISSED',
  FALSE_POSITIVE: 'FALSE_POSITIVE',
} as const satisfies Record<FindingStatus, FindingStatus>;

export const SCANNER_STAGE_STATUSES = [
  'PENDING',
  'RUNNING',
  'COMPLETED',
  'FAILED',
  'TIMED_OUT',
  'CANCELLED',
  'SKIPPED',
] as const;
export type ScannerStageStatus = (typeof SCANNER_STAGE_STATUSES)[number];

export const ScannerStageStatusValue = {
  PENDING: 'PENDING',
  RUNNING: 'RUNNING',
  COMPLETED: 'COMPLETED',
  FAILED: 'FAILED',
  TIMED_OUT: 'TIMED_OUT',
  CANCELLED: 'CANCELLED',
  SKIPPED: 'SKIPPED',
} as const satisfies Record<ScannerStageStatus, ScannerStageStatus>;

export const MAX_FINDINGS_PER_SCAN = 5_000;
export const MAX_EVIDENCE_EXCERPT_LENGTH = 500;
export const MAX_FINDING_TITLE_LENGTH = 300;
export const MAX_FINDING_DESCRIPTION_LENGTH = 4_000;
export const MAX_FINDING_PATH_LENGTH = 240;
export const MAX_FINDING_RULE_ID_LENGTH = 200;
export const MAX_FINDING_SCANNER_NAME_LENGTH = 64;
export const MAX_FINDING_SCANNER_VERSION_LENGTH = 64;
export const MAX_FINDING_BRANCH_KEY_LENGTH = 255;
export const MAX_FINDING_REFERENCES = 20;
export const MAX_FINDING_CWE_IDS = 20;
export const MAX_FINDING_CVE_IDS = 20;
export const MAX_SCANNER_STAGES_PER_SCAN = 16;

const SHA256_HEX_REGEX = /^[a-f0-9]{64}$/;
const SAFE_SCANNER_NAME_REGEX = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const WINDOWS_DRIVE_PREFIX_REGEX = /^[A-Za-z]:/;

function isInvisibleOrBidiCode(code: number): boolean {
  return (
    code === 0x00ad ||
    code === 0x034f ||
    code === 0x061c ||
    (code >= 0x200b && code <= 0x200f) ||
    (code >= 0x2028 && code <= 0x202e) ||
    (code >= 0x2060 && code <= 0x2064) ||
    (code >= 0x2066 && code <= 0x2069) ||
    code === 0xfeff
  );
}

/**
 * Returns true if the string contains any unpaired UTF-16 surrogate code unit.
 */
export function hasLoneSurrogate(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        return true;
      }
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

/**
 * Checks whether a string contains unsafe C0/C1 control characters, DEL, Unicode bidi
 * controls/overrides, zero-width/invisible formatting characters, line/paragraph separators,
 * or unpaired UTF-16 surrogates. Legitimate international characters and valid surrogate pairs
 * are permitted.
 */
export function hasUnsafeUnicodeOrControl(
  value: string,
  options: { allowNewlinesAndTabs?: boolean } = {}
): boolean {
  const allowNewlinesAndTabs = options.allowNewlinesAndTabs === true;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        return true;
      }
      i += 1;
      continue;
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
    if (code <= 0x1f) {
      if (allowNewlinesAndTabs && (code === 0x09 || code === 0x0a)) {
        continue;
      }
      return true;
    }
    if ((code >= 0x7f && code <= 0x9f) || isInvisibleOrBidiCode(code)) {
      return true;
    }
  }
  return false;
}

/**
 * Strips Unicode bidirectional controls and zero-width/invisible formatting characters while
 * preserving normal international text, ASCII, and valid surrogate pairs.
 */
export function stripInvisibleAndBidiChars(value: string): string {
  let out = '';
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (!isInvisibleOrBidiCode(code)) {
      out += value[i];
    }
  }
  return out;
}

export function isSha256Hex(value: unknown): value is string {
  return typeof value === 'string' && SHA256_HEX_REGEX.test(value);
}

export function isSafeScannerIdentifier(value: unknown): value is string {
  return typeof value === 'string' && SAFE_SCANNER_NAME_REGEX.test(value);
}

export function isSafeRepositoryRelativePath(value: unknown): value is string {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length > MAX_FINDING_PATH_LENGTH ||
    value !== value.trim() ||
    hasUnsafeUnicodeOrControl(value) ||
    value.includes('\\') ||
    WINDOWS_DRIVE_PREFIX_REGEX.test(value) ||
    value.startsWith('/') ||
    value.endsWith('/') ||
    value.includes('//')
  ) {
    return false;
  }

  const segments = value.split('/');
  for (const segment of segments) {
    const trimmedSegment = segment.trim();
    if (
      segment.length === 0 ||
      trimmedSegment.length === 0 ||
      trimmedSegment === '.' ||
      trimmedSegment === '..'
    ) {
      return false;
    }
  }

  return true;
}

export function isValidFindingSeverity(value: unknown): value is Severity {
  return typeof value === 'string' && (Object.values(Severity) as string[]).includes(value);
}

export function isValidFindingConfidence(value: unknown): value is FindingConfidence {
  return typeof value === 'string' && (FINDING_CONFIDENCES as readonly string[]).includes(value);
}

export function isValidFindingCategory(value: unknown): value is FindingCategory {
  return typeof value === 'string' && (FINDING_CATEGORIES as readonly string[]).includes(value);
}

export function isValidFindingStatus(value: unknown): value is FindingStatus {
  return typeof value === 'string' && (FINDING_STATUSES as readonly string[]).includes(value);
}

export function isValidScannerStageStatus(value: unknown): value is ScannerStageStatus {
  return typeof value === 'string' && (SCANNER_STAGE_STATUSES as readonly string[]).includes(value);
}
