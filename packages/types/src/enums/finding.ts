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

function hasAsciiControlCharacter(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return true;
    }
  }
  return false;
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
    hasAsciiControlCharacter(value) ||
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
    if (segment.length === 0 || segment === '.' || segment === '..') {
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
