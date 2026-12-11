import { createHash } from 'node:crypto';
import path from 'node:path';
import {
  normalizeSafeHttpsReferenceUrl,
  sanitizeEvidenceExcerpt,
  stripAnsiAndUnsafeControls,
} from '@vibeshield/database';
import {
  isSafeRepositoryRelativePath,
  MAX_EVIDENCE_EXCERPT_LENGTH,
  MAX_FINDING_CVE_IDS,
  MAX_FINDING_CWE_IDS,
  MAX_FINDING_DESCRIPTION_LENGTH,
  MAX_FINDING_REFERENCES,
  MAX_FINDING_RULE_ID_LENGTH,
  MAX_FINDING_SCANNER_VERSION_LENGTH,
  MAX_FINDING_TITLE_LENGTH,
  Severity,
  type FindingCategory,
  type NormalizedFindingPersistenceInput,
  type ScannerStageStatus,
  type ScannerStageSummary,
} from '@vibeshield/types';
import type { SupportedScannerName, WorkerConfig } from '../config/env.js';
import type { WorkerLogger } from '../utils/logger.js';

export type ScannerErrorCode =
  | 'SCANNER_TIMEOUT'
  | 'SCANNER_ABORTED'
  | 'SCANNER_BINARY_MISSING'
  | 'SCANNER_DB_UNAVAILABLE'
  | 'SCANNER_RULESET_UNAVAILABLE'
  | 'SCANNER_IMAGE_INTEGRITY_ERROR'
  | 'SCANNER_EXECUTION_FAILED'
  | 'SCANNER_OUTPUT_TOO_LARGE'
  | 'SCANNER_MALFORMED_REPORT';

export class ScannerExecutionError extends Error {
  public readonly code: ScannerErrorCode;
  public readonly scannerName: SupportedScannerName;
  public readonly exitCode?: number | null;

  constructor(
    scannerName: SupportedScannerName,
    code: ScannerErrorCode,
    message: string,
    exitCode?: number | null
  ) {
    super(message);
    this.name = 'ScannerExecutionError';
    this.scannerName = scannerName;
    this.code = code;
    if (exitCode !== undefined) {
      this.exitCode = exitCode;
    }
  }
}

export interface ScannerCommandRequest {
  scannerName: SupportedScannerName;
  command: string;
  args: readonly string[];
  cwd: string;
  timeoutMs: number;
  maxOutputBytes: number;
  signal?: AbortSignal;
}

export interface ScannerCommandResult {
  exitCode: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  aborted: boolean;
}

export type ScannerCommandExecutor = (
  request: ScannerCommandRequest
) => Promise<ScannerCommandResult>;

export interface ScannerRunContext {
  workspacePath: string;
  config: WorkerConfig;
  signal: AbortSignal;
  logger: WorkerLogger;
  executor: ScannerCommandExecutor;
  now?: () => Date;
}

export interface ScannerStageExecutionResult {
  stage: ScannerStageSummary;
  findings: NormalizedFindingPersistenceInput[];
}

export interface ScannerAdapter {
  readonly scannerName: SupportedScannerName;
  readonly category: FindingCategory;
  run(context: ScannerRunContext): Promise<ScannerStageExecutionResult>;
}

const CWE_ID_REGEX = /^CWE-\d{1,7}$/;
const CVE_ID_REGEX = /^CVE-\d{4}-\d{4,7}$/;
const CONTAINER_WORKSPACE_MOUNT = '/workspace';

/**
 * Normalizes a scanner-reported file path into a safe repository-relative path without
 * ever exposing host filesystem prefixes or traversal segments.
 */
export function normalizeScannerRelativePath(
  rawPath: string | null | undefined,
  workspacePath: string
): string | null {
  if (typeof rawPath !== 'string') {
    return null;
  }

  let candidate = stripAnsiAndUnsafeControls(rawPath).trim().replace(/\\/g, '/');
  if (!candidate) {
    return null;
  }

  const normalizedWorkspace = path.resolve(workspacePath).replace(/\\/g, '/').replace(/\/+$/, '');
  if (candidate.startsWith(`${normalizedWorkspace}/`)) {
    candidate = candidate.slice(normalizedWorkspace.length + 1);
  } else if (candidate === normalizedWorkspace) {
    return null;
  }

  if (candidate.startsWith(`${CONTAINER_WORKSPACE_MOUNT}/`)) {
    candidate = candidate.slice(CONTAINER_WORKSPACE_MOUNT.length + 1);
  } else if (candidate === CONTAINER_WORKSPACE_MOUNT) {
    return null;
  }

  candidate = candidate.replace(/^\.\//, '').replace(/^\/+/, '');
  if (!candidate || !isSafeRepositoryRelativePath(candidate)) {
    return null;
  }

  return candidate;
}

/**
 * Sanitizes an untrusted evidence excerpt and computes its SHA-256 digest over the exact
 * final redacted string so persistence validation and stored digests always agree.
 */
export function buildSanitizedFindingEvidence(rawExcerpt: string | null | undefined): {
  redactedExcerpt: string | null;
  digestSha256: string | null;
} {
  if (typeof rawExcerpt !== 'string' || rawExcerpt.trim().length === 0) {
    return { redactedExcerpt: null, digestSha256: null };
  }

  const redactedExcerpt = sanitizeEvidenceExcerpt(rawExcerpt, MAX_EVIDENCE_EXCERPT_LENGTH);
  if (redactedExcerpt.length === 0) {
    return { redactedExcerpt: null, digestSha256: null };
  }

  const digestSha256 = createHash('sha256').update(redactedExcerpt, 'utf8').digest('hex');
  return { redactedExcerpt, digestSha256 };
}

/**
 * Computes a deterministic SHA-256 finding fingerprint across retries and scanner runs.
 */
export function computeDeterministicFingerprint(parts: {
  scannerName: string;
  category: FindingCategory;
  ruleId: string;
  filePath: string;
  startLine: number | null;
  endLine: number | null;
  discriminator?: string | null;
}): string {
  const canonical = [
    parts.scannerName.trim().toLowerCase(),
    parts.category,
    parts.ruleId.trim(),
    parts.filePath,
    parts.startLine ?? 0,
    parts.endLine ?? 0,
    parts.discriminator?.trim() ?? '',
  ].join('\u0000');

  return createHash('sha256').update(canonical, 'utf8').digest('hex');
}

export function boundScannerText(
  raw: string | null | undefined,
  maxLength: number,
  fallback: string
): string {
  if (typeof raw !== 'string') {
    return fallback;
  }
  const cleaned = sanitizeEvidenceExcerpt(raw, maxLength).replace(/\s+/g, ' ').trim();
  if (!cleaned) {
    return fallback;
  }
  return cleaned.length <= maxLength ? cleaned : cleaned.slice(0, maxLength).trim();
}

export function boundRuleId(raw: string | null | undefined, fallback: string): string {
  return boundScannerText(raw, MAX_FINDING_RULE_ID_LENGTH, fallback);
}

export function boundTitle(raw: string | null | undefined, fallback: string): string {
  return boundScannerText(raw, MAX_FINDING_TITLE_LENGTH, fallback);
}

export function boundDescription(raw: string | null | undefined, fallback: string): string {
  return boundScannerText(raw, MAX_FINDING_DESCRIPTION_LENGTH, fallback);
}

export function boundScannerVersion(raw: string | null | undefined): string | null {
  if (typeof raw !== 'string') {
    return null;
  }
  const cleaned = stripAnsiAndUnsafeControls(raw).trim();
  if (!cleaned) {
    return null;
  }
  return cleaned.slice(0, MAX_FINDING_SCANNER_VERSION_LENGTH);
}

export function sanitizeFindingReferences(urls: readonly unknown[]): string[] {
  const safeUrls = new Set<string>();
  for (const candidate of urls) {
    if (typeof candidate !== 'string') {
      continue;
    }
    const normalized = normalizeSafeHttpsReferenceUrl(candidate);
    if (normalized) {
      safeUrls.add(normalized);
      if (safeUrls.size >= MAX_FINDING_REFERENCES) {
        break;
      }
    }
  }
  return Array.from(safeUrls);
}

export function normalizeCweIds(values: readonly unknown[]): string[] {
  const result = new Set<string>();
  for (const value of values) {
    if (typeof value !== 'string') {
      continue;
    }
    const match = /CWE-(\d{1,7})/i.exec(value);
    if (match) {
      const normalized = `CWE-${match[1]}`;
      if (CWE_ID_REGEX.test(normalized)) {
        result.add(normalized);
      }
    }
    if (result.size >= MAX_FINDING_CWE_IDS) {
      break;
    }
  }
  return Array.from(result);
}

export function normalizeCveIds(values: readonly unknown[]): string[] {
  const result = new Set<string>();
  for (const value of values) {
    if (typeof value !== 'string') {
      continue;
    }
    const upper = value.trim().toUpperCase();
    if (CVE_ID_REGEX.test(upper)) {
      result.add(upper);
    }
    if (result.size >= MAX_FINDING_CVE_IDS) {
      break;
    }
  }
  return Array.from(result);
}

export function mapSeverityToken(raw: string | null | undefined, fallback: Severity): Severity {
  if (typeof raw !== 'string') {
    return fallback;
  }
  switch (raw.trim().toUpperCase()) {
    case 'CRITICAL':
      return Severity.CRITICAL;
    case 'HIGH':
    case 'ERROR':
      return Severity.HIGH;
    case 'MEDIUM':
    case 'WARNING':
    case 'MODERATE':
      return Severity.MEDIUM;
    case 'LOW':
      return Severity.LOW;
    case 'INFO':
    case 'INFORMATIONAL':
    case 'NOTE':
    case 'UNKNOWN':
      return Severity.INFO;
    default:
      return fallback;
  }
}

export function toNullablePositiveLine(value: unknown): number | null {
  return typeof value === 'number' && Number.isInteger(value) && value >= 1 ? value : null;
}

export function buildFailedStageResult(input: {
  scannerName: SupportedScannerName;
  category: FindingCategory;
  startedAt: Date;
  finishedAt: Date;
  status: Extract<ScannerStageStatus, 'FAILED' | 'TIMED_OUT' | 'CANCELLED' | 'SKIPPED'>;
  failureCode: string;
  scannerVersion?: string | null;
}): ScannerStageExecutionResult {
  return {
    stage: {
      scannerName: input.scannerName,
      category: input.category,
      status: input.status,
      scannerVersion: input.scannerVersion ?? null,
      startedAt: input.startedAt,
      finishedAt: input.finishedAt,
      findingCount: 0,
      failureCode: input.failureCode,
    },
    findings: [],
  };
}
