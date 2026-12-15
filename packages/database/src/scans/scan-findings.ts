import { createHash } from 'node:crypto';
import type { ClientSession, Types } from 'mongoose';
import {
  FindingConfidenceValue,
  FindingStatusValue,
  hasLoneSurrogate,
  isSafeRepositoryRelativePath,
  isSafeScannerIdentifier,
  isSha256Hex,
  isValidFindingCategory,
  isValidFindingConfidence,
  isValidFindingSeverity,
  isValidScannerStageStatus,
  MAX_EVIDENCE_EXCERPT_LENGTH,
  MAX_FINDING_CVE_IDS,
  MAX_FINDING_CWE_IDS,
  MAX_FINDING_DESCRIPTION_LENGTH,
  MAX_FINDING_REFERENCES,
  MAX_FINDING_RULE_ID_LENGTH,
  MAX_FINDING_SCANNER_VERSION_LENGTH,
  MAX_FINDING_TITLE_LENGTH,
  MAX_FINDINGS_PER_SCAN,
  MAX_SCANNER_STAGES_PER_SCAN,
  ScanLifecycleStatusValue,
  Severity,
  type FindingCategory,
  type FindingConfidence,
  type FindingStatus,
  type NormalizedFindingPersistenceInput,
  type PublicScanRecord,
  type ScanFindingSummary,
  type ScanLifecycleStatus,
  type ScannerStageSummary,
} from '@vibeshield/types';
import { runInTransaction } from '../connection.js';
import {
  containsPlaintextSecretPattern,
  isNullablePositiveInt,
  isValidBoundedText,
  type FindingEvidenceAttributes,
  type FindingLocationAttributes,
  type ScannerIdentityAttributes,
} from '../models/finding-shared.js';
import { ScanFindingOccurrenceModel } from '../models/scan-finding-occurrence.model.js';
import { ScanModel, type ScanScannerStageAttributes } from '../models/scan.model.js';
import { VulnerabilityFindingModel } from '../models/vulnerability-finding.model.js';
import { isValidObjectId, normalizeBranchKey } from '../utils/normalization.js';
import { normalizeSafeHttpsReferenceUrl, sanitizeEvidenceExcerpt } from '../utils/redaction.js';
import { toPublicScanRecord } from './scan-lifecycle.js';
import { applyOptionalSession, constantTimeTokenMatch, ScanLifecycleError } from './scan-shared.js';

const FULL_COMMIT_SHA_REGEX = /^[a-f0-9]{40}(?:[a-f0-9]{24})?$/;
const CWE_ID_REGEX = /^CWE-\d{1,7}$/;
const CVE_ID_REGEX = /^CVE-\d{4}-\d{4,7}$/;
const SAFE_STAGE_FAILURE_CODE_REGEX = /^[A-Z0-9_]{1,64}$/;

class FencedPersistenceConflictError extends Error {
  public readonly outcome:
    | { status: 'CANCEL_REQUESTED'; scan: PublicScanRecord }
    | { status: 'STALE_OR_CONFLICT'; scan: PublicScanRecord | null };

  constructor(
    outcome:
      | { status: 'CANCEL_REQUESTED'; scan: PublicScanRecord }
      | { status: 'STALE_OR_CONFLICT'; scan: PublicScanRecord | null }
  ) {
    super('Scan lease fence lost or cancelled during finding persistence');
    this.outcome = outcome;
  }
}

interface NormalizedValidatedFinding {
  fingerprint: string;
  scanner: ScannerIdentityAttributes;
  ruleId: string;
  category: NormalizedFindingPersistenceInput['category'];
  severity: Severity;
  confidence: NormalizedFindingPersistenceInput['confidence'] extends infer T
    ? Exclude<T, undefined>
    : never;
  title: string;
  description: string;
  cweIds: string[];
  cveIds: string[];
  references: string[];
  location: FindingLocationAttributes;
  evidence: FindingEvidenceAttributes;
}

const SEVERITY_RANK: Record<Severity, number> = {
  [Severity.CRITICAL]: 5,
  [Severity.HIGH]: 4,
  [Severity.MEDIUM]: 3,
  [Severity.LOW]: 2,
  [Severity.INFO]: 1,
};

const CONFIDENCE_RANK: Record<FindingConfidence, number> = {
  [FindingConfidenceValue.HIGH]: 3,
  [FindingConfidenceValue.MEDIUM]: 2,
  [FindingConfidenceValue.LOW]: 1,
};

function compareStringsLexical(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function mergeSortedBoundedStrings(
  first: readonly string[],
  second: readonly string[],
  maxLength: number
): string[] {
  return Array.from(new Set([...first, ...second]))
    .sort(compareStringsLexical)
    .slice(0, maxLength);
}

function getLocationSpecificityScore(location: FindingLocationAttributes): number {
  return (
    (location.startLine !== null ? 1 : 0) +
    (location.endLine !== null ? 1 : 0) +
    (location.startColumn !== null ? 1 : 0) +
    (location.endColumn !== null ? 1 : 0)
  );
}

function getEvidenceCompletenessScore(evidence: FindingEvidenceAttributes): number {
  return (evidence.redactedExcerpt !== null ? 2 : 0) + (evidence.digestSha256 !== null ? 1 : 0);
}

/**
 * Total-order comparator for duplicate normalized findings sharing a fingerprint.
 * Returns `< 0` when `a` should be preferred over `b`:
 * 1. Highest severity (`CRITICAL > HIGH > MEDIUM > LOW > INFO`)
 * 2. Highest non-null confidence (`HIGH > MEDIUM > LOW > null`)
 * 3. Highest location specificity (count of populated line/column coordinates)
 * 4. Highest evidence completeness (redactedExcerpt + digestSha256)
 * 5. Deterministic lexical tie-breakers
 */
function compareNormalizedFindings(
  a: NormalizedValidatedFinding,
  b: NormalizedValidatedFinding
): number {
  const severityDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
  if (severityDiff !== 0) return severityDiff;

  const confA = a.confidence !== null ? CONFIDENCE_RANK[a.confidence] : 0;
  const confB = b.confidence !== null ? CONFIDENCE_RANK[b.confidence] : 0;
  if (confB !== confA) return confB - confA;

  const locDiff = getLocationSpecificityScore(b.location) - getLocationSpecificityScore(a.location);
  if (locDiff !== 0) return locDiff;

  const evDiff =
    getEvidenceCompletenessScore(b.evidence) - getEvidenceCompletenessScore(a.evidence);
  if (evDiff !== 0) return evDiff;

  return (
    compareStringsLexical(a.scanner.scannerName, b.scanner.scannerName) ||
    compareStringsLexical(a.scanner.scannerVersion ?? '', b.scanner.scannerVersion ?? '') ||
    compareStringsLexical(a.ruleId, b.ruleId) ||
    compareStringsLexical(a.category, b.category) ||
    compareStringsLexical(a.location.filePath, b.location.filePath) ||
    (a.location.startLine ?? 0) - (b.location.startLine ?? 0) ||
    (a.location.endLine ?? 0) - (b.location.endLine ?? 0) ||
    (a.location.startColumn ?? 0) - (b.location.startColumn ?? 0) ||
    (a.location.endColumn ?? 0) - (b.location.endColumn ?? 0) ||
    compareStringsLexical(a.title, b.title) ||
    compareStringsLexical(a.description, b.description) ||
    compareStringsLexical(a.evidence.digestSha256 ?? '', b.evidence.digestSha256 ?? '') ||
    compareStringsLexical(a.evidence.redactedExcerpt ?? '', b.evidence.redactedExcerpt ?? '')
  );
}

/**
 * Deterministically merges two validated findings with the same fingerprint.
 * Keeps primary attributes (scanner, ruleId, severity, confidence, title, description,
 * location, and evidence) coupled from the winning record while unioning and sorting
 * compatible metadata arrays (`cweIds`, `cveIds`, `references`).
 */
function mergeDuplicateFindings(
  existing: NormalizedValidatedFinding,
  incoming: NormalizedValidatedFinding
): NormalizedValidatedFinding {
  const winner = compareNormalizedFindings(incoming, existing) < 0 ? incoming : existing;
  return {
    ...winner,
    cweIds: mergeSortedBoundedStrings(existing.cweIds, incoming.cweIds, MAX_FINDING_CWE_IDS),
    cveIds: mergeSortedBoundedStrings(existing.cveIds, incoming.cveIds, MAX_FINDING_CVE_IDS),
    references: mergeSortedBoundedStrings(
      existing.references,
      incoming.references,
      MAX_FINDING_REFERENCES
    ),
  };
}

function validateAndNormalizeFinding(
  raw: NormalizedFindingPersistenceInput,
  index: number
): NormalizedValidatedFinding {
  if (!raw || typeof raw !== 'object') {
    throw new ScanLifecycleError(
      `Finding at index ${index} must be an object`,
      'INVALID_FINDING_INPUT'
    );
  }

  const fingerprint =
    typeof raw.fingerprint === 'string' ? raw.fingerprint.trim().toLowerCase() : '';
  if (!isSha256Hex(fingerprint)) {
    throw new ScanLifecycleError(
      `Finding at index ${index} has an invalid SHA-256 fingerprint`,
      'INVALID_FINDING_INPUT'
    );
  }

  const scannerName =
    typeof raw.scannerName === 'string' ? raw.scannerName.trim().toLowerCase() : '';
  if (!isSafeScannerIdentifier(scannerName)) {
    throw new ScanLifecycleError(
      `Finding at index ${index} has an invalid scannerName`,
      'INVALID_FINDING_INPUT'
    );
  }

  let scannerVersion: string | null = null;
  if (raw.scannerVersion !== undefined && raw.scannerVersion !== null) {
    if (typeof raw.scannerVersion !== 'string') {
      throw new ScanLifecycleError(
        `Finding at index ${index} has an invalid scannerVersion`,
        'INVALID_FINDING_INPUT'
      );
    }
    const trimmedVer = raw.scannerVersion.trim();
    if (!isValidBoundedText(trimmedVer, 1, MAX_FINDING_SCANNER_VERSION_LENGTH)) {
      throw new ScanLifecycleError(
        `Finding at index ${index} has an invalid scannerVersion`,
        'INVALID_FINDING_INPUT'
      );
    }
    scannerVersion = trimmedVer;
  }

  const ruleId = typeof raw.ruleId === 'string' ? raw.ruleId.trim() : '';
  if (!isValidBoundedText(ruleId, 1, MAX_FINDING_RULE_ID_LENGTH)) {
    throw new ScanLifecycleError(
      `Finding at index ${index} has an invalid ruleId`,
      'INVALID_FINDING_INPUT'
    );
  }

  if (!isValidFindingCategory(raw.category)) {
    throw new ScanLifecycleError(
      `Finding at index ${index} has an invalid category`,
      'INVALID_FINDING_INPUT'
    );
  }

  if (!isValidFindingSeverity(raw.severity)) {
    throw new ScanLifecycleError(
      `Finding at index ${index} has an invalid severity`,
      'INVALID_FINDING_INPUT'
    );
  }

  const confidence = raw.confidence ?? null;
  if (confidence !== null && !isValidFindingConfidence(confidence)) {
    throw new ScanLifecycleError(
      `Finding at index ${index} has an invalid confidence`,
      'INVALID_FINDING_INPUT'
    );
  }

  const title = typeof raw.title === 'string' ? raw.title.trim() : '';
  if (!isValidBoundedText(title, 1, MAX_FINDING_TITLE_LENGTH)) {
    throw new ScanLifecycleError(
      `Finding at index ${index} has an invalid title or disallowed secret pattern`,
      'INVALID_FINDING_INPUT'
    );
  }

  const description = typeof raw.description === 'string' ? raw.description.trim() : '';
  if (!isValidBoundedText(description, 1, MAX_FINDING_DESCRIPTION_LENGTH)) {
    throw new ScanLifecycleError(
      `Finding at index ${index} has an invalid description or disallowed secret pattern`,
      'INVALID_FINDING_INPUT'
    );
  }

  if (!raw.location || typeof raw.location !== 'object') {
    throw new ScanLifecycleError(
      `Finding at index ${index} is missing location`,
      'INVALID_FINDING_INPUT'
    );
  }

  const filePath = raw.location.filePath;
  if (!isSafeRepositoryRelativePath(filePath)) {
    throw new ScanLifecycleError(
      `Finding at index ${index} has an unsafe or non-relative filePath`,
      'INVALID_FINDING_INPUT'
    );
  }

  const startLine = raw.location.startLine ?? null;
  const endLine = raw.location.endLine ?? null;
  const startColumn = raw.location.startColumn ?? null;
  const endColumn = raw.location.endColumn ?? null;
  if (
    !isNullablePositiveInt(startLine) ||
    !isNullablePositiveInt(endLine) ||
    !isNullablePositiveInt(startColumn) ||
    !isNullablePositiveInt(endColumn) ||
    (typeof startLine === 'number' && typeof endLine === 'number' && endLine < startLine)
  ) {
    throw new ScanLifecycleError(
      `Finding at index ${index} has invalid line or column bounds`,
      'INVALID_FINDING_INPUT'
    );
  }

  let redactedExcerpt: string | null = null;
  let digestSha256: string | null = null;
  if (raw.evidence !== undefined && raw.evidence !== null) {
    if (typeof raw.evidence !== 'object') {
      throw new ScanLifecycleError(
        `Finding at index ${index} has an invalid evidence object`,
        'INVALID_FINDING_INPUT'
      );
    }
    if (raw.evidence.redactedExcerpt !== undefined && raw.evidence.redactedExcerpt !== null) {
      const excerpt = raw.evidence.redactedExcerpt;
      if (
        typeof excerpt !== 'string' ||
        excerpt.length > MAX_EVIDENCE_EXCERPT_LENGTH ||
        excerpt.includes('\0') ||
        hasLoneSurrogate(excerpt)
      ) {
        throw new ScanLifecycleError(
          `Finding at index ${index} evidence excerpt exceeds ${MAX_EVIDENCE_EXCERPT_LENGTH} chars or contains malformed characters`,
          'INVALID_FINDING_INPUT'
        );
      }
      const sanitizedExcerpt = sanitizeEvidenceExcerpt(excerpt, MAX_EVIDENCE_EXCERPT_LENGTH);
      if (containsPlaintextSecretPattern(sanitizedExcerpt)) {
        throw new ScanLifecycleError(
          `Finding at index ${index} evidence excerpt contains an unredacted secret`,
          'INVALID_FINDING_INPUT'
        );
      }
      redactedExcerpt = sanitizedExcerpt;
    }
    if (raw.evidence.digestSha256 !== undefined && raw.evidence.digestSha256 !== null) {
      const digest =
        typeof raw.evidence.digestSha256 === 'string'
          ? raw.evidence.digestSha256.trim().toLowerCase()
          : '';
      if (!isSha256Hex(digest)) {
        throw new ScanLifecycleError(
          `Finding at index ${index} has an invalid evidence digestSha256`,
          'INVALID_FINDING_INPUT'
        );
      }
    }
    // Always compute digestSha256 strictly over the post-redaction canonical excerpt so
    // raw unredacted secrets are never hashed and exposed as an offline oracle.
    digestSha256 =
      redactedExcerpt !== null
        ? createHash('sha256').update(redactedExcerpt, 'utf8').digest('hex')
        : null;
  }

  const rawCweIds = raw.cweIds ?? [];
  if (
    !Array.isArray(rawCweIds) ||
    rawCweIds.length > MAX_FINDING_CWE_IDS ||
    rawCweIds.some((id) => typeof id !== 'string' || !CWE_ID_REGEX.test(id))
  ) {
    throw new ScanLifecycleError(
      `Finding at index ${index} has invalid cweIds`,
      'INVALID_FINDING_INPUT'
    );
  }

  const rawCveIds = raw.cveIds ?? [];
  if (
    !Array.isArray(rawCveIds) ||
    rawCveIds.length > MAX_FINDING_CVE_IDS ||
    rawCveIds.some((id) => typeof id !== 'string' || !CVE_ID_REGEX.test(id))
  ) {
    throw new ScanLifecycleError(
      `Finding at index ${index} has invalid cveIds`,
      'INVALID_FINDING_INPUT'
    );
  }

  const rawReferences = raw.references ?? [];
  if (!Array.isArray(rawReferences) || rawReferences.length > MAX_FINDING_REFERENCES) {
    throw new ScanLifecycleError(
      `Finding at index ${index} has invalid HTTPS references`,
      'INVALID_FINDING_INPUT'
    );
  }
  const normalizedReferences: string[] = [];
  for (const ref of rawReferences) {
    const normalized = normalizeSafeHttpsReferenceUrl(ref);
    if (normalized === null) {
      throw new ScanLifecycleError(
        `Finding at index ${index} has invalid or unsafe HTTPS references`,
        'INVALID_FINDING_INPUT'
      );
    }
    normalizedReferences.push(normalized);
  }

  return {
    fingerprint,
    scanner: { scannerName, scannerVersion },
    ruleId,
    category: raw.category,
    severity: raw.severity,
    confidence,
    title,
    description,
    cweIds: Array.from(new Set(rawCweIds)).sort(compareStringsLexical),
    cveIds: Array.from(new Set(rawCveIds)).sort(compareStringsLexical),
    references: Array.from(new Set(normalizedReferences)).sort(compareStringsLexical),
    location: {
      filePath,
      startLine,
      endLine,
      startColumn,
      endColumn,
    },
    evidence: {
      redactedExcerpt,
      digestSha256,
    },
  };
}

const FINDING_BULK_WRITE_BATCH_SIZE = 250;

function chunkArray<T>(items: readonly T[], chunkSize: number): T[][] {
  if (items.length <= chunkSize) {
    return items.length === 0 ? [] : [[...items]];
  }
  const chunks: T[][] = [];
  for (let i = 0; i < items.length; i += chunkSize) {
    chunks.push(items.slice(i, i + chunkSize));
  }
  return chunks;
}

function buildSummaryFromBuckets(
  buckets: ReadonlyArray<{ _id: Severity; count: number }>
): ScanFindingSummary {
  const summary: ScanFindingSummary = {
    totalFindings: 0,
    criticalCount: 0,
    highCount: 0,
    mediumCount: 0,
    lowCount: 0,
    infoCount: 0,
  };

  for (const bucket of buckets) {
    const count = Number.isInteger(bucket.count) && bucket.count > 0 ? bucket.count : 0;
    summary.totalFindings += count;
    switch (bucket._id) {
      case Severity.CRITICAL:
        summary.criticalCount += count;
        break;
      case Severity.HIGH:
        summary.highCount += count;
        break;
      case Severity.MEDIUM:
        summary.mediumCount += count;
        break;
      case Severity.LOW:
        summary.lowCount += count;
        break;
      case Severity.INFO:
        summary.infoCount += count;
        break;
    }
  }

  return summary;
}

export type PersistScanFindingsResult =
  | {
      status: 'PERSISTED';
      scan: PublicScanRecord;
      persistedCount: number;
      findingSummary: ScanFindingSummary;
    }
  | { status: 'NOT_FOUND' }
  | { status: 'INVALID_SCAN_STATE'; currentStatus: ScanLifecycleStatus; scan: PublicScanRecord }
  | { status: 'MISSING_RESOLVED_COMMIT'; scan: PublicScanRecord }
  | { status: 'CANCEL_REQUESTED'; scan: PublicScanRecord }
  | { status: 'STALE_OR_CONFLICT'; scan: PublicScanRecord | null };

/**
 * Atomically persists normalized findings (`VulnerabilityFindingModel` + immutable
 * `ScanFindingOccurrenceModel`) for an active `IN_PROGRESS` scan inside a MongoDB transaction,
 * strictly fenced by tenant `(organizationId, projectId)`, active `lease.token`, unexpired lease,
 * optional `expectedAttemptCount`, and absence of cancellation.
 *
 * Attempt & multi-call semantics:
 * - Supports both single-shot persistence and repeated incremental calls (e.g., per-scanner stages)
 *   within the SAME active `attemptCount`: duplicate `(organizationId, scanId, fingerprint)` writes
 *   are idempotent (`$setOnInsert` only).
 * - Before inserting occurrences for the current `attemptCount`, any stale occurrences left over
 *   from abandoned prior attempts (`attemptCount !== scanDoc.attemptCount`) are deleted inside the
 *   transaction (protected by the commit-point lease fence so stale workers cannot touch newer attempts).
 * - `ScanModel.findingSummary` is authoritatively aggregated from all persisted `ScanFindingOccurrence`
 *   documents for `(organizationId, scanId, attemptCount)` inside the same transaction, guaranteeing
 *   exact consistency across incremental calls and retries (and enforcing `MAX_FINDINGS_PER_SCAN`).
 */
export async function persistScanFindingsWithLease(
  input: {
    scanId: string;
    organizationId: string;
    projectId: string;
    leaseToken: string;
    expectedAttemptCount?: number;
    findings: readonly NormalizedFindingPersistenceInput[];
    now?: Date;
  },
  externalSession?: ClientSession
): Promise<PersistScanFindingsResult> {
  if (
    !isValidObjectId(input.organizationId) ||
    !isValidObjectId(input.projectId) ||
    !isValidObjectId(input.scanId)
  ) {
    throw new ScanLifecycleError(
      'Invalid tenant or scan ObjectId identifier',
      'INVALID_SCAN_IDENTIFIER'
    );
  }
  if (typeof input.leaseToken !== 'string' || input.leaseToken.trim().length < 16) {
    throw new ScanLifecycleError('Invalid worker fencing token', 'INVALID_LEASE_TOKEN');
  }
  if (
    input.expectedAttemptCount !== undefined &&
    (!Number.isInteger(input.expectedAttemptCount) || input.expectedAttemptCount < 1)
  ) {
    throw new ScanLifecycleError('Invalid expectedAttemptCount', 'INVALID_ATTEMPT_COUNT');
  }
  if (!Array.isArray(input.findings)) {
    throw new ScanLifecycleError('Findings must be an array', 'INVALID_FINDING_INPUT');
  }
  if (input.findings.length > MAX_FINDINGS_PER_SCAN) {
    throw new ScanLifecycleError(
      `Findings batch exceeds maximum of ${MAX_FINDINGS_PER_SCAN} per scan`,
      'FINDING_LIMIT_EXCEEDED'
    );
  }

  const dedupedByFingerprint = new Map<string, NormalizedValidatedFinding>();
  for (let i = 0; i < input.findings.length; i += 1) {
    const validated = validateAndNormalizeFinding(input.findings[i]!, i);
    const existing = dedupedByFingerprint.get(validated.fingerprint);
    dedupedByFingerprint.set(
      validated.fingerprint,
      existing ? mergeDuplicateFindings(existing, validated) : validated
    );
  }
  const dedupedFindings = Array.from(dedupedByFingerprint.values()).sort((a, b) =>
    compareStringsLexical(a.fingerprint, b.fingerprint)
  );
  const now = input.now ?? new Date();

  const execute = async (session: ClientSession): Promise<PersistScanFindingsResult> => {
    const scanDoc = await ScanModel.findOne({
      _id: input.scanId,
      organizationId: input.organizationId,
      projectId: input.projectId,
    })
      .select('+lease.token')
      .session(session);

    if (!scanDoc) {
      return { status: 'NOT_FOUND' };
    }

    const publicScan = toPublicScanRecord(scanDoc);
    if (scanDoc.status !== ScanLifecycleStatusValue.IN_PROGRESS || !scanDoc.isActive) {
      return {
        status: 'INVALID_SCAN_STATE',
        currentStatus: scanDoc.status,
        scan: publicScan,
      };
    }

    if (
      !scanDoc.lease ||
      typeof scanDoc.lease.token !== 'string' ||
      !constantTimeTokenMatch(scanDoc.lease.token, input.leaseToken) ||
      new Date(scanDoc.lease.expiresAt).getTime() <= now.getTime()
    ) {
      return { status: 'STALE_OR_CONFLICT', scan: publicScan };
    }

    if (
      input.expectedAttemptCount !== undefined &&
      scanDoc.attemptCount !== input.expectedAttemptCount
    ) {
      return { status: 'STALE_OR_CONFLICT', scan: publicScan };
    }

    if (
      scanDoc.cancellation?.requestedAt !== null &&
      scanDoc.cancellation?.requestedAt !== undefined
    ) {
      return { status: 'CANCEL_REQUESTED', scan: publicScan };
    }

    if (
      typeof scanDoc.resolvedCommitSha !== 'string' ||
      !FULL_COMMIT_SHA_REGEX.test(scanDoc.resolvedCommitSha)
    ) {
      return { status: 'MISSING_RESOLVED_COMMIT', scan: publicScan };
    }

    let branchKey: string;
    try {
      branchKey = normalizeBranchKey(scanDoc.requestedRef);
    } catch (error) {
      throw new ScanLifecycleError(
        error instanceof Error ? error.message : 'Invalid scan branch reference',
        'INVALID_BRANCH_KEY'
      );
    }
    const resolvedCommitSha = scanDoc.resolvedCommitSha;
    // Anchor branch-level snapshot ordering to when the repository snapshot was acquired,
    // not worker persistence wall-clock time (which can invert under out-of-order completion).
    const observationAt =
      scanDoc.acquisition?.acquisitionCompletedAt ??
      scanDoc.inProgressAt ??
      scanDoc.startedAt ??
      now;
    const fingerprints = dedupedFindings.map((item) => item.fingerprint);

    // Belt-and-suspenders cleanup of any occurrences belonging to abandoned attempts for this scan.
    // The commit-point ScanModel fence ensures a stale worker cannot commit this delete against a newer attempt.
    await ScanFindingOccurrenceModel.deleteMany(
      {
        organizationId: scanDoc.organizationId,
        scanId: scanDoc._id,
        attemptCount: { $ne: scanDoc.attemptCount },
      },
      { session }
    );

    let findingsToPersist = dedupedFindings;
    if (dedupedFindings.length > 0) {
      // Preserve cross-call immutability & branch-finding consistency within the same scan attempt:
      // if an immutable ScanFindingOccurrence already exists for (scanId, attemptCount, fingerprint),
      // it is authoritative for this scan; skip re-writing VulnerabilityFinding so project-level
      // findings never disagree with the immutable occurrence record.
      const existingAttemptOccurrences = await ScanFindingOccurrenceModel.find({
        organizationId: scanDoc.organizationId,
        scanId: scanDoc._id,
        attemptCount: scanDoc.attemptCount,
        fingerprint: { $in: fingerprints },
      })
        .select('fingerprint')
        .session(session)
        .lean<{ fingerprint: string }[]>();

      if (existingAttemptOccurrences.length > 0) {
        const existingFingerprintSet = new Set(
          existingAttemptOccurrences.map((row) => row.fingerprint)
        );
        findingsToPersist = dedupedFindings.filter(
          (finding) => !existingFingerprintSet.has(finding.fingerprint)
        );
      }
    }

    if (findingsToPersist.length > 0) {
      const targetFingerprints = findingsToPersist.map((item) => item.fingerprint);
      const isInsertExpr = { $eq: [{ $type: '$firstSeenAt' }, 'missing'] };
      const existingSnapshotExpr = { $ifNull: ['$latestSnapshotAt', '$lastSeenAt'] };
      const isNewerOrEqualSnapshotExpr = {
        $or: [isInsertExpr, { $gte: [observationAt, existingSnapshotExpr] }],
      };
      const shouldReopenResolvedExpr = {
        $and: [
          { $eq: ['$status', FindingStatusValue.RESOLVED] },
          isNewerOrEqualSnapshotExpr,
          {
            $or: [
              { $eq: [{ $ifNull: ['$resolvedAt', null] }, null] },
              { $gt: [observationAt, '$resolvedAt'] },
            ],
          },
        ],
      };

      const findingBatches = chunkArray(findingsToPersist, FINDING_BULK_WRITE_BATCH_SIZE);
      for (const batch of findingBatches) {
        await VulnerabilityFindingModel.bulkWrite(
          batch.map((finding) => ({
            updateOne: {
              filter: {
                organizationId: scanDoc.organizationId,
                projectId: scanDoc.projectId,
                branchKey,
                fingerprint: finding.fingerprint,
              },
              update: [
                {
                  $set: {
                    organizationId: scanDoc.organizationId,
                    projectId: scanDoc.projectId,
                    branchKey: { $literal: branchKey },
                    fingerprint: finding.fingerprint,
                    firstDetectedScanId: { $ifNull: ['$firstDetectedScanId', scanDoc._id] },
                    firstSeenAt: { $ifNull: ['$firstSeenAt', now] },
                    lastSeenAt: { $max: ['$lastSeenAt', now] },
                    latestScanId: {
                      $cond: {
                        if: isNewerOrEqualSnapshotExpr,
                        then: scanDoc._id,
                        else: '$latestScanId',
                      },
                    },
                    latestSnapshotAt: {
                      $cond: {
                        if: isNewerOrEqualSnapshotExpr,
                        then: observationAt,
                        else: existingSnapshotExpr,
                      },
                    },
                    scanner: {
                      $cond: {
                        if: isNewerOrEqualSnapshotExpr,
                        then: { $literal: finding.scanner },
                        else: '$scanner',
                      },
                    },
                    ruleId: {
                      $cond: {
                        if: isNewerOrEqualSnapshotExpr,
                        then: { $literal: finding.ruleId },
                        else: '$ruleId',
                      },
                    },
                    category: {
                      $cond: {
                        if: isNewerOrEqualSnapshotExpr,
                        then: finding.category,
                        else: '$category',
                      },
                    },
                    severity: {
                      $cond: {
                        if: isNewerOrEqualSnapshotExpr,
                        then: finding.severity,
                        else: '$severity',
                      },
                    },
                    confidence: {
                      $cond: {
                        if: isNewerOrEqualSnapshotExpr,
                        then: finding.confidence,
                        else: '$confidence',
                      },
                    },
                    title: {
                      $cond: {
                        if: isNewerOrEqualSnapshotExpr,
                        then: { $literal: finding.title },
                        else: '$title',
                      },
                    },
                    description: {
                      $cond: {
                        if: isNewerOrEqualSnapshotExpr,
                        then: { $literal: finding.description },
                        else: '$description',
                      },
                    },
                    cweIds: {
                      $cond: {
                        if: isNewerOrEqualSnapshotExpr,
                        then: { $literal: finding.cweIds },
                        else: '$cweIds',
                      },
                    },
                    cveIds: {
                      $cond: {
                        if: isNewerOrEqualSnapshotExpr,
                        then: { $literal: finding.cveIds },
                        else: '$cveIds',
                      },
                    },
                    references: {
                      $cond: {
                        if: isNewerOrEqualSnapshotExpr,
                        then: { $literal: finding.references },
                        else: '$references',
                      },
                    },
                    location: {
                      $cond: {
                        if: isNewerOrEqualSnapshotExpr,
                        then: { $literal: finding.location },
                        else: '$location',
                      },
                    },
                    evidence: {
                      $cond: {
                        if: isNewerOrEqualSnapshotExpr,
                        then: { $literal: finding.evidence },
                        else: '$evidence',
                      },
                    },
                    status: {
                      $cond: {
                        if: isInsertExpr,
                        then: FindingStatusValue.OPEN,
                        else: {
                          $cond: {
                            if: shouldReopenResolvedExpr,
                            then: FindingStatusValue.OPEN,
                            else: '$status',
                          },
                        },
                      },
                    },
                    resolvedAt: {
                      $cond: {
                        if: isInsertExpr,
                        then: null,
                        else: {
                          $cond: {
                            if: shouldReopenResolvedExpr,
                            then: null,
                            else: '$resolvedAt',
                          },
                        },
                      },
                    },
                    createdAt: { $ifNull: ['$createdAt', now] },
                    updatedAt: now,
                  },
                },
              ],
              upsert: true,
            },
          })),
          { ordered: false, session }
        );
      }

      const persistedFindings = await VulnerabilityFindingModel.find({
        organizationId: scanDoc.organizationId,
        projectId: scanDoc.projectId,
        branchKey,
        fingerprint: { $in: targetFingerprints },
      })
        .select('_id fingerprint')
        .session(session)
        .lean<{ _id: Types.ObjectId; fingerprint: string }[]>();

      const findingIdByFingerprint = new Map<string, Types.ObjectId>();
      for (const row of persistedFindings) {
        findingIdByFingerprint.set(row.fingerprint, row._id);
      }

      for (const batch of findingBatches) {
        await ScanFindingOccurrenceModel.bulkWrite(
          batch.map((finding) => ({
            updateOne: {
              filter: {
                organizationId: scanDoc.organizationId,
                scanId: scanDoc._id,
                fingerprint: finding.fingerprint,
              },
              update: {
                $setOnInsert: {
                  organizationId: scanDoc.organizationId,
                  projectId: scanDoc.projectId,
                  scanId: scanDoc._id,
                  findingId: findingIdByFingerprint.get(finding.fingerprint) ?? null,
                  attemptCount: scanDoc.attemptCount,
                  commitSha: resolvedCommitSha,
                  fingerprint: finding.fingerprint,
                  scanner: finding.scanner,
                  ruleId: finding.ruleId,
                  category: finding.category,
                  severity: finding.severity,
                  confidence: finding.confidence,
                  title: finding.title,
                  location: finding.location,
                  evidence: finding.evidence,
                  cweIds: finding.cweIds,
                  cveIds: finding.cveIds,
                  detectedAt: now,
                },
              },
              upsert: true,
            },
          })),
          { ordered: false, session }
        );
      }
    }

    const severityBuckets = await ScanFindingOccurrenceModel.aggregate<{
      _id: Severity;
      count: number;
    }>([
      {
        $match: {
          organizationId: scanDoc.organizationId,
          scanId: scanDoc._id,
          attemptCount: scanDoc.attemptCount,
        },
      },
      {
        $group: {
          _id: '$severity',
          count: { $sum: 1 },
        },
      },
    ]).session(session);

    const findingSummary = buildSummaryFromBuckets(severityBuckets);
    if (findingSummary.totalFindings > MAX_FINDINGS_PER_SCAN) {
      throw new ScanLifecycleError(
        `Persisted scan findings exceed maximum of ${MAX_FINDINGS_PER_SCAN} per scan`,
        'FINDING_LIMIT_EXCEEDED'
      );
    }

    const fencedUpdated = await ScanModel.findOneAndUpdate(
      {
        _id: input.scanId,
        organizationId: input.organizationId,
        projectId: input.projectId,
        status: ScanLifecycleStatusValue.IN_PROGRESS,
        isActive: true,
        attemptCount: scanDoc.attemptCount,
        'cancellation.requestedAt': null,
        'lease.token': input.leaseToken,
        'lease.expiresAt': { $gt: now },
      },
      {
        $set: {
          'lease.heartbeatAt': now,
          findingSummary,
        },
      },
      {
        returnDocument: 'after',
        runValidators: true,
        session,
      }
    );

    if (!fencedUpdated) {
      const latestDoc = await ScanModel.findOne({
        _id: input.scanId,
        organizationId: input.organizationId,
        projectId: input.projectId,
      })
        .select('+lease.token')
        .session(session);
      if (
        latestDoc &&
        latestDoc.lease &&
        constantTimeTokenMatch(latestDoc.lease.token, input.leaseToken) &&
        latestDoc.cancellation?.requestedAt !== null &&
        latestDoc.cancellation?.requestedAt !== undefined
      ) {
        throw new FencedPersistenceConflictError({
          status: 'CANCEL_REQUESTED',
          scan: toPublicScanRecord(latestDoc),
        });
      }
      throw new FencedPersistenceConflictError({
        status: 'STALE_OR_CONFLICT',
        scan: latestDoc ? toPublicScanRecord(latestDoc) : null,
      });
    }

    return {
      status: 'PERSISTED',
      scan: toPublicScanRecord(fencedUpdated),
      persistedCount: findingsToPersist.length,
      findingSummary,
    };
  };

  try {
    if (externalSession) {
      if (!externalSession.inTransaction()) {
        throw new ScanLifecycleError(
          'persistScanFindingsWithLease requires an active transaction when externalSession is supplied',
          'TRANSACTION_REQUIRED'
        );
      }
      return await execute(externalSession);
    }
    return await runInTransaction(execute);
  } catch (error) {
    if (error instanceof FencedPersistenceConflictError) {
      if (externalSession && externalSession.inTransaction()) {
        await externalSession.abortTransaction();
      }
      return error.outcome;
    }
    throw error;
  }
}

export type UpdateScannerStagesResult =
  | { status: 'UPDATED'; scan: PublicScanRecord }
  | { status: 'CANCEL_REQUESTED'; scan: PublicScanRecord }
  | { status: 'STALE_OR_CONFLICT'; scan: PublicScanRecord | null };

/**
 * Atomically records bounded scanner stage summaries on an active `IN_PROGRESS` scan under
 * strict lease fencing without leaking sensitive failure details.
 */
export async function updateScanScannerStagesWithLease(input: {
  scanId: string;
  organizationId: string;
  projectId: string;
  leaseToken: string;
  expectedAttemptCount?: number;
  stages: readonly ScannerStageSummary[];
  now?: Date;
}): Promise<UpdateScannerStagesResult> {
  if (
    !isValidObjectId(input.organizationId) ||
    !isValidObjectId(input.projectId) ||
    !isValidObjectId(input.scanId)
  ) {
    throw new ScanLifecycleError(
      'Invalid tenant or scan ObjectId identifier',
      'INVALID_SCAN_IDENTIFIER'
    );
  }
  if (typeof input.leaseToken !== 'string' || input.leaseToken.trim().length < 16) {
    throw new ScanLifecycleError('Invalid worker fencing token', 'INVALID_LEASE_TOKEN');
  }
  if (!Array.isArray(input.stages) || input.stages.length > MAX_SCANNER_STAGES_PER_SCAN) {
    throw new ScanLifecycleError(
      `Scanner stages must contain at most ${MAX_SCANNER_STAGES_PER_SCAN} entries`,
      'INVALID_SCANNER_STAGE'
    );
  }

  const normalizedStages: ScanScannerStageAttributes[] = input.stages.map((stage, idx) => {
    const scannerName =
      typeof stage.scannerName === 'string' ? stage.scannerName.trim().toLowerCase() : '';
    if (!isSafeScannerIdentifier(scannerName) || !isValidFindingCategory(stage.category)) {
      throw new ScanLifecycleError(
        `Scanner stage at index ${idx} has invalid scannerName or category`,
        'INVALID_SCANNER_STAGE'
      );
    }
    if (!isValidScannerStageStatus(stage.status)) {
      throw new ScanLifecycleError(
        `Scanner stage at index ${idx} has invalid status`,
        'INVALID_SCANNER_STAGE'
      );
    }
    if (!Number.isInteger(stage.findingCount) || stage.findingCount < 0) {
      throw new ScanLifecycleError(
        `Scanner stage at index ${idx} has invalid findingCount`,
        'INVALID_SCANNER_STAGE'
      );
    }
    const scannerVersion =
      stage.scannerVersion === null || stage.scannerVersion === undefined
        ? null
        : stage.scannerVersion.trim();
    if (
      scannerVersion !== null &&
      !isValidBoundedText(scannerVersion, 1, MAX_FINDING_SCANNER_VERSION_LENGTH)
    ) {
      throw new ScanLifecycleError(
        `Scanner stage at index ${idx} has invalid scannerVersion`,
        'INVALID_SCANNER_STAGE'
      );
    }
    const failureCode =
      stage.failureCode === null || stage.failureCode === undefined
        ? null
        : stage.failureCode.trim();
    if (failureCode !== null && !SAFE_STAGE_FAILURE_CODE_REGEX.test(failureCode)) {
      throw new ScanLifecycleError(
        `Scanner stage at index ${idx} has invalid failureCode`,
        'INVALID_SCANNER_STAGE'
      );
    }
    return {
      scannerName,
      category: stage.category,
      status: stage.status,
      scannerVersion,
      startedAt: stage.startedAt ? new Date(stage.startedAt) : null,
      finishedAt: stage.finishedAt ? new Date(stage.finishedAt) : null,
      findingCount: stage.findingCount,
      failureCode,
    };
  });

  const now = input.now ?? new Date();
  const filter: Record<string, unknown> = {
    _id: input.scanId,
    organizationId: input.organizationId,
    projectId: input.projectId,
    status: ScanLifecycleStatusValue.IN_PROGRESS,
    isActive: true,
    'cancellation.requestedAt': null,
    'lease.token': input.leaseToken,
    'lease.expiresAt': { $gt: now },
  };
  if (input.expectedAttemptCount !== undefined) {
    filter.attemptCount = input.expectedAttemptCount;
  }

  const updated = await ScanModel.findOneAndUpdate(
    filter,
    {
      $set: {
        scannerStages: normalizedStages,
        'lease.heartbeatAt': now,
      },
    },
    {
      returnDocument: 'after',
      runValidators: true,
    }
  );

  if (updated) {
    return { status: 'UPDATED', scan: toPublicScanRecord(updated) };
  }

  const existing = await ScanModel.findOne({
    _id: input.scanId,
    organizationId: input.organizationId,
    projectId: input.projectId,
  }).select('+lease.token');

  if (!existing) {
    return { status: 'STALE_OR_CONFLICT', scan: null };
  }
  const publicScan = toPublicScanRecord(existing);
  if (
    existing.status === ScanLifecycleStatusValue.IN_PROGRESS &&
    existing.isActive &&
    existing.lease &&
    constantTimeTokenMatch(existing.lease.token, input.leaseToken) &&
    new Date(existing.lease.expiresAt).getTime() > now.getTime() &&
    existing.cancellation?.requestedAt !== null &&
    existing.cancellation?.requestedAt !== undefined
  ) {
    return { status: 'CANCEL_REQUESTED', scan: publicScan };
  }

  return { status: 'STALE_OR_CONFLICT', scan: publicScan };
}

export interface PublicVulnerabilityFindingRecord {
  id: string;
  organizationId: string;
  projectId: string;
  branchKey: string;
  fingerprint: string;
  scanner: ScannerIdentityAttributes;
  ruleId: string;
  category: FindingCategory;
  severity: Severity;
  confidence: FindingConfidence | null;
  title: string;
  description: string;
  cweIds: string[];
  cveIds: string[];
  references: string[];
  location: FindingLocationAttributes;
  evidence: FindingEvidenceAttributes | null;
  firstDetectedScanId: string | null;
  latestScanId: string | null;
  firstSeenAt: Date;
  lastSeenAt: Date;
  status: FindingStatus;
  resolvedAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

export interface PublicScanFindingOccurrenceRecord {
  id: string;
  organizationId: string;
  projectId: string;
  scanId: string;
  findingId: string | null;
  attemptCount: number;
  commitSha: string;
  fingerprint: string;
  scanner: ScannerIdentityAttributes;
  ruleId: string;
  category: FindingCategory;
  severity: Severity;
  confidence: FindingConfidence | null;
  title: string;
  cweIds: string[];
  cveIds: string[];
  location: FindingLocationAttributes;
  evidence: FindingEvidenceAttributes;
  detectedAt: Date;
  createdAt: Date;
  updatedAt: Date;
}

export function toPublicVulnerabilityFinding(doc: {
  _id: Types.ObjectId | string;
  organizationId: Types.ObjectId | string;
  projectId: Types.ObjectId | string;
  branchKey: string;
  fingerprint: string;
  scanner: ScannerIdentityAttributes;
  ruleId: string;
  category: FindingCategory;
  severity: Severity;
  confidence: FindingConfidence | null;
  title: string;
  description: string;
  cweIds: string[];
  cveIds: string[];
  references: string[];
  location: FindingLocationAttributes;
  evidence: FindingEvidenceAttributes | null;
  firstDetectedScanId: Types.ObjectId | string | null;
  latestScanId: Types.ObjectId | string | null;
  firstSeenAt: Date;
  lastSeenAt: Date;
  status: FindingStatus;
  resolvedAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}): PublicVulnerabilityFindingRecord {
  return {
    id: String(doc._id),
    organizationId: String(doc.organizationId),
    projectId: String(doc.projectId),
    branchKey: doc.branchKey,
    fingerprint: doc.fingerprint,
    scanner: {
      scannerName: doc.scanner.scannerName,
      scannerVersion: doc.scanner.scannerVersion ?? null,
    },
    ruleId: doc.ruleId,
    category: doc.category,
    severity: doc.severity,
    confidence: doc.confidence ?? null,
    title: doc.title,
    description: doc.description,
    cweIds: [...doc.cweIds],
    cveIds: [...doc.cveIds],
    references: [...doc.references],
    location: {
      filePath: doc.location.filePath,
      startLine: doc.location.startLine ?? null,
      endLine: doc.location.endLine ?? null,
      startColumn: doc.location.startColumn ?? null,
      endColumn: doc.location.endColumn ?? null,
    },
    evidence: doc.evidence
      ? {
          redactedExcerpt: doc.evidence.redactedExcerpt ?? null,
          digestSha256: doc.evidence.digestSha256 ?? null,
        }
      : null,
    firstDetectedScanId: doc.firstDetectedScanId ? String(doc.firstDetectedScanId) : null,
    latestScanId: doc.latestScanId ? String(doc.latestScanId) : null,
    firstSeenAt: doc.firstSeenAt,
    lastSeenAt: doc.lastSeenAt,
    status: doc.status,
    resolvedAt: doc.resolvedAt ?? null,
    createdAt: doc.createdAt,
    updatedAt: doc.updatedAt,
  };
}

export function toPublicScanFindingOccurrence(doc: {
  _id: Types.ObjectId | string;
  organizationId: Types.ObjectId | string;
  projectId: Types.ObjectId | string;
  scanId: Types.ObjectId | string;
  findingId: Types.ObjectId | string | null;
  attemptCount: number;
  commitSha: string;
  fingerprint: string;
  scanner: ScannerIdentityAttributes;
  ruleId: string;
  category: FindingCategory;
  severity: Severity;
  confidence: FindingConfidence | null;
  title: string;
  cweIds: string[];
  cveIds: string[];
  location: FindingLocationAttributes;
  evidence: FindingEvidenceAttributes;
  detectedAt: Date;
  createdAt: Date;
  updatedAt: Date;
}): PublicScanFindingOccurrenceRecord {
  return {
    id: String(doc._id),
    organizationId: String(doc.organizationId),
    projectId: String(doc.projectId),
    scanId: String(doc.scanId),
    findingId: doc.findingId ? String(doc.findingId) : null,
    attemptCount: doc.attemptCount,
    commitSha: doc.commitSha,
    fingerprint: doc.fingerprint,
    scanner: {
      scannerName: doc.scanner.scannerName,
      scannerVersion: doc.scanner.scannerVersion ?? null,
    },
    ruleId: doc.ruleId,
    category: doc.category,
    severity: doc.severity,
    confidence: doc.confidence ?? null,
    title: doc.title,
    cweIds: [...doc.cweIds],
    cveIds: [...doc.cveIds],
    location: {
      filePath: doc.location.filePath,
      startLine: doc.location.startLine ?? null,
      endLine: doc.location.endLine ?? null,
      startColumn: doc.location.startColumn ?? null,
      endColumn: doc.location.endColumn ?? null,
    },
    evidence: {
      redactedExcerpt: doc.evidence.redactedExcerpt ?? null,
      digestSha256: doc.evidence.digestSha256 ?? null,
    },
    detectedAt: doc.detectedAt,
    createdAt: doc.createdAt,
    updatedAt: doc.updatedAt,
  };
}

export interface ListProjectFindingsInput {
  organizationId: string;
  projectId: string;
  branch?: string;
  status?: FindingStatus;
  severity?: Severity;
  category?: FindingCategory;
  scannerName?: string;
  page: number;
  limit: number;
}

export interface PaginatedProjectFindingsResult {
  findings: PublicVulnerabilityFindingRecord[];
  pagination: {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
  };
}

/**
 * Lists organization- and project-scoped vulnerability findings with deterministic pagination
 * and optional branch, status, severity, category, and scanner filters.
 */
export async function listFindingsPagedByProjectInOrganization(
  input: ListProjectFindingsInput,
  externalSession?: ClientSession
): Promise<PaginatedProjectFindingsResult> {
  if (!isValidObjectId(input.organizationId) || !isValidObjectId(input.projectId)) {
    throw new ScanLifecycleError(
      'Invalid organization or project identifier',
      'INVALID_SCAN_IDENTIFIER'
    );
  }

  const page = Math.max(1, Math.floor(input.page));
  const limit = Math.min(100, Math.max(1, Math.floor(input.limit)));
  const skip = (page - 1) * limit;

  const filter: Record<string, unknown> = {
    organizationId: input.organizationId,
    projectId: input.projectId,
  };
  if (input.branch !== undefined) {
    filter.branchKey = normalizeBranchKey(input.branch);
  }
  if (input.status !== undefined) {
    filter.status = input.status;
  }
  if (input.severity !== undefined) {
    filter.severity = input.severity;
  }
  if (input.category !== undefined) {
    filter.category = input.category;
  }
  if (input.scannerName !== undefined) {
    filter['scanner.scannerName'] = input.scannerName.trim().toLowerCase();
  }

  const [docs, total] = await Promise.all([
    applyOptionalSession(
      VulnerabilityFindingModel.find(filter)
        .sort({ lastSeenAt: -1, _id: -1 })
        .skip(skip)
        .limit(limit)
        .lean(),
      externalSession
    ),
    applyOptionalSession(VulnerabilityFindingModel.countDocuments(filter), externalSession),
  ]);

  return {
    findings: docs.map((doc) => toPublicVulnerabilityFinding(doc)),
    pagination: {
      page,
      limit,
      total,
      totalPages: total === 0 ? 0 : Math.ceil(total / limit),
    },
  };
}

/**
 * Retrieves a single vulnerability finding strictly scoped to `(organizationId, projectId, findingId)`.
 */
export async function findFindingByIdInOrganization(
  input: { organizationId: string; projectId: string; findingId: string },
  externalSession?: ClientSession
): Promise<PublicVulnerabilityFindingRecord | null> {
  if (
    !isValidObjectId(input.organizationId) ||
    !isValidObjectId(input.projectId) ||
    !isValidObjectId(input.findingId)
  ) {
    throw new ScanLifecycleError('Invalid finding identifier', 'INVALID_SCAN_IDENTIFIER');
  }

  const doc = await applyOptionalSession(
    VulnerabilityFindingModel.findOne({
      _id: input.findingId,
      organizationId: input.organizationId,
      projectId: input.projectId,
    }).lean(),
    externalSession
  );

  return doc ? toPublicVulnerabilityFinding(doc) : null;
}

/**
 * Atomically updates a finding's triage status (`OPEN`, `RESOLVED`, `DISMISSED`, `FALSE_POSITIVE`)
 * strictly scoped to `(organizationId, projectId, findingId)`, managing `resolvedAt` consistently.
 */
export async function updateFindingStatusInOrganization(
  input: {
    organizationId: string;
    projectId: string;
    findingId: string;
    status: FindingStatus;
    now?: Date;
  },
  externalSession?: ClientSession
): Promise<PublicVulnerabilityFindingRecord | null> {
  if (
    !isValidObjectId(input.organizationId) ||
    !isValidObjectId(input.projectId) ||
    !isValidObjectId(input.findingId)
  ) {
    throw new ScanLifecycleError('Invalid finding identifier', 'INVALID_SCAN_IDENTIFIER');
  }

  const now = input.now ?? new Date();
  const resolvedAt = input.status === FindingStatusValue.RESOLVED ? now : null;

  const updated = await VulnerabilityFindingModel.findOneAndUpdate(
    {
      _id: input.findingId,
      organizationId: input.organizationId,
      projectId: input.projectId,
    },
    {
      $set: {
        status: input.status,
        resolvedAt,
      },
    },
    {
      returnDocument: 'after',
      runValidators: true,
      ...(externalSession ? { session: externalSession } : {}),
    }
  ).lean();

  return updated ? toPublicVulnerabilityFinding(updated) : null;
}

export interface ListScanOccurrencesInput {
  organizationId: string;
  projectId: string;
  scanId: string;
  severity?: Severity;
  category?: FindingCategory;
  page: number;
  limit: number;
}

export interface PaginatedScanOccurrencesResult {
  occurrences: PublicScanFindingOccurrenceRecord[];
  pagination: {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
  };
}

/**
 * Lists immutable per-scan finding occurrences strictly scoped to `(organizationId, projectId, scanId)`.
 * Returns `null` if the scan does not exist in that organization and project.
 */
export async function listScanOccurrencesPagedInOrganization(
  input: ListScanOccurrencesInput,
  externalSession?: ClientSession
): Promise<PaginatedScanOccurrencesResult | null> {
  if (
    !isValidObjectId(input.organizationId) ||
    !isValidObjectId(input.projectId) ||
    !isValidObjectId(input.scanId)
  ) {
    throw new ScanLifecycleError('Invalid scan identifier', 'INVALID_SCAN_IDENTIFIER');
  }

  const scanExists = await applyOptionalSession(
    ScanModel.findOne({
      _id: input.scanId,
      organizationId: input.organizationId,
      projectId: input.projectId,
    })
      .select('_id')
      .lean(),
    externalSession
  );

  if (!scanExists) {
    return null;
  }

  const page = Math.max(1, Math.floor(input.page));
  const limit = Math.min(100, Math.max(1, Math.floor(input.limit)));
  const skip = (page - 1) * limit;

  const filter: Record<string, unknown> = {
    organizationId: input.organizationId,
    projectId: input.projectId,
    scanId: input.scanId,
  };
  if (input.severity !== undefined) {
    filter.severity = input.severity;
  }
  if (input.category !== undefined) {
    filter.category = input.category;
  }

  const [docs, total] = await Promise.all([
    applyOptionalSession(
      ScanFindingOccurrenceModel.find(filter).sort({ _id: 1 }).skip(skip).limit(limit).lean(),
      externalSession
    ),
    applyOptionalSession(ScanFindingOccurrenceModel.countDocuments(filter), externalSession),
  ]);

  return {
    occurrences: docs.map((doc) => toPublicScanFindingOccurrence(doc)),
    pagination: {
      page,
      limit,
      total,
      totalPages: total === 0 ? 0 : Math.ceil(total / limit),
    },
  };
}
