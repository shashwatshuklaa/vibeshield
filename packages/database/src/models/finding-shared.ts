import { Schema } from 'mongoose';
import {
  hasUnsafeUnicodeOrControl,
  isSafeRepositoryRelativePath,
  isSafeScannerIdentifier,
  isSha256Hex,
  MAX_EVIDENCE_EXCERPT_LENGTH,
  MAX_FINDING_SCANNER_VERSION_LENGTH,
  type FindingEvidence,
  type FindingLocation,
  type ScannerIdentity,
} from '@vibeshield/types';
import { containsSensitiveSecretPattern } from '../utils/redaction.js';

export const FINDING_INLINE_SECRET_REGEX =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|\b(?:gh[pousr]_[A-Za-z0-9_=-]{10,}|github_pat_[A-Za-z0-9_]{16,}|whsec_[A-Za-z0-9+/=_-]{10,}|(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|ASCA)[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})\b|eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}|(?:rediss?|mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb|amqps?):\/\/[^\s@]+@|\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}\b/i;

export function hasControlCharacter(value: string): boolean {
  return hasUnsafeUnicodeOrControl(value);
}

export function containsPlaintextSecretPattern(value: unknown): boolean {
  return containsSensitiveSecretPattern(value);
}

export function isPositiveInt(value: unknown): boolean {
  return typeof value === 'number' && Number.isInteger(value) && value >= 1;
}

export function isNullablePositiveInt(value: unknown): boolean {
  return value === null || value === undefined || isPositiveInt(value);
}

export function isValidBoundedText(value: unknown, minLength: number, maxLength: number): boolean {
  return (
    typeof value === 'string' &&
    value.length >= minLength &&
    value.length <= maxLength &&
    !hasControlCharacter(value) &&
    !containsPlaintextSecretPattern(value)
  );
}

export interface ScannerIdentityAttributes {
  scannerName: string;
  scannerVersion: string | null;
}

export interface FindingLocationAttributes {
  filePath: string;
  startLine: number | null;
  endLine: number | null;
  startColumn: number | null;
  endColumn: number | null;
}

export interface FindingEvidenceAttributes {
  redactedExcerpt: string | null;
  digestSha256: string | null;
}

export const scannerIdentitySchema: Schema<ScannerIdentityAttributes> =
  new Schema<ScannerIdentityAttributes>(
    {
      scannerName: {
        type: String,
        required: [true, 'Scanner name is required'],
        trim: true,
        lowercase: true,
        validate: {
          validator: isSafeScannerIdentifier,
          message: 'Scanner name must be a bounded lowercase identifier',
        },
      },
      scannerVersion: {
        type: String,
        default: null,
        trim: true,
        maxlength: [
          MAX_FINDING_SCANNER_VERSION_LENGTH,
          `Scanner version cannot exceed ${MAX_FINDING_SCANNER_VERSION_LENGTH} characters`,
        ],
        validate: {
          validator: (value: unknown) =>
            value === null || isValidBoundedText(value, 1, MAX_FINDING_SCANNER_VERSION_LENGTH),
          message: 'Scanner version is invalid or contains disallowed characters',
        },
      },
    },
    {
      _id: false,
      strict: 'throw',
    }
  );

export const findingLocationSchema: Schema<FindingLocationAttributes> =
  new Schema<FindingLocationAttributes>(
    {
      filePath: {
        type: String,
        required: [true, 'Finding location filePath is required'],
        validate: {
          validator: isSafeRepositoryRelativePath,
          message: 'Finding filePath must be a canonical repository-relative POSIX path',
        },
      },
      startLine: {
        type: Number,
        default: null,
        validate: {
          validator: isNullablePositiveInt,
          message: 'startLine must be null or a positive integer',
        },
      },
      endLine: {
        type: Number,
        default: null,
        validate: {
          validator: isNullablePositiveInt,
          message: 'endLine must be null or a positive integer',
        },
      },
      startColumn: {
        type: Number,
        default: null,
        validate: {
          validator: isNullablePositiveInt,
          message: 'startColumn must be null or a positive integer',
        },
      },
      endColumn: {
        type: Number,
        default: null,
        validate: {
          validator: isNullablePositiveInt,
          message: 'endColumn must be null or a positive integer',
        },
      },
    },
    {
      _id: false,
      strict: 'throw',
    }
  );

findingLocationSchema.pre('validate', function () {
  if (
    typeof this.startLine === 'number' &&
    typeof this.endLine === 'number' &&
    this.endLine < this.startLine
  ) {
    this.invalidate('endLine', 'endLine must be greater than or equal to startLine');
  }
});

export const findingEvidenceSchema: Schema<FindingEvidenceAttributes> =
  new Schema<FindingEvidenceAttributes>(
    {
      redactedExcerpt: {
        type: String,
        default: null,
        maxlength: [
          MAX_EVIDENCE_EXCERPT_LENGTH,
          `Evidence excerpt cannot exceed ${MAX_EVIDENCE_EXCERPT_LENGTH} characters`,
        ],
        validate: {
          validator: (value: unknown) =>
            value === null ||
            (typeof value === 'string' &&
              value.length <= MAX_EVIDENCE_EXCERPT_LENGTH &&
              !hasUnsafeUnicodeOrControl(value, { allowNewlinesAndTabs: true }) &&
              !containsPlaintextSecretPattern(value)),
          message:
            'Evidence excerpt exceeds bounds or contains unsafe control characters or unredacted secrets',
        },
      },
      digestSha256: {
        type: String,
        default: null,
        lowercase: true,
        validate: {
          validator: (value: unknown) => value === null || isSha256Hex(value),
          message: 'Evidence digestSha256 must be null or a 64-character hex SHA-256',
        },
      },
    },
    {
      _id: false,
      strict: 'throw',
    }
  );

export function toPublicScannerIdentity(doc: ScannerIdentityAttributes): ScannerIdentity {
  return {
    scannerName: doc.scannerName,
    scannerVersion: doc.scannerVersion ?? null,
  };
}

export function toPublicFindingLocation(doc: FindingLocationAttributes): FindingLocation {
  return {
    filePath: doc.filePath,
    startLine: doc.startLine ?? null,
    endLine: doc.endLine ?? null,
    startColumn: doc.startColumn ?? null,
    endColumn: doc.endColumn ?? null,
  };
}

export function toPublicFindingEvidence(doc: FindingEvidenceAttributes): FindingEvidence {
  return {
    redactedExcerpt: doc.redactedExcerpt ?? null,
    digestSha256: doc.digestSha256 ?? null,
  };
}
