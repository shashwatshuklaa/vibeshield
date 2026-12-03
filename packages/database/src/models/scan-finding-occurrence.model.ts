import { Schema, type HydratedDocument, type Model, type Types } from 'mongoose';
import {
  FINDING_CATEGORIES,
  FINDING_CONFIDENCES,
  isSha256Hex,
  MAX_FINDING_CVE_IDS,
  MAX_FINDING_CWE_IDS,
  MAX_FINDING_RULE_ID_LENGTH,
  MAX_FINDING_TITLE_LENGTH,
  Severity,
  type FindingCategory,
  type FindingConfidence,
} from '@vibeshield/types';
import { getOrCreateModel } from '../utils/normalization.js';
import {
  findingEvidenceSchema,
  findingLocationSchema,
  isPositiveInt,
  isValidBoundedText,
  scannerIdentitySchema,
  type FindingEvidenceAttributes,
  type FindingLocationAttributes,
  type ScannerIdentityAttributes,
} from './finding-shared.js';

const FULL_COMMIT_SHA_REGEX = /^[a-f0-9]{40}(?:[a-f0-9]{24})?$/;
const CWE_ID_REGEX = /^CWE-\d{1,7}$/;
const CVE_ID_REGEX = /^CVE-\d{4}-\d{4,7}$/;

export interface ScanFindingOccurrenceAttributes {
  organizationId: Types.ObjectId;
  projectId: Types.ObjectId;
  scanId: Types.ObjectId;
  findingId: Types.ObjectId | null;
  attemptCount: number;
  commitSha: string;
  fingerprint: string;
  scanner: ScannerIdentityAttributes;
  ruleId: string;
  category: FindingCategory;
  severity: Severity;
  confidence: FindingConfidence | null;
  title: string;
  location: FindingLocationAttributes;
  evidence: FindingEvidenceAttributes;
  cweIds: string[];
  cveIds: string[];
  detectedAt: Date;
  createdAt: Date;
  updatedAt: Date;
}

export type ScanFindingOccurrenceDocument = HydratedDocument<ScanFindingOccurrenceAttributes>;

function sanitizeOccurrenceOutput(
  _doc: unknown,
  ret: Record<string, unknown>
): Record<string, unknown> {
  delete ret.__v;
  return ret;
}

export const scanFindingOccurrenceSchema = new Schema<ScanFindingOccurrenceAttributes>(
  {
    organizationId: {
      type: Schema.Types.ObjectId,
      ref: 'Organization',
      required: [true, 'Organization reference is required'],
    },
    projectId: {
      type: Schema.Types.ObjectId,
      ref: 'Project',
      required: [true, 'Project reference is required'],
    },
    scanId: {
      type: Schema.Types.ObjectId,
      ref: 'Scan',
      required: [true, 'Scan reference is required'],
    },
    findingId: {
      type: Schema.Types.ObjectId,
      ref: 'VulnerabilityFinding',
      default: null,
    },
    attemptCount: {
      type: Number,
      required: [true, 'Scan attemptCount is required'],
      validate: {
        validator: isPositiveInt,
        message: 'attemptCount must be a positive integer',
      },
    },
    commitSha: {
      type: String,
      required: [true, 'Resolved commitSha is required'],
      trim: true,
      lowercase: true,
      validate: {
        validator: (value: unknown) =>
          typeof value === 'string' && FULL_COMMIT_SHA_REGEX.test(value),
        message: 'commitSha must be a full 40- or 64-character hex Git SHA',
      },
    },
    fingerprint: {
      type: String,
      required: [true, 'Finding fingerprint is required'],
      lowercase: true,
      validate: {
        validator: isSha256Hex,
        message: 'Finding fingerprint must be a 64-character hex SHA-256 digest',
      },
    },
    scanner: {
      type: scannerIdentitySchema,
      required: [true, 'Scanner identity is required'],
    },
    ruleId: {
      type: String,
      required: [true, 'Rule ID is required'],
      trim: true,
      validate: {
        validator: (value: unknown) => isValidBoundedText(value, 1, MAX_FINDING_RULE_ID_LENGTH),
        message: 'Rule ID is invalid or exceeds bounds',
      },
    },
    category: {
      type: String,
      required: [true, 'Finding category is required'],
      enum: {
        values: FINDING_CATEGORIES,
        message: 'Invalid finding category',
      },
    },
    severity: {
      type: String,
      required: [true, 'Finding severity is required'],
      enum: {
        values: Object.values(Severity),
        message: 'Invalid finding severity',
      },
    },
    confidence: {
      type: String,
      default: null,
      validate: {
        validator: (value: unknown) =>
          value === null ||
          (typeof value === 'string' && (FINDING_CONFIDENCES as readonly string[]).includes(value)),
        message: 'Invalid finding confidence',
      },
    },
    title: {
      type: String,
      required: [true, 'Finding title is required'],
      trim: true,
      validate: {
        validator: (value: unknown) => isValidBoundedText(value, 1, MAX_FINDING_TITLE_LENGTH),
        message: 'Finding title is invalid, exceeds bounds, or contains disallowed content',
      },
    },
    location: {
      type: findingLocationSchema,
      required: [true, 'Occurrence location is required'],
    },
    evidence: {
      type: findingEvidenceSchema,
      required: [true, 'Occurrence evidence object is required'],
    },
    cweIds: {
      type: [String],
      default: () => [],
      validate: {
        validator: (value: unknown) =>
          Array.isArray(value) &&
          value.length <= MAX_FINDING_CWE_IDS &&
          value.every((entry) => typeof entry === 'string' && CWE_ID_REGEX.test(entry)),
        message: `cweIds must contain at most ${MAX_FINDING_CWE_IDS} valid CWE-NNN identifiers`,
      },
    },
    cveIds: {
      type: [String],
      default: () => [],
      validate: {
        validator: (value: unknown) =>
          Array.isArray(value) &&
          value.length <= MAX_FINDING_CVE_IDS &&
          value.every((entry) => typeof entry === 'string' && CVE_ID_REGEX.test(entry)),
        message: `cveIds must contain at most ${MAX_FINDING_CVE_IDS} valid CVE-YYYY-NNNN identifiers`,
      },
    },
    detectedAt: {
      type: Date,
      required: [true, 'detectedAt timestamp is required'],
    },
  },
  {
    collection: 'scan_finding_occurrences',
    timestamps: true,
    strict: 'throw',
    toJSON: {
      transform: sanitizeOccurrenceOutput,
    },
    toObject: {
      transform: sanitizeOccurrenceOutput,
    },
  }
);

function rejectOccurrenceMutation(): never {
  throw new Error('ScanFindingOccurrence records are immutable after insertion');
}

scanFindingOccurrenceSchema.pre(['updateMany', 'replaceOne', 'findOneAndReplace'], function () {
  rejectOccurrenceMutation();
});

scanFindingOccurrenceSchema.pre(['updateOne', 'findOneAndUpdate'], function () {
  const options = this.getOptions();
  const update = this.getUpdate();
  if (
    !options.upsert ||
    !update ||
    Array.isArray(update) ||
    typeof update !== 'object' ||
    Object.keys(update).some((key) => key !== '$setOnInsert')
  ) {
    rejectOccurrenceMutation();
  }
});

scanFindingOccurrenceSchema.index(
  { organizationId: 1, scanId: 1, fingerprint: 1 },
  { unique: true, name: 'scan_occurrences_org_scan_fp_unique' }
);
scanFindingOccurrenceSchema.index(
  { organizationId: 1, scanId: 1, severity: 1, _id: -1 },
  { name: 'scan_occurrences_org_scan_sev_idx' }
);
scanFindingOccurrenceSchema.index(
  { organizationId: 1, findingId: 1, detectedAt: -1 },
  { name: 'scan_occurrences_org_finding_idx' }
);

export const ScanFindingOccurrenceModel: Model<ScanFindingOccurrenceAttributes> =
  getOrCreateModel<ScanFindingOccurrenceAttributes>(
    'ScanFindingOccurrence',
    scanFindingOccurrenceSchema
  );
