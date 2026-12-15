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
      immutable: true,
    },
    projectId: {
      type: Schema.Types.ObjectId,
      ref: 'Project',
      required: [true, 'Project reference is required'],
      immutable: true,
    },
    scanId: {
      type: Schema.Types.ObjectId,
      ref: 'Scan',
      required: [true, 'Scan reference is required'],
      immutable: true,
    },
    findingId: {
      type: Schema.Types.ObjectId,
      ref: 'VulnerabilityFinding',
      default: null,
      immutable: true,
    },
    attemptCount: {
      type: Number,
      required: [true, 'Scan attemptCount is required'],
      immutable: true,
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
      immutable: true,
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
      immutable: true,
      validate: {
        validator: isSha256Hex,
        message: 'Finding fingerprint must be a 64-character hex SHA-256 digest',
      },
    },
    scanner: {
      type: scannerIdentitySchema,
      required: [true, 'Scanner identity is required'],
      immutable: true,
    },
    ruleId: {
      type: String,
      required: [true, 'Rule ID is required'],
      trim: true,
      immutable: true,
      validate: {
        validator: (value: unknown) => isValidBoundedText(value, 1, MAX_FINDING_RULE_ID_LENGTH),
        message: 'Rule ID is invalid or exceeds bounds',
      },
    },
    category: {
      type: String,
      required: [true, 'Finding category is required'],
      immutable: true,
      enum: {
        values: FINDING_CATEGORIES,
        message: 'Invalid finding category',
      },
    },
    severity: {
      type: String,
      required: [true, 'Finding severity is required'],
      immutable: true,
      enum: {
        values: Object.values(Severity),
        message: 'Invalid finding severity',
      },
    },
    confidence: {
      type: String,
      default: null,
      immutable: true,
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
      immutable: true,
      validate: {
        validator: (value: unknown) => isValidBoundedText(value, 1, MAX_FINDING_TITLE_LENGTH),
        message: 'Finding title is invalid, exceeds bounds, or contains disallowed content',
      },
    },
    location: {
      type: findingLocationSchema,
      required: [true, 'Occurrence location is required'],
      immutable: true,
    },
    evidence: {
      type: findingEvidenceSchema,
      required: [true, 'Occurrence evidence object is required'],
      immutable: true,
    },
    cweIds: {
      type: [String],
      default: () => [],
      immutable: true,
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
      immutable: true,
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
      immutable: true,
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

function isInsertOnlySetOnInsertUpdate(update: unknown, upsert: unknown): boolean {
  if (upsert !== true || !update || Array.isArray(update) || typeof update !== 'object') {
    return false;
  }
  const keys = Object.keys(update);
  return keys.length === 1 && keys[0] === '$setOnInsert';
}

scanFindingOccurrenceSchema.pre('save', function () {
  if (!this.isNew) {
    rejectOccurrenceMutation();
  }
});

scanFindingOccurrenceSchema.pre(['updateMany', 'replaceOne', 'findOneAndReplace'], function () {
  rejectOccurrenceMutation();
});

scanFindingOccurrenceSchema.pre(['updateOne', 'findOneAndUpdate'], function () {
  const options = this.getOptions();
  const update = this.getUpdate();
  if (!isInsertOnlySetOnInsertUpdate(update, options.upsert)) {
    rejectOccurrenceMutation();
  }
});

scanFindingOccurrenceSchema.index(
  { organizationId: 1, scanId: 1, fingerprint: 1 },
  { unique: true, name: 'scan_occurrences_org_scan_fp_unique' }
);
scanFindingOccurrenceSchema.index(
  { organizationId: 1, scanId: 1, _id: 1 },
  { name: 'scan_occurrences_org_scan_id_idx' }
);
scanFindingOccurrenceSchema.index(
  { organizationId: 1, scanId: 1, severity: 1, _id: -1 },
  { name: 'scan_occurrences_org_scan_sev_idx' }
);
scanFindingOccurrenceSchema.index(
  { organizationId: 1, findingId: 1, detectedAt: -1 },
  { name: 'scan_occurrences_org_finding_idx' }
);

const BaseScanFindingOccurrenceModel: Model<ScanFindingOccurrenceAttributes> =
  getOrCreateModel<ScanFindingOccurrenceAttributes>(
    'ScanFindingOccurrence',
    scanFindingOccurrenceSchema
  );

const originalBulkWrite = BaseScanFindingOccurrenceModel.bulkWrite.bind(
  BaseScanFindingOccurrenceModel
);

const guardedBulkWrite: Model<ScanFindingOccurrenceAttributes>['bulkWrite'] = (async (
  writes: Parameters<Model<ScanFindingOccurrenceAttributes>['bulkWrite']>[0],
  options?: Parameters<Model<ScanFindingOccurrenceAttributes>['bulkWrite']>[1]
) => {
  if (Array.isArray(writes)) {
    for (const op of writes) {
      if (!op || typeof op !== 'object') {
        rejectOccurrenceMutation();
      }
      if ('updateMany' in op || 'replaceOne' in op) {
        rejectOccurrenceMutation();
      }
      if ('updateOne' in op) {
        const updateOne = (op as { updateOne?: { update?: unknown; upsert?: unknown } }).updateOne;
        if (!updateOne || !isInsertOnlySetOnInsertUpdate(updateOne.update, updateOne.upsert)) {
          rejectOccurrenceMutation();
        }
      }
    }
  }
  return await originalBulkWrite(writes, options as never);
}) as Model<ScanFindingOccurrenceAttributes>['bulkWrite'];

BaseScanFindingOccurrenceModel.bulkWrite = guardedBulkWrite;

export const ScanFindingOccurrenceModel: Model<ScanFindingOccurrenceAttributes> =
  BaseScanFindingOccurrenceModel;
