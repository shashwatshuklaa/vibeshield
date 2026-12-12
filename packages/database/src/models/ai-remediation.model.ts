import { Schema, type HydratedDocument, type Model, type Types } from 'mongoose';
import { getOrCreateModel } from '../utils/normalization.js';
import {
  isValidAuditMetadata,
  redactGitHubSecrets,
  sanitizeAuditMetadata,
} from '../utils/redaction.js';

export const AI_CONFIDENCE_LEVELS = ['HIGH', 'MEDIUM', 'LOW'] as const;
export type AiConfidenceLevel = (typeof AI_CONFIDENCE_LEVELS)[number];

export const REMEDIATION_SUGGESTION_STATUSES = ['PENDING_REVIEW', 'APPROVED', 'REJECTED'] as const;
export type RemediationSuggestionStatus = (typeof REMEDIATION_SUGGESTION_STATUSES)[number];

export const RemediationSuggestionStatusValue = {
  PENDING_REVIEW: 'PENDING_REVIEW',
  APPROVED: 'APPROVED',
  REJECTED: 'REJECTED',
} as const satisfies Record<RemediationSuggestionStatus, RemediationSuggestionStatus>;

export const AI_REMEDIATION_AUDIT_ACTIONS = [
  'ANALYSIS_GENERATED',
  'SUGGESTION_GENERATED',
  'PATCH_PREVIEWED',
  'SUGGESTION_APPROVED',
  'SUGGESTION_REJECTED',
  'PATCH_APPLICATION_ATTEMPTED',
  'PATCH_APPLICATION_FAILED',
  'STALE_CONTENT_REJECTED',
  'REMEDIATION_BRANCH_CREATED',
  'REMEDIATION_COMMIT_CREATED',
  'REMEDIATION_PR_CREATED',
  'REMEDIATION_PR_FAILED',
] as const;
export type AiRemediationAuditAction = (typeof AI_REMEDIATION_AUDIT_ACTIONS)[number];

export interface StructuredPatchFileChange {
  filePath: string;
  operation: 'MODIFY';
  expectedBaseSha256: string | null;
  originalSnippet: string;
  proposedSnippet: string;
  unifiedDiff: string;
  explanation: string;
}

export interface StructuredRemediationPatch {
  version: number;
  generatedAt: string;
  baseRef: string | null;
  files: StructuredPatchFileChange[];
}

function redactBoundedString(value: unknown, maxLen: number): string {
  if (typeof value !== 'string') return '';
  return redactGitHubSecrets(value).slice(0, maxLen).trim();
}

function redactStringArray(values: unknown, maxItems = 20, maxItemLen = 1000): string[] {
  if (!Array.isArray(values)) return [];
  return values
    .slice(0, maxItems)
    .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
    .map((v) => redactBoundedString(v, maxItemLen));
}

export interface VulnerabilityAnalysisAttributes {
  organizationId: Types.ObjectId;
  projectId: Types.ObjectId;
  findingId: Types.ObjectId;
  requestedByUserId: Types.ObjectId;
  provider: string;
  model: string;
  plainLanguageExplanation: string;
  whyItMatters: string;
  impactAndAttackScenario: string;
  rootCause: string;
  affectedLocation: string | null;
  recommendedSteps: string[];
  validationSteps: string[];
  confidence: AiConfidenceLevel;
  confidenceExplanation: string;
  missingEvidence: string[];
  confirmedFacts: string[];
  aiHypotheses: string[];
  evidenceReferences: string[];
  redactionApplied: boolean;
  createdAt: Date;
  updatedAt: Date;
}

export type VulnerabilityAnalysisDocument = HydratedDocument<VulnerabilityAnalysisAttributes>;

const vulnerabilityAnalysisSchema = new Schema<VulnerabilityAnalysisAttributes>(
  {
    organizationId: { type: Schema.Types.ObjectId, ref: 'Organization', required: true },
    projectId: { type: Schema.Types.ObjectId, ref: 'Project', required: true },
    findingId: { type: Schema.Types.ObjectId, ref: 'VulnerabilityFinding', required: true },
    requestedByUserId: { type: Schema.Types.ObjectId, ref: 'User', required: true },
    provider: { type: String, required: true, trim: true, maxlength: 64 },
    model: { type: String, required: true, trim: true, maxlength: 128 },
    plainLanguageExplanation: {
      type: String,
      required: true,
      set: (v: unknown) => redactBoundedString(v, 4000),
    },
    whyItMatters: {
      type: String,
      required: true,
      set: (v: unknown) => redactBoundedString(v, 2000),
    },
    impactAndAttackScenario: {
      type: String,
      required: true,
      set: (v: unknown) => redactBoundedString(v, 3000),
    },
    rootCause: {
      type: String,
      required: true,
      set: (v: unknown) => redactBoundedString(v, 3000),
    },
    affectedLocation: {
      type: String,
      default: null,
      set: (v: unknown) => (v === null || v === undefined ? null : redactBoundedString(v, 500)),
    },
    recommendedSteps: {
      type: [String],
      default: [],
      set: (v: unknown) => redactStringArray(v, 15, 1000),
    },
    validationSteps: {
      type: [String],
      default: [],
      set: (v: unknown) => redactStringArray(v, 15, 1000),
    },
    confidence: {
      type: String,
      required: true,
      enum: AI_CONFIDENCE_LEVELS,
    },
    confidenceExplanation: {
      type: String,
      required: true,
      set: (v: unknown) => redactBoundedString(v, 1500),
    },
    missingEvidence: {
      type: [String],
      default: [],
      set: (v: unknown) => redactStringArray(v, 15, 500),
    },
    confirmedFacts: {
      type: [String],
      default: [],
      set: (v: unknown) => redactStringArray(v, 15, 500),
    },
    aiHypotheses: {
      type: [String],
      default: [],
      set: (v: unknown) => redactStringArray(v, 15, 500),
    },
    evidenceReferences: {
      type: [String],
      default: [],
      set: (v: unknown) => redactStringArray(v, 20, 500),
    },
    redactionApplied: { type: Boolean, required: true, default: true },
  },
  {
    collection: 'vulnerability_analyses',
    timestamps: true,
    strict: 'throw',
  }
);

vulnerabilityAnalysisSchema.index(
  { organizationId: 1, projectId: 1, findingId: 1, createdAt: -1 },
  { name: 'vuln_analyses_org_proj_finding_created_idx' }
);

export const VulnerabilityAnalysisModel: Model<VulnerabilityAnalysisAttributes> =
  getOrCreateModel<VulnerabilityAnalysisAttributes>(
    'VulnerabilityAnalysis',
    vulnerabilityAnalysisSchema
  );

export interface RemediationSuggestionAttributes {
  organizationId: Types.ObjectId;
  projectId: Types.ObjectId;
  findingId: Types.ObjectId;
  analysisId: Types.ObjectId | null;
  requestedByUserId: Types.ObjectId;
  provider: string;
  model: string;
  status: RemediationSuggestionStatus;
  patchVersion: number;
  approvedPatchVersion: number | null;
  structuredPatch: StructuredRemediationPatch | null;
  title: string;
  explanation: string;
  proposedChanges: string | null;
  affectedFiles: string[];
  validationInstructions: string[];
  evidenceReferences: string[];
  missingEvidence: string[];
  confidence: AiConfidenceLevel;
  confidenceExplanation: string;
  reviewedByUserId: Types.ObjectId | null;
  reviewedAt: Date | null;
  reviewNote: string | null;
  createdAt: Date;
  updatedAt: Date;
}

export type RemediationSuggestionDocument = HydratedDocument<RemediationSuggestionAttributes>;

const remediationSuggestionSchema = new Schema<RemediationSuggestionAttributes>(
  {
    organizationId: { type: Schema.Types.ObjectId, ref: 'Organization', required: true },
    projectId: { type: Schema.Types.ObjectId, ref: 'Project', required: true },
    findingId: { type: Schema.Types.ObjectId, ref: 'VulnerabilityFinding', required: true },
    analysisId: { type: Schema.Types.ObjectId, ref: 'VulnerabilityAnalysis', default: null },
    requestedByUserId: { type: Schema.Types.ObjectId, ref: 'User', required: true },
    provider: { type: String, required: true, trim: true, maxlength: 64 },
    model: { type: String, required: true, trim: true, maxlength: 128 },
    status: {
      type: String,
      required: true,
      enum: REMEDIATION_SUGGESTION_STATUSES,
      default: RemediationSuggestionStatusValue.PENDING_REVIEW,
    },
    patchVersion: {
      type: Number,
      required: true,
      default: 1,
      min: 1,
    },
    approvedPatchVersion: {
      type: Number,
      default: null,
    },
    structuredPatch: {
      type: Schema.Types.Mixed,
      default: null,
    },
    title: {
      type: String,
      required: true,
      set: (v: unknown) => redactBoundedString(v, 300),
    },
    explanation: {
      type: String,
      required: true,
      set: (v: unknown) => redactBoundedString(v, 4000),
    },
    proposedChanges: {
      type: String,
      default: null,
      set: (v: unknown) => (v === null || v === undefined ? null : redactBoundedString(v, 8000)),
    },
    affectedFiles: {
      type: [String],
      default: [],
      set: (v: unknown) => redactStringArray(v, 20, 500),
    },
    validationInstructions: {
      type: [String],
      default: [],
      set: (v: unknown) => redactStringArray(v, 15, 1000),
    },
    evidenceReferences: {
      type: [String],
      default: [],
      set: (v: unknown) => redactStringArray(v, 20, 500),
    },
    missingEvidence: {
      type: [String],
      default: [],
      set: (v: unknown) => redactStringArray(v, 15, 500),
    },
    confidence: {
      type: String,
      required: true,
      enum: AI_CONFIDENCE_LEVELS,
    },
    confidenceExplanation: {
      type: String,
      required: true,
      set: (v: unknown) => redactBoundedString(v, 1500),
    },
    reviewedByUserId: { type: Schema.Types.ObjectId, ref: 'User', default: null },
    reviewedAt: { type: Date, default: null },
    reviewNote: {
      type: String,
      default: null,
      set: (v: unknown) => (v === null || v === undefined ? null : redactBoundedString(v, 1000)),
    },
  },
  {
    collection: 'remediation_suggestions',
    timestamps: true,
    strict: 'throw',
  }
);

remediationSuggestionSchema.index(
  { organizationId: 1, projectId: 1, findingId: 1, createdAt: -1 },
  { name: 'remediation_suggestions_org_proj_finding_created_idx' }
);

export const RemediationSuggestionModel: Model<RemediationSuggestionAttributes> =
  getOrCreateModel<RemediationSuggestionAttributes>(
    'RemediationSuggestion',
    remediationSuggestionSchema
  );

export interface AiRemediationAuditLogAttributes {
  organizationId: Types.ObjectId;
  projectId: Types.ObjectId;
  findingId: Types.ObjectId;
  actorUserId: Types.ObjectId;
  action: AiRemediationAuditAction;
  metadata: Record<string, unknown>;
  createdAt: Date;
}

const aiRemediationAuditLogSchema = new Schema<AiRemediationAuditLogAttributes>(
  {
    organizationId: { type: Schema.Types.ObjectId, ref: 'Organization', required: true },
    projectId: { type: Schema.Types.ObjectId, ref: 'Project', required: true },
    findingId: { type: Schema.Types.ObjectId, ref: 'VulnerabilityFinding', required: true },
    actorUserId: { type: Schema.Types.ObjectId, ref: 'User', required: true },
    action: {
      type: String,
      required: true,
      enum: AI_REMEDIATION_AUDIT_ACTIONS,
    },
    metadata: {
      type: Schema.Types.Mixed,
      default: {},
      set: (value: unknown) => sanitizeAuditMetadata(value),
      validate: {
        validator: isValidAuditMetadata,
        message: 'Audit metadata contains unsafe or oversized fields',
      },
    },
    createdAt: { type: Date, required: true, default: () => new Date() },
  },
  {
    collection: 'ai_remediation_audit_logs',
    strict: 'throw',
  }
);

aiRemediationAuditLogSchema.index(
  { organizationId: 1, findingId: 1, createdAt: -1 },
  { name: 'ai_audit_org_finding_created_idx' }
);

export const AiRemediationAuditLogModel: Model<AiRemediationAuditLogAttributes> =
  getOrCreateModel<AiRemediationAuditLogAttributes>(
    'AiRemediationAuditLog',
    aiRemediationAuditLogSchema
  );
