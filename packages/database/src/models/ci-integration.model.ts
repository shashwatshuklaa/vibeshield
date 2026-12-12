import { Schema, type HydratedDocument, type Model, type Types } from 'mongoose';
import {
  CI_PROVIDER_TYPES,
  PR_FEEDBACK_STATUSES,
  type CiProviderType,
  type PrFeedbackStatus,
  type PublicCiScanMetadataView,
  type PublicCiTokenView,
  type SecurityGateResult,
} from '@vibeshield/types';
import { getOrCreateModel } from '../utils/normalization.js';

export interface CiIntegrationTokenAttributes {
  organizationId: Types.ObjectId;
  projectId: Types.ObjectId;
  name: string;
  tokenHash: string;
  tokenPrefix: string;
  enabled: boolean;
  lastUsedAt: Date | null;
  expiresAt: Date | null;
  revokedAt: Date | null;
  createdByUserId: Types.ObjectId;
  createdAt: Date;
  updatedAt: Date;
}

export type CiIntegrationTokenDocument = HydratedDocument<CiIntegrationTokenAttributes>;

export const ciIntegrationTokenSchema = new Schema<CiIntegrationTokenAttributes>(
  {
    organizationId: { type: Schema.Types.ObjectId, ref: 'Organization', required: true },
    projectId: { type: Schema.Types.ObjectId, ref: 'Project', required: true },
    name: { type: String, required: true, trim: true, maxlength: 100 },
    tokenHash: { type: String, required: true, select: false },
    tokenPrefix: { type: String, required: true, maxlength: 32 },
    enabled: { type: Boolean, required: true, default: true },
    lastUsedAt: { type: Date, default: null },
    expiresAt: { type: Date, default: null },
    revokedAt: { type: Date, default: null },
    createdByUserId: { type: Schema.Types.ObjectId, ref: 'User', required: true },
  },
  {
    collection: 'ci_integration_tokens',
    timestamps: true,
  }
);

ciIntegrationTokenSchema.index({ tokenHash: 1 }, { unique: true, name: 'ci_tokens_hash_unique' });
ciIntegrationTokenSchema.index(
  { organizationId: 1, projectId: 1, createdAt: -1 },
  { name: 'ci_tokens_org_project_idx' }
);

export const CiIntegrationTokenModel: Model<CiIntegrationTokenAttributes> =
  getOrCreateModel<CiIntegrationTokenAttributes>('CiIntegrationToken', ciIntegrationTokenSchema);

export function toPublicCiTokenView(
  doc: CiIntegrationTokenAttributes & { _id: { toString(): string } }
): PublicCiTokenView {
  return {
    id: doc._id.toString(),
    organizationId: doc.organizationId.toString(),
    projectId: doc.projectId.toString(),
    name: doc.name,
    tokenPrefix: doc.tokenPrefix,
    enabled: Boolean(doc.enabled),
    lastUsedAt: doc.lastUsedAt ? doc.lastUsedAt.toISOString() : null,
    expiresAt: doc.expiresAt ? doc.expiresAt.toISOString() : null,
    revokedAt: doc.revokedAt ? doc.revokedAt.toISOString() : null,
    createdByUserId: doc.createdByUserId.toString(),
    createdAt: doc.createdAt.toISOString(),
  };
}

export interface CiScanMetadataAttributes {
  organizationId: Types.ObjectId;
  projectId: Types.ObjectId;
  scanId: Types.ObjectId;
  provider: CiProviderType;
  commitSha: string;
  branch: string;
  pullRequestNumber: number | null;
  workflowRunId: string | null;
  idempotencyKey: string;
  prFeedbackStatus: PrFeedbackStatus;
  githubCheckRunId: number | null;
  githubCommentId: number | null;
  gateResult: SecurityGateResult | null;
  createdAt: Date;
  updatedAt: Date;
}

export type CiScanMetadataDocument = HydratedDocument<CiScanMetadataAttributes>;

export const ciScanMetadataSchema = new Schema<CiScanMetadataAttributes>(
  {
    organizationId: { type: Schema.Types.ObjectId, ref: 'Organization', required: true },
    projectId: { type: Schema.Types.ObjectId, ref: 'Project', required: true },
    scanId: { type: Schema.Types.ObjectId, ref: 'Scan', required: true },
    provider: { type: String, enum: CI_PROVIDER_TYPES, required: true, default: 'GITHUB_ACTIONS' },
    commitSha: { type: String, required: true, match: /^[a-f0-9]{40}$/ },
    branch: { type: String, required: true, trim: true, maxlength: 255 },
    pullRequestNumber: { type: Number, min: 1, default: null },
    workflowRunId: { type: String, maxlength: 128, default: null },
    idempotencyKey: { type: String, required: true, maxlength: 200 },
    prFeedbackStatus: {
      type: String,
      enum: PR_FEEDBACK_STATUSES,
      required: true,
      default: 'PENDING',
    },
    githubCheckRunId: { type: Number, default: null },
    githubCommentId: { type: Number, default: null },
    gateResult: { type: Schema.Types.Mixed, default: null },
  },
  {
    collection: 'ci_scan_metadata',
    timestamps: true,
  }
);

ciScanMetadataSchema.index(
  { organizationId: 1, projectId: 1, idempotencyKey: 1 },
  { unique: true, name: 'ci_scan_metadata_dedup_unique' }
);
ciScanMetadataSchema.index({ scanId: 1 }, { unique: true, name: 'ci_scan_metadata_scan_unique' });
ciScanMetadataSchema.index(
  { organizationId: 1, projectId: 1, pullRequestNumber: 1, createdAt: -1 },
  { name: 'ci_scan_metadata_pr_idx' }
);

export const CiScanMetadataModel: Model<CiScanMetadataAttributes> =
  getOrCreateModel<CiScanMetadataAttributes>('CiScanMetadata', ciScanMetadataSchema);

export function toPublicCiScanMetadataView(
  doc: CiScanMetadataAttributes & { _id: { toString(): string } }
): PublicCiScanMetadataView {
  return {
    id: doc._id.toString(),
    organizationId: doc.organizationId.toString(),
    projectId: doc.projectId.toString(),
    scanId: doc.scanId.toString(),
    provider: doc.provider,
    commitSha: doc.commitSha,
    branch: doc.branch,
    pullRequestNumber: doc.pullRequestNumber ?? null,
    workflowRunId: doc.workflowRunId ?? null,
    prFeedbackStatus: doc.prFeedbackStatus,
    githubCheckRunId: doc.githubCheckRunId ?? null,
    githubCommentId: doc.githubCommentId ?? null,
    gateResult: doc.gateResult ?? null,
    createdAt: doc.createdAt.toISOString(),
    updatedAt: doc.updatedAt.toISOString(),
  };
}
