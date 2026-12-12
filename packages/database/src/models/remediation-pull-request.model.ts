import { Schema, type HydratedDocument, type Model, type Types } from 'mongoose';
import { getOrCreateModel } from '../utils/normalization.js';
import { redactGitHubSecrets } from '../utils/redaction.js';

export const REMEDIATION_PR_STATUSES = [
  'BRANCH_CREATED',
  'COMMIT_CREATED',
  'PR_OPENED',
  'FAILED',
] as const;
export type RemediationPrStatus = (typeof REMEDIATION_PR_STATUSES)[number];

export const PULL_REQUEST_STATES = ['OPEN', 'CLOSED', 'MERGED'] as const;
export type PullRequestState = (typeof PULL_REQUEST_STATES)[number];

export interface RemediationPullRequestAttributes {
  organizationId: Types.ObjectId;
  projectId: Types.ObjectId;
  findingId: Types.ObjectId;
  suggestionId: Types.ObjectId;
  approvedPatchVersion: number;
  repositoryConnectionId: Types.ObjectId;
  githubInstallationId: number;
  githubRepositoryId: number;
  repositoryFullName: string;
  baseBranch: string;
  remediationBranch: string;
  baseCommitSha: string | null;
  commitSha: string | null;
  pullRequestNumber: number | null;
  pullRequestUrl: string | null;
  pullRequestState: PullRequestState | null;
  status: RemediationPrStatus;
  failureCode: string | null;
  failureMessage: string | null;
  idempotencyKey: string;
  initiatedByUserId: Types.ObjectId;
  createdAt: Date;
  updatedAt: Date;
}

export type RemediationPullRequestDocument = HydratedDocument<RemediationPullRequestAttributes>;

const remediationPullRequestSchema = new Schema<RemediationPullRequestAttributes>(
  {
    organizationId: { type: Schema.Types.ObjectId, ref: 'Organization', required: true },
    projectId: { type: Schema.Types.ObjectId, ref: 'Project', required: true },
    findingId: { type: Schema.Types.ObjectId, ref: 'VulnerabilityFinding', required: true },
    suggestionId: { type: Schema.Types.ObjectId, ref: 'RemediationSuggestion', required: true },
    approvedPatchVersion: { type: Number, required: true, min: 1 },
    repositoryConnectionId: {
      type: Schema.Types.ObjectId,
      ref: 'ProjectRepositoryConnection',
      required: true,
    },
    githubInstallationId: { type: Number, required: true },
    githubRepositoryId: { type: Number, required: true },
    repositoryFullName: { type: String, required: true, trim: true, maxlength: 200 },
    baseBranch: { type: String, required: true, trim: true, maxlength: 200 },
    remediationBranch: { type: String, required: true, trim: true, maxlength: 200 },
    baseCommitSha: { type: String, default: null },
    commitSha: { type: String, default: null },
    pullRequestNumber: { type: Number, default: null },
    pullRequestUrl: { type: String, default: null },
    pullRequestState: { type: String, enum: [...PULL_REQUEST_STATES, null], default: null },
    status: { type: String, required: true, enum: REMEDIATION_PR_STATUSES },
    failureCode: { type: String, default: null, maxlength: 100 },
    failureMessage: {
      type: String,
      default: null,
      maxlength: 1000,
      set: (v: unknown) =>
        v === null || v === undefined ? null : redactGitHubSecrets(String(v)).slice(0, 1000),
    },
    idempotencyKey: { type: String, required: true, trim: true, maxlength: 200 },
    initiatedByUserId: { type: Schema.Types.ObjectId, ref: 'User', required: true },
  },
  {
    collection: 'remediation_pull_requests',
    timestamps: true,
    strict: 'throw',
  }
);

remediationPullRequestSchema.index(
  { organizationId: 1, idempotencyKey: 1 },
  { unique: true, name: 'remediation_pr_org_idempotency_unique' }
);
remediationPullRequestSchema.index(
  { organizationId: 1, projectId: 1, findingId: 1, createdAt: -1 },
  { name: 'remediation_pr_org_proj_finding_created_idx' }
);

export const RemediationPullRequestModel: Model<RemediationPullRequestAttributes> =
  getOrCreateModel<RemediationPullRequestAttributes>(
    'RemediationPullRequest',
    remediationPullRequestSchema
  );
