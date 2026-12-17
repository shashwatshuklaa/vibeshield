import {
  AiRemediationAuditLogModel,
  emitOrganizationSecurityNotifications,
  GitHubInstallationModel,
  GitHubInstallationStatusValue,
  InstallationAvailabilityValue,
  isValidObjectId,
  ProjectModel,
  ProjectRepositoryConnectionModel,
  redactGitHubSecrets,
  RemediationPullRequestModel,
  RepositoryAccessStateValue,
  type AiRemediationAuditAction,
  type PullRequestState,
  type RemediationPrStatus,
} from '@vibeshield/database';
import { Severity } from '@vibeshield/types';
import type { GitHubRuntimeConfig } from '../../config/env.js';
import { createGitHubClient, type GitHubClient } from '../github/github.client.js';
import { hasRemediationWritePermissions } from '../github/github.types.js';
import { isValidGitRef } from '../scans/scan.schemas.js';
import { mongooseAiRemediationStore } from './ai-remediation.store.js';
import { AiRemediationError, type AiRemediationStore } from './ai-remediation.types.js';
import {
  validateSafeRelativeRepoPath,
  validateStructuredPatch,
  verifyExpectedBaseContentHash,
} from './patch-validator.js';

export interface PublicRemediationPullRequest {
  id: string;
  organizationId: string;
  projectId: string;
  findingId: string;
  suggestionId: string;
  approvedPatchVersion: number;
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
  initiatedByUserId: string;
  createdAt: string;
  updatedAt: string;
}

export interface GitHubRemediationCapability {
  connected: boolean;
  writeSupported: boolean;
  grantedPermissions: Record<string, string>;
  repositoryFullName: string | null;
  defaultBranch: string | null;
  installationRecordId: string | null;
  reason: string;
}

export interface RemediationConnectionRecord {
  id: string;
  installationRecordId: string;
  githubInstallationId: number;
  githubRepositoryId: number;
  ownerLogin: string;
  repoName: string;
  fullName: string;
  defaultBranch: string;
  repositoryAccessState: string;
  installationAvailability: string;
}

export interface RemediationInstallationRecord {
  id: string;
  githubInstallationId: number;
  status: string;
  grantedPermissions: Record<string, string>;
}

export interface RemediationPrStore {
  findActiveConnection(
    organizationId: string,
    projectId: string
  ): Promise<RemediationConnectionRecord | null>;
  findInstallationById(
    organizationId: string,
    installationRecordId: string
  ): Promise<RemediationInstallationRecord | null>;
  updateInstallationPermissions(
    organizationId: string,
    installationRecordId: string,
    grantedPermissions: Record<string, string>
  ): Promise<void>;
  findPullRequestByIdempotencyKey(
    organizationId: string,
    idempotencyKey: string
  ): Promise<PublicRemediationPullRequest | null>;
  upsertPullRequestRecord(input: {
    organizationId: string;
    projectId: string;
    findingId: string;
    suggestionId: string;
    approvedPatchVersion: number;
    repositoryConnectionId: string;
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
    initiatedByUserId: string;
  }): Promise<PublicRemediationPullRequest>;
  listPullRequests(
    organizationId: string,
    projectId: string,
    findingId: string
  ): Promise<PublicRemediationPullRequest[]>;
  recordAuditEvent(input: {
    organizationId: string;
    projectId: string;
    findingId: string;
    actorUserId: string;
    action: AiRemediationAuditAction;
    metadata?: Record<string, unknown>;
  }): Promise<void>;
}

function toPublicPr(doc: {
  _id: unknown;
  organizationId: unknown;
  projectId: unknown;
  findingId: unknown;
  suggestionId: unknown;
  approvedPatchVersion: number;
  repositoryFullName: string;
  baseBranch: string;
  remediationBranch: string;
  baseCommitSha?: string | null;
  commitSha?: string | null;
  pullRequestNumber?: number | null;
  pullRequestUrl?: string | null;
  pullRequestState?: PullRequestState | null;
  status: RemediationPrStatus;
  failureCode?: string | null;
  failureMessage?: string | null;
  initiatedByUserId: unknown;
  createdAt: Date;
  updatedAt: Date;
}): PublicRemediationPullRequest {
  return {
    id: String(doc._id),
    organizationId: String(doc.organizationId),
    projectId: String(doc.projectId),
    findingId: String(doc.findingId),
    suggestionId: String(doc.suggestionId),
    approvedPatchVersion: doc.approvedPatchVersion,
    repositoryFullName: doc.repositoryFullName,
    baseBranch: doc.baseBranch,
    remediationBranch: doc.remediationBranch,
    baseCommitSha: doc.baseCommitSha ?? null,
    commitSha: doc.commitSha ?? null,
    pullRequestNumber: doc.pullRequestNumber ?? null,
    pullRequestUrl: doc.pullRequestUrl ?? null,
    pullRequestState: doc.pullRequestState ?? null,
    status: doc.status,
    failureCode: doc.failureCode ?? null,
    failureMessage: doc.failureMessage ?? null,
    initiatedByUserId: String(doc.initiatedByUserId),
    createdAt: doc.createdAt.toISOString(),
    updatedAt: doc.updatedAt.toISOString(),
  };
}

export const mongooseRemediationPrStore: RemediationPrStore = {
  async findActiveConnection(organizationId, projectId) {
    const project = await ProjectModel.findOne({ _id: projectId, organizationId })
      .select('_id')
      .lean();
    if (!project) return null;

    const conn = await ProjectRepositoryConnectionModel.findOne({
      organizationId,
      projectId,
      isActive: true,
    })
      .select(
        '_id installationRecordId githubInstallationId githubRepositoryId ownerLogin repoName fullName defaultBranch repositoryAccessState installationAvailability'
      )
      .lean();

    if (!conn) return null;
    return {
      id: String(conn._id),
      installationRecordId: String(conn.installationRecordId),
      githubInstallationId: conn.githubInstallationId,
      githubRepositoryId: conn.githubRepositoryId,
      ownerLogin: conn.ownerLogin,
      repoName: conn.repoName,
      fullName: conn.fullName,
      defaultBranch: conn.defaultBranch,
      repositoryAccessState: conn.repositoryAccessState,
      installationAvailability: conn.installationAvailability,
    };
  },

  async findInstallationById(organizationId, installationRecordId) {
    const inst = await GitHubInstallationModel.findOne({
      _id: installationRecordId,
      organizationId,
      isActive: true,
    })
      .select('_id githubInstallationId status grantedPermissions')
      .lean();
    if (!inst) return null;
    return {
      id: String(inst._id),
      githubInstallationId: inst.githubInstallationId,
      status: inst.status,
      grantedPermissions: (inst.grantedPermissions as Record<string, string>) ?? {},
    };
  },

  async updateInstallationPermissions(organizationId, installationRecordId, grantedPermissions) {
    await GitHubInstallationModel.updateOne(
      { _id: installationRecordId, organizationId },
      { $set: { grantedPermissions, lastSyncedAt: new Date() } }
    );
  },

  async findPullRequestByIdempotencyKey(organizationId, idempotencyKey) {
    const doc = await RemediationPullRequestModel.findOne({
      organizationId,
      idempotencyKey,
    }).lean();
    return doc ? toPublicPr(doc) : null;
  },

  async upsertPullRequestRecord(input) {
    const doc = await RemediationPullRequestModel.findOneAndUpdate(
      { organizationId: input.organizationId, idempotencyKey: input.idempotencyKey },
      { $set: input },
      { upsert: true, new: true }
    ).lean();
    return toPublicPr(doc!);
  },

  async listPullRequests(organizationId, projectId, findingId) {
    const docs = await RemediationPullRequestModel.find({
      organizationId,
      projectId,
      findingId,
    })
      .sort({ createdAt: -1, _id: -1 })
      .limit(20)
      .lean();
    return docs.map(toPublicPr);
  },

  async recordAuditEvent(input) {
    await AiRemediationAuditLogModel.create({
      organizationId: input.organizationId,
      projectId: input.projectId,
      findingId: input.findingId,
      actorUserId: input.actorUserId,
      action: input.action,
      metadata: input.metadata ?? {},
      createdAt: new Date(),
    });
  },
};

export interface RemediationPrServiceDependencies {
  aiStore?: AiRemediationStore;
  prStore?: RemediationPrStore;
  githubClient?: GitHubClient | null;
  githubConfig?: GitHubRuntimeConfig | null;
}

export interface RemediationPrService {
  getGitHubCapability(input: {
    organizationId: string;
    projectId: string;
    findingId: string;
  }): Promise<GitHubRemediationCapability>;
  createRemediationPullRequest(input: {
    actorUserId: string;
    organizationId: string;
    projectId: string;
    findingId: string;
    suggestionId: string;
    patchVersion: number;
    baseBranch?: string;
  }): Promise<{ pullRequest: PublicRemediationPullRequest; created: boolean }>;
  listPullRequests(input: {
    organizationId: string;
    projectId: string;
    findingId: string;
  }): Promise<PublicRemediationPullRequest[]>;
}

export function buildRemediationBranchName(
  findingId: string,
  patchVersion: number,
  suggestionId: string
): string {
  return `vibeshield/remediate-${findingId.slice(-6)}-v${patchVersion}-${suggestionId.slice(-6)}`;
}

function applySnippetReplacement(
  liveContent: string,
  originalSnippet: string,
  proposedSnippet: string,
  filePath: string
): string {
  if (!originalSnippet || originalSnippet.trim().length === 0) {
    throw new AiRemediationError(
      409,
      'STALE_BASE_CONTENT',
      `Original snippet for "${filePath}" is empty; cannot apply patch safely`
    );
  }
  const firstIdx = liveContent.indexOf(originalSnippet);
  if (firstIdx === -1) {
    throw new AiRemediationError(
      409,
      'STALE_BASE_CONTENT',
      `Expected code snippet was not found in live "${filePath}"; branch content may have changed`
    );
  }
  const secondIdx = liveContent.indexOf(originalSnippet, firstIdx + originalSnippet.length);
  if (secondIdx !== -1) {
    throw new AiRemediationError(
      409,
      'AMBIGUOUS_PATCH_TARGET',
      `Expected code snippet matched multiple locations in "${filePath}"; manual review required`
    );
  }
  return (
    liveContent.slice(0, firstIdx) +
    proposedSnippet +
    liveContent.slice(firstIdx + originalSnippet.length)
  );
}

export function createRemediationPrService(
  dependencies: RemediationPrServiceDependencies = {}
): RemediationPrService {
  const aiStore = dependencies.aiStore ?? mongooseAiRemediationStore;
  const prStore = dependencies.prStore ?? mongooseRemediationPrStore;
  const githubClient =
    dependencies.githubClient !== undefined
      ? dependencies.githubClient
      : dependencies.githubConfig
        ? createGitHubClient({ config: dependencies.githubConfig })
        : null;

  return {
    async getGitHubCapability(input) {
      if (
        !isValidObjectId(input.organizationId) ||
        !isValidObjectId(input.projectId) ||
        !isValidObjectId(input.findingId)
      ) {
        throw new AiRemediationError(400, 'VALIDATION_ERROR', 'Invalid resource identifier');
      }

      const finding = await aiStore.findAuthorizedFinding(
        input.organizationId,
        input.projectId,
        input.findingId
      );
      if (!finding) {
        throw new AiRemediationError(404, 'FINDING_NOT_FOUND', 'Vulnerability finding not found');
      }

      const conn = await prStore.findActiveConnection(input.organizationId, input.projectId);
      if (!conn) {
        return {
          connected: false,
          writeSupported: false,
          grantedPermissions: {},
          repositoryFullName: null,
          defaultBranch: null,
          installationRecordId: null,
          reason: 'No GitHub repository is connected to this project.',
        };
      }

      const inst = await prStore.findInstallationById(
        input.organizationId,
        conn.installationRecordId
      );
      if (!inst) {
        return {
          connected: false,
          writeSupported: false,
          grantedPermissions: {},
          repositoryFullName: conn.fullName,
          defaultBranch: conn.defaultBranch,
          installationRecordId: null,
          reason: 'Connected GitHub App installation was not found or is inactive.',
        };
      }

      let grantedPermissions = inst.grantedPermissions;
      if (githubClient) {
        try {
          const live = await githubClient.getAppInstallation(inst.githubInstallationId);
          grantedPermissions = live.grantedPermissions;
          await prStore.updateInstallationPermissions(
            input.organizationId,
            inst.id,
            grantedPermissions
          );
        } catch {
          // Fall back to stored permissions for capability read, while creation still re-verifies live.
        }
      }

      const isConnHealthy =
        conn.repositoryAccessState === RepositoryAccessStateValue.CONNECTED &&
        conn.installationAvailability === InstallationAvailabilityValue.ACTIVE &&
        inst.status === GitHubInstallationStatusValue.ACTIVE;

      const hasWrite = hasRemediationWritePermissions(grantedPermissions);
      const writeSupported = Boolean(githubClient) && isConnHealthy && hasWrite;

      let reason = 'GitHub App write permissions (contents: write, pull_requests: write) verified.';
      if (!githubClient) {
        reason = 'GitHub App integration is not configured on this server.';
      } else if (!isConnHealthy) {
        reason = `Repository connection (${conn.repositoryAccessState}) or installation (${inst.status}) is not active.`;
      } else if (!hasWrite) {
        reason =
          'GitHub App installation is currently read-only. An Organization Owner or Admin must grant contents: write and pull_requests: write permissions.';
      }

      return {
        connected: isConnHealthy,
        writeSupported,
        grantedPermissions,
        repositoryFullName: conn.fullName,
        defaultBranch: conn.defaultBranch,
        installationRecordId: inst.id,
        reason,
      };
    },

    async createRemediationPullRequest(input) {
      if (
        !isValidObjectId(input.organizationId) ||
        !isValidObjectId(input.projectId) ||
        !isValidObjectId(input.findingId) ||
        !isValidObjectId(input.suggestionId)
      ) {
        throw new AiRemediationError(400, 'VALIDATION_ERROR', 'Invalid resource identifier');
      }

      const finding = await aiStore.findAuthorizedFinding(
        input.organizationId,
        input.projectId,
        input.findingId
      );
      if (!finding) {
        throw new AiRemediationError(404, 'FINDING_NOT_FOUND', 'Vulnerability finding not found');
      }

      const suggestion = await aiStore.findSuggestionById(
        input.organizationId,
        input.projectId,
        input.findingId,
        input.suggestionId
      );
      if (!suggestion) {
        throw new AiRemediationError(
          404,
          'SUGGESTION_NOT_FOUND',
          'Remediation suggestion not found'
        );
      }

      if (suggestion.status !== 'APPROVED') {
        throw new AiRemediationError(
          409,
          'SUGGESTION_NOT_APPROVED',
          'Suggestion must be explicitly approved before creating a remediation branch or PR'
        );
      }

      if (
        suggestion.patchVersion !== input.patchVersion ||
        suggestion.approvedPatchVersion !== input.patchVersion
      ) {
        throw new AiRemediationError(
          409,
          'PATCH_VERSION_MISMATCH',
          'Supplied patchVersion does not match the approved patch version'
        );
      }

      const patchCheck = validateStructuredPatch(suggestion.structuredPatch);
      if (!patchCheck.valid || !suggestion.structuredPatch) {
        throw new AiRemediationError(
          422,
          'INVALID_PATCH_STRUCTURE',
          `Patch is not applicable: ${patchCheck.errors.join('; ')}`
        );
      }

      const idempotencyKey = `${suggestion.id}:v${input.patchVersion}`;
      const existingPr = await prStore.findPullRequestByIdempotencyKey(
        input.organizationId,
        idempotencyKey
      );
      if (existingPr && existingPr.status === 'PR_OPENED') {
        return { pullRequest: existingPr, created: false };
      }

      const conn = await prStore.findActiveConnection(input.organizationId, input.projectId);
      if (
        !conn ||
        conn.repositoryAccessState !== RepositoryAccessStateValue.CONNECTED ||
        conn.installationAvailability !== InstallationAvailabilityValue.ACTIVE
      ) {
        throw new AiRemediationError(
          409,
          'REPOSITORY_NOT_CONNECTED',
          'Project does not have an active connected GitHub repository'
        );
      }

      const inst = await prStore.findInstallationById(
        input.organizationId,
        conn.installationRecordId
      );
      if (!inst || inst.status !== GitHubInstallationStatusValue.ACTIVE) {
        throw new AiRemediationError(
          409,
          'GITHUB_INSTALLATION_UNAVAILABLE',
          'Connected GitHub App installation is not active'
        );
      }

      if (
        !githubClient ||
        !githubClient.createRepositoryRemediationToken ||
        !githubClient.getBranchHead ||
        !githubClient.getFileContentAtRef ||
        !githubClient.createBranchRef ||
        !githubClient.createRemediationCommit ||
        !githubClient.createPullRequest
      ) {
        throw new AiRemediationError(
          503,
          'GITHUB_INTEGRATION_NOT_CONFIGURED',
          'GitHub remediation client is not configured on this server'
        );
      }

      const baseBranch = (input.baseBranch ?? conn.defaultBranch).trim();
      if (!isValidGitRef(baseBranch)) {
        throw new AiRemediationError(400, 'VALIDATION_ERROR', 'Invalid target base branch');
      }

      const remediationBranch = buildRemediationBranchName(
        finding.id,
        input.patchVersion,
        suggestion.id
      );
      if (remediationBranch === baseBranch || remediationBranch === conn.defaultBranch) {
        throw new AiRemediationError(
          409,
          'DEFAULT_BRANCH_WRITE_FORBIDDEN',
          'Remediation branch must never match the target or default branch'
        );
      }

      // Live re-verification of installation permissions from GitHub (never trust stale UI/DB)
      const liveInstallation = await githubClient.getAppInstallation(inst.githubInstallationId);
      await prStore.updateInstallationPermissions(
        input.organizationId,
        inst.id,
        liveInstallation.grantedPermissions
      );
      if (
        liveInstallation.suspendedAt !== null ||
        !hasRemediationWritePermissions(liveInstallation.grantedPermissions)
      ) {
        await prStore.recordAuditEvent({
          organizationId: input.organizationId,
          projectId: input.projectId,
          findingId: input.findingId,
          actorUserId: input.actorUserId,
          action: 'REMEDIATION_PR_FAILED',
          metadata: {
            suggestionId: suggestion.id,
            patchVersion: input.patchVersion,
            reason: 'GITHUB_WRITE_PERMISSION_MISSING',
          },
        });
        throw new AiRemediationError(
          403,
          'GITHUB_WRITE_PERMISSION_MISSING',
          'GitHub installation lacks verified contents:write and pull_requests:write permissions'
        );
      }

      const remediationToken = await githubClient.createRepositoryRemediationToken({
        installationId: inst.githubInstallationId,
        githubRepositoryId: conn.githubRepositoryId,
      });

      let baseCommitSha: string | null = null;
      let commitSha: string | null = null;
      let currentStatus: RemediationPrStatus = 'FAILED';

      try {
        const branchHead = await githubClient.getBranchHead({
          token: remediationToken.token,
          owner: conn.ownerLogin,
          repo: conn.repoName,
          branch: baseBranch,
        });
        baseCommitSha = branchHead.commitSha;

        const updatedFiles: Array<{ filePath: string; newContentUtf8: string }> = [];
        for (const file of suggestion.structuredPatch.files) {
          const pathCheck = validateSafeRelativeRepoPath(file.filePath);
          if (!pathCheck.valid) {
            throw new AiRemediationError(422, 'INVALID_PATCH_STRUCTURE', pathCheck.reason!);
          }

          const liveFile = await githubClient.getFileContentAtRef({
            token: remediationToken.token,
            owner: conn.ownerLogin,
            repo: conn.repoName,
            filePath: file.filePath,
            ref: baseCommitSha,
          });

          const hashCheck = verifyExpectedBaseContentHash(
            liveFile.contentUtf8,
            file.expectedBaseSha256
          );
          if (!hashCheck.matches) {
            await prStore.recordAuditEvent({
              organizationId: input.organizationId,
              projectId: input.projectId,
              findingId: input.findingId,
              actorUserId: input.actorUserId,
              action: 'STALE_CONTENT_REJECTED',
              metadata: {
                suggestionId: suggestion.id,
                patchVersion: input.patchVersion,
                filePath: file.filePath,
              },
            });
            throw new AiRemediationError(
              409,
              'STALE_BASE_CONTENT',
              `Live file "${file.filePath}" on "${baseBranch}" does not match expected base SHA-256`
            );
          }

          const newContentUtf8 = applySnippetReplacement(
            liveFile.contentUtf8,
            file.originalSnippet,
            file.proposedSnippet,
            file.filePath
          );
          updatedFiles.push({ filePath: file.filePath, newContentUtf8 });
        }

        await githubClient.createBranchRef({
          token: remediationToken.token,
          owner: conn.ownerLogin,
          repo: conn.repoName,
          newBranch: remediationBranch,
          baseCommitSha,
        });
        currentStatus = 'BRANCH_CREATED';

        await prStore.recordAuditEvent({
          organizationId: input.organizationId,
          projectId: input.projectId,
          findingId: input.findingId,
          actorUserId: input.actorUserId,
          action: 'REMEDIATION_BRANCH_CREATED',
          metadata: {
            suggestionId: suggestion.id,
            patchVersion: input.patchVersion,
            baseBranch,
            remediationBranch,
            baseCommitSha,
          },
        });

        commitSha = await githubClient.createRemediationCommit({
          token: remediationToken.token,
          owner: conn.ownerLogin,
          repo: conn.repoName,
          branch: remediationBranch,
          baseCommitSha,
          files: updatedFiles,
          message: `fix(security): ${suggestion.title} (finding ${finding.id}, patch v${input.patchVersion})`,
        });
        currentStatus = 'COMMIT_CREATED';

        await prStore.recordAuditEvent({
          organizationId: input.organizationId,
          projectId: input.projectId,
          findingId: input.findingId,
          actorUserId: input.actorUserId,
          action: 'REMEDIATION_COMMIT_CREATED',
          metadata: {
            suggestionId: suggestion.id,
            patchVersion: input.patchVersion,
            remediationBranch,
            commitSha,
          },
        });

        const prBody = [
          `## VibeShield AI Remediation Pull Request (Requires Human Review)`,
          ``,
          `> **Notice:** These changes were generated by VibeShield AI and approved by a team member for review. They have **not** been automatically verified by a security scan or merged.`,
          ``,
          `### Finding Summary`,
          `- **Finding ID:** \`${finding.id}\``,
          `- **Title:** ${finding.title}`,
          `- **Severity:** ${finding.severity}`,
          `- **Scanner / Rule:** ${finding.scanner.scannerName} (\`${finding.ruleId}\`)`,
          `- **Suggestion ID / Patch Version:** \`${suggestion.id}\` (v${input.patchVersion})`,
          ``,
          `### Remediation Explanation`,
          suggestion.explanation,
          ``,
          `### Changed Files`,
          ...updatedFiles.map((f) => `- \`${f.filePath}\``),
          ``,
          `### Confidence & Uncertainty`,
          `- **Confidence:** ${suggestion.confidence}`,
          `- **Notes:** ${suggestion.confidenceExplanation}`,
          ...(suggestion.missingEvidence.length > 0
            ? [`- **Missing Evidence:** ${suggestion.missingEvidence.join('; ')}`]
            : []),
          ``,
          `### Evidence References`,
          ...(suggestion.evidenceReferences.length > 0
            ? suggestion.evidenceReferences.map((r) => `- ${r}`)
            : ['- None recorded']),
          ``,
          `### Validation`,
          `- **Performed:** Path safety validation, patch size/structure checks, and exact base-content SHA-256 verification.`,
          `- **Not Performed:** Automated build, unit tests, and post-fix security scan (run a new scan after merging).`,
        ].join('\n');

        const createdPr = await githubClient.createPullRequest({
          token: remediationToken.token,
          owner: conn.ownerLogin,
          repo: conn.repoName,
          title: `[VibeShield] ${suggestion.title}`,
          body: prBody,
          headBranch: remediationBranch,
          baseBranch,
        });

        const savedPr = await prStore.upsertPullRequestRecord({
          organizationId: input.organizationId,
          projectId: input.projectId,
          findingId: input.findingId,
          suggestionId: suggestion.id,
          approvedPatchVersion: input.patchVersion,
          repositoryConnectionId: conn.id,
          githubInstallationId: inst.githubInstallationId,
          githubRepositoryId: conn.githubRepositoryId,
          repositoryFullName: conn.fullName,
          baseBranch,
          remediationBranch,
          baseCommitSha,
          commitSha,
          pullRequestNumber: createdPr.number,
          pullRequestUrl: createdPr.htmlUrl,
          pullRequestState: createdPr.state,
          status: 'PR_OPENED',
          failureCode: null,
          failureMessage: null,
          idempotencyKey,
          initiatedByUserId: input.actorUserId,
        });

        void emitOrganizationSecurityNotifications({
          organizationId: input.organizationId,
          eventType: 'REMEDIATION_PR_CREATED',
          category: 'REMEDIATION',
          severity: Severity.INFO,
          priority: 'MEDIUM',
          title: 'Remediation pull request created',
          message: `Pull request #${createdPr.number} opened for ${conn.fullName}.`,
          deduplicationKey: `pr:${savedPr.id}:created`,
          projectId: input.projectId,
          resourceType: 'FINDING',
          resourceId: input.findingId,
          targetHref: `/findings`,
        });

        await prStore.recordAuditEvent({
          organizationId: input.organizationId,
          projectId: input.projectId,
          findingId: input.findingId,
          actorUserId: input.actorUserId,
          action: 'REMEDIATION_PR_CREATED',
          metadata: {
            suggestionId: suggestion.id,
            patchVersion: input.patchVersion,
            remediationBranch,
            commitSha,
            pullRequestNumber: createdPr.number,
          },
        });

        return { pullRequest: savedPr, created: true };
      } catch (err) {
        const failureCode =
          err instanceof AiRemediationError
            ? err.code
            : err instanceof Error && 'code' in err
              ? String((err as { code: unknown }).code)
              : 'REMEDIATION_PR_FAILED';
        const rawFailureMessage =
          err instanceof Error ? err.message : 'Remediation PR creation failed';
        const failureMessage = redactGitHubSecrets(rawFailureMessage);

        if (currentStatus === 'BRANCH_CREATED' || currentStatus === 'COMMIT_CREATED') {
          await prStore.upsertPullRequestRecord({
            organizationId: input.organizationId,
            projectId: input.projectId,
            findingId: input.findingId,
            suggestionId: suggestion.id,
            approvedPatchVersion: input.patchVersion,
            repositoryConnectionId: conn.id,
            githubInstallationId: inst.githubInstallationId,
            githubRepositoryId: conn.githubRepositoryId,
            repositoryFullName: conn.fullName,
            baseBranch,
            remediationBranch,
            baseCommitSha,
            commitSha,
            pullRequestNumber: null,
            pullRequestUrl: null,
            pullRequestState: null,
            status: 'FAILED',
            failureCode,
            failureMessage,
            idempotencyKey,
            initiatedByUserId: input.actorUserId,
          });
        }

        await prStore.recordAuditEvent({
          organizationId: input.organizationId,
          projectId: input.projectId,
          findingId: input.findingId,
          actorUserId: input.actorUserId,
          action: 'REMEDIATION_PR_FAILED',
          metadata: {
            suggestionId: suggestion.id,
            patchVersion: input.patchVersion,
            failureCode,
          },
        });

        void emitOrganizationSecurityNotifications({
          organizationId: input.organizationId,
          eventType: 'REMEDIATION_PR_FAILED',
          category: 'REMEDIATION',
          severity: Severity.HIGH,
          priority: 'HIGH',
          title: 'Remediation pull request failed',
          message: `Failed to open remediation PR (${failureCode}): ${failureMessage}`,
          deduplicationKey: `pr_fail:${suggestion.id}:${Math.floor(Date.now() / 60_000)}`,
          projectId: input.projectId,
          resourceType: 'FINDING',
          resourceId: input.findingId,
          targetHref: `/findings`,
        });

        throw err;
      } finally {
        await githubClient
          .revokeInstallationAccessToken(remediationToken.token)
          .catch(() => undefined);
      }
    },

    async listPullRequests(input) {
      if (
        !isValidObjectId(input.organizationId) ||
        !isValidObjectId(input.projectId) ||
        !isValidObjectId(input.findingId)
      ) {
        throw new AiRemediationError(400, 'VALIDATION_ERROR', 'Invalid resource identifier');
      }

      const finding = await aiStore.findAuthorizedFinding(
        input.organizationId,
        input.projectId,
        input.findingId
      );
      if (!finding) {
        throw new AiRemediationError(404, 'FINDING_NOT_FOUND', 'Vulnerability finding not found');
      }

      return await prStore.listPullRequests(input.organizationId, input.projectId, input.findingId);
    },
  };
}
