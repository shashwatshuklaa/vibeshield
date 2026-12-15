import { createHash, randomBytes } from 'node:crypto';
import {
  acquireOrganizationMutationLock,
  CiIntegrationTokenModel,
  CiScanMetadataModel,
  createQueuedScanWithOutbox,
  findScanByIdInOrganization,
  getEffectiveConnectionStatus,
  GitHubInstallationModel,
  GitHubInstallationStatusValue,
  isValidObjectId,
  OrganizationSecurityPolicyModel,
  PolicyAuditLogModel,
  ProjectModel,
  ProjectPolicyOverrideModel,
  ProjectRepositoryConnectionModel,
  resolveEffectiveSecurityPolicy,
  runInTransaction,
  ScanModel,
  toOrganizationSecurityPolicyView,
  toProjectPolicyOverrideView,
  toPublicCiScanMetadataView,
  toPublicCiTokenView,
} from '@vibeshield/database';
import {
  isTerminalScanLifecycleStatus,
  type CiScanStatusResponse,
  type PublicCiScanMetadataView,
  type PublicCiTokenView,
  type SecurityGateResult,
} from '@vibeshield/types';
import type { GitHubRuntimeConfig } from '../../config/env.js';
import { OrganizationError } from '../organizations/organization.types.js';
import {
  buildScanPolicySnapshot,
  evaluatePreQueuePolicy,
} from '../policies/policy-evaluation.service.js';
import type { CreateCiTokenInput, TriggerCiScanInput } from './ci.schemas.js';
import { CiError } from './ci.types.js';
import { postIdempotentPrFeedback } from './github-pr-feedback.service.js';
import { evaluateSecurityGateForScan } from './security-gate.service.js';

export function hashCiToken(rawToken: string): string {
  return createHash('sha256').update(rawToken).digest('hex');
}

export interface AuthenticatedCiContext {
  tokenId: string;
  organizationId: string;
  projectId: string;
}

export interface CiService {
  createCiToken(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    input: CreateCiTokenInput
  ): Promise<{ token: PublicCiTokenView; oneTimeToken: string }>;
  listCiTokens(organizationId: string, projectId: string): Promise<PublicCiTokenView[]>;
  revokeCiToken(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    tokenId: string
  ): Promise<PublicCiTokenView>;
  authenticateCiToken(rawToken: string): Promise<AuthenticatedCiContext | null>;
  triggerCiScan(
    actorIdOrNull: string | null,
    organizationId: string,
    projectId: string,
    input: TriggerCiScanInput
  ): Promise<{ created: boolean; scan: CiScanStatusResponse }>;
  getCiScanStatus(
    organizationId: string,
    projectId: string,
    scanId: string
  ): Promise<CiScanStatusResponse>;
  evaluateAndRecordCiGate(
    actorIdOrNull: string | null,
    organizationId: string,
    projectId: string,
    scanId: string
  ): Promise<SecurityGateResult>;
  listProjectCiScans(
    organizationId: string,
    projectId: string
  ): Promise<PublicCiScanMetadataView[]>;
  getPrSecurityStatus(
    organizationId: string,
    projectId: string,
    prNumber: number
  ): Promise<{
    pullRequestNumber: number;
    latestScan: CiScanStatusResponse | null;
    metadata: PublicCiScanMetadataView | null;
  }>;
}

function assertValidOrgAndProject(organizationId: string, projectId: string): void {
  if (!isValidObjectId(organizationId)) {
    throw new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found');
  }
  if (!isValidObjectId(projectId)) {
    throw new CiError(400, 'VALIDATION_ERROR', 'Invalid project identifier');
  }
}

export function createCiService(
  deps: { now?: () => Date; githubConfig?: GitHubRuntimeConfig | null } = {}
): CiService {
  const getNow = deps.now ?? (() => new Date());

  return {
    async createCiToken(
      actorUserId: string,
      organizationId: string,
      projectId: string,
      input: CreateCiTokenInput
    ): Promise<{ token: PublicCiTokenView; oneTimeToken: string }> {
      assertValidOrgAndProject(organizationId, projectId);
      if (!isValidObjectId(actorUserId)) {
        throw new CiError(401, 'UNAUTHORIZED', 'Invalid actor identifier');
      }

      const project = await ProjectModel.findOne({ _id: projectId, organizationId }).lean();
      if (!project) {
        throw new CiError(404, 'PROJECT_NOT_FOUND', 'Project not found');
      }

      const rawToken = `vs_ci_${randomBytes(24).toString('hex')}`;
      const tokenHash = hashCiToken(rawToken);
      const tokenPrefix = `${rawToken.slice(0, 12)}...`;
      const now = getNow();
      const expiresAt = input.expiresInDays
        ? new Date(now.getTime() + input.expiresInDays * 86_400_000)
        : null;

      const created = await CiIntegrationTokenModel.create({
        organizationId,
        projectId,
        name: input.name,
        tokenHash,
        tokenPrefix,
        enabled: true,
        expiresAt,
        createdByUserId: actorUserId,
      });

      await PolicyAuditLogModel.create({
        organizationId,
        projectId,
        actorUserId,
        action: 'CI_TOKEN_CREATED',
        previousVersion: null,
        newVersion: null,
        metadata: { tokenId: created._id.toString(), name: input.name },
        createdAt: now,
      }).catch(() => undefined);

      return { token: toPublicCiTokenView(created), oneTimeToken: rawToken };
    },

    async listCiTokens(organizationId: string, projectId: string): Promise<PublicCiTokenView[]> {
      assertValidOrgAndProject(organizationId, projectId);
      const docs = await CiIntegrationTokenModel.find({ organizationId, projectId })
        .select('-tokenHash')
        .sort({ createdAt: -1 })
        .limit(200)
        .lean();
      return docs.map(toPublicCiTokenView);
    },

    async revokeCiToken(
      actorUserId: string,
      organizationId: string,
      projectId: string,
      tokenId: string
    ): Promise<PublicCiTokenView> {
      assertValidOrgAndProject(organizationId, projectId);
      if (!isValidObjectId(tokenId)) {
        throw new CiError(400, 'VALIDATION_ERROR', 'Invalid token identifier');
      }
      const now = getNow();
      const updated = await CiIntegrationTokenModel.findOneAndUpdate(
        { _id: tokenId, organizationId, projectId },
        { $set: { enabled: false, revokedAt: now } },
        { returnDocument: 'after' }
      ).lean();

      if (!updated) {
        throw new CiError(404, 'CI_TOKEN_NOT_FOUND', 'CI token not found');
      }

      await PolicyAuditLogModel.create({
        organizationId,
        projectId,
        actorUserId,
        action: 'CI_TOKEN_REVOKED',
        previousVersion: null,
        newVersion: null,
        metadata: { tokenId },
        createdAt: now,
      }).catch(() => undefined);

      return toPublicCiTokenView(updated);
    },

    async authenticateCiToken(rawToken: string): Promise<AuthenticatedCiContext | null> {
      if (typeof rawToken !== 'string' || !rawToken.startsWith('vs_ci_')) {
        return null;
      }
      const tokenHash = hashCiToken(rawToken.trim());
      const now = getNow();
      const doc = await CiIntegrationTokenModel.findOne({
        tokenHash,
        enabled: true,
        revokedAt: null,
        $or: [{ expiresAt: null }, { expiresAt: { $gt: now } }],
      }).lean();

      if (!doc) {
        return null;
      }

      await CiIntegrationTokenModel.updateOne(
        { _id: doc._id },
        { $set: { lastUsedAt: now } }
      ).catch(() => undefined);

      return {
        tokenId: doc._id.toString(),
        organizationId: doc.organizationId.toString(),
        projectId: doc.projectId.toString(),
      };
    },

    async triggerCiScan(
      actorIdOrNull: string | null,
      organizationId: string,
      projectId: string,
      input: TriggerCiScanInput
    ): Promise<{ created: boolean; scan: CiScanStatusResponse }> {
      assertValidOrgAndProject(organizationId, projectId);
      const now = getNow();
      const idempotencyKey = `ci_${input.provider.toLowerCase()}_${input.commitSha}_${input.branch.replace(/[^A-Za-z0-9._-]/g, '_')}_${input.pullRequestNumber ?? 'push'}`;

      // Deduplicate repeated CI triggers for the same commit/branch/PR
      const existingMeta = await CiScanMetadataModel.findOne({
        organizationId,
        projectId,
        idempotencyKey,
      }).lean();

      if (existingMeta) {
        const existingStatus = await this.getCiScanStatus(
          organizationId,
          projectId,
          existingMeta.scanId.toString()
        );
        return { created: false, scan: existingStatus };
      }

      const createdScan = await runInTransaction(async (session) => {
        const locked = await acquireOrganizationMutationLock(organizationId, session);
        if (!locked) {
          throw new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found');
        }

        const project = await ProjectModel.findOne({ _id: projectId, organizationId })
          .session(session)
          .lean();
        if (!project) {
          throw new CiError(404, 'PROJECT_NOT_FOUND', 'Project not found');
        }
        if (project.archivedAt !== null && project.archivedAt !== undefined) {
          throw new CiError(409, 'PROJECT_ARCHIVED', 'Project is archived');
        }

        const connection = await ProjectRepositoryConnectionModel.findOne({
          organizationId,
          projectId,
          isActive: true,
        })
          .session(session)
          .lean();
        if (!connection || getEffectiveConnectionStatus(connection) !== 'CONNECTED') {
          throw new CiError(
            409,
            'REPOSITORY_NOT_CONNECTED',
            'Project does not have an active GitHub repository connection'
          );
        }

        const inst = await GitHubInstallationModel.findOne({
          _id: connection.installationRecordId,
          organizationId,
        })
          .session(session)
          .lean();
        if (
          !inst ||
          inst.status !== GitHubInstallationStatusValue.ACTIVE ||
          inst.isActive !== true
        ) {
          throw new CiError(
            409,
            'INSTALLATION_UNAVAILABLE',
            'GitHub installation is suspended or revoked'
          );
        }

        const [orgPolicyDoc, projectOverrideDoc] = await Promise.all([
          OrganizationSecurityPolicyModel.findOne({ organizationId }).session(session).lean(),
          ProjectPolicyOverrideModel.findOne({ organizationId, projectId }).session(session).lean(),
        ]);
        const effectivePolicy = resolveEffectiveSecurityPolicy(
          toOrganizationSecurityPolicyView(organizationId, orgPolicyDoc),
          toProjectPolicyOverrideView(organizationId, projectId, projectOverrideDoc)
        );

        const oneHourAgo = new Date(now.getTime() - 60 * 60 * 1000);
        const [scansInLastHour, activeScanCount] = await Promise.all([
          ScanModel.countDocuments({
            organizationId,
            projectId,
            queuedAt: { $gte: oneHourAgo },
          }).session(session),
          ScanModel.countDocuments({
            organizationId,
            projectId,
            isActive: true,
          }).session(session),
        ]);

        const evaluation = evaluatePreQueuePolicy({
          policy: effectivePolicy,
          triggerSource: 'webhook',
          requestedRef: input.branch,
          defaultBranch: connection.defaultBranch ?? null,
          scansInLastHour,
          activeScanCount,
          now,
        });

        if (!evaluation.allowedToQueue) {
          throw new CiError(
            422,
            'POLICY_VIOLATION',
            evaluation.violations[0]?.message ?? 'CI scan rejected by security policy',
            { evaluation }
          );
        }

        const policySnapshot = buildScanPolicySnapshot(effectivePolicy, evaluation);

        const { scan } = await createQueuedScanWithOutbox(
          {
            organizationId,
            projectId,
            repositoryConnectionId: connection._id.toString(),
            githubInstallationId: connection.githubInstallationId,
            githubRepositoryId: connection.githubRepositoryId,
            requestedRef: input.branch,
            requestedCommitHash: input.commitSha,
            triggerSource: 'webhook',
            createdByUserId: actorIdOrNull,
            idempotencyKey: idempotencyKey.slice(0, 128),
            correlationId: input.workflowRunId ? `ci_${input.workflowRunId.slice(0, 100)}` : null,
            policySnapshot,
            now,
          },
          session
        );

        await CiScanMetadataModel.create(
          [
            {
              organizationId,
              projectId,
              scanId: scan.id,
              provider: input.provider,
              commitSha: input.commitSha,
              branch: input.branch,
              pullRequestNumber: input.pullRequestNumber ?? null,
              workflowRunId: input.workflowRunId ?? null,
              idempotencyKey,
              prFeedbackStatus: input.pullRequestNumber ? 'PENDING' : 'SKIPPED_NO_PR',
            },
          ],
          { session }
        );

        return scan;
      });

      await PolicyAuditLogModel.create({
        organizationId,
        projectId,
        actorUserId: actorIdOrNull,
        action: 'CI_SCAN_TRIGGERED',
        previousVersion: null,
        newVersion: null,
        metadata: {
          scanId: createdScan.id,
          commitSha: input.commitSha,
          branch: input.branch,
          pullRequestNumber: input.pullRequestNumber ?? null,
        },
        createdAt: now,
      }).catch(() => undefined);

      const gate = evaluateSecurityGateForScan(createdScan, now);
      return {
        created: true,
        scan: {
          scanId: createdScan.id,
          organizationId,
          projectId,
          status: createdScan.status,
          isTerminal: isTerminalScanLifecycleStatus(createdScan.status),
          requestedRef: createdScan.requestedRef,
          commitSha: input.commitSha,
          resolvedCommitSha: createdScan.resolvedCommitSha,
          pullRequestNumber: input.pullRequestNumber ?? null,
          failureCode: createdScan.failureCode,
          failureMessage: createdScan.failureMessage,
          gate,
        },
      };
    },

    async getCiScanStatus(
      organizationId: string,
      projectId: string,
      scanId: string
    ): Promise<CiScanStatusResponse> {
      assertValidOrgAndProject(organizationId, projectId);
      if (!isValidObjectId(scanId)) {
        throw new CiError(400, 'VALIDATION_ERROR', 'Invalid scan identifier');
      }

      const [scan, meta] = await Promise.all([
        findScanByIdInOrganization({ organizationId, projectId, scanId }),
        CiScanMetadataModel.findOne({ organizationId, projectId, scanId }).lean(),
      ]);

      if (!scan) {
        throw new CiError(404, 'SCAN_NOT_FOUND', 'Scan not found');
      }

      const gate = evaluateSecurityGateForScan(scan, getNow());
      return {
        scanId: scan.id,
        organizationId,
        projectId,
        status: scan.status,
        isTerminal: isTerminalScanLifecycleStatus(scan.status),
        requestedRef: scan.requestedRef,
        commitSha: meta?.commitSha ?? scan.requestedCommitHash ?? scan.resolvedCommitSha ?? '',
        resolvedCommitSha: scan.resolvedCommitSha,
        pullRequestNumber: meta?.pullRequestNumber ?? null,
        failureCode: scan.failureCode,
        failureMessage: scan.failureMessage,
        gate,
      };
    },

    async evaluateAndRecordCiGate(
      actorIdOrNull: string | null,
      organizationId: string,
      projectId: string,
      scanId: string
    ): Promise<SecurityGateResult> {
      assertValidOrgAndProject(organizationId, projectId);
      if (!isValidObjectId(scanId)) {
        throw new CiError(400, 'VALIDATION_ERROR', 'Invalid scan identifier');
      }

      const now = getNow();
      const [scan, meta] = await Promise.all([
        findScanByIdInOrganization({ organizationId, projectId, scanId }),
        CiScanMetadataModel.findOne({ organizationId, projectId, scanId }).lean(),
      ]);
      if (!scan) {
        throw new CiError(404, 'SCAN_NOT_FOUND', 'Scan not found');
      }

      const gate = evaluateSecurityGateForScan(scan, now);
      const isTerminal = isTerminalScanLifecycleStatus(scan.status);
      const commitSha = meta?.commitSha ?? scan.requestedCommitHash ?? scan.resolvedCommitSha ?? '';

      if (meta) {
        let feedbackUpdate: Record<string, unknown> = { gateResult: gate };
        if (isTerminal && meta.prFeedbackStatus === 'PENDING') {
          const fb = await postIdempotentPrFeedback(
            {
              organizationId,
              projectId,
              scanId,
              commitSha,
              branch: scan.requestedRef,
              pullRequestNumber: meta.pullRequestNumber,
              gate,
            },
            { githubConfig: deps.githubConfig }
          );
          feedbackUpdate = {
            ...feedbackUpdate,
            prFeedbackStatus: fb.status,
            githubCheckRunId: fb.githubCheckRunId,
            githubCommentId: fb.githubCommentId,
          };
        }
        await CiScanMetadataModel.updateOne({ _id: meta._id }, { $set: feedbackUpdate }).catch(
          () => undefined
        );
      }

      await PolicyAuditLogModel.create({
        organizationId,
        projectId,
        actorUserId: actorIdOrNull,
        action: 'CI_GATE_EVALUATED',
        previousVersion: null,
        newVersion: null,
        metadata: {
          scanId,
          outcome: gate.outcome,
          reasonCodes: gate.reasonCodes,
        },
        createdAt: now,
      }).catch(() => undefined);

      return gate;
    },

    async listProjectCiScans(
      organizationId: string,
      projectId: string
    ): Promise<PublicCiScanMetadataView[]> {
      assertValidOrgAndProject(organizationId, projectId);
      const docs = await CiScanMetadataModel.find({ organizationId, projectId })
        .sort({ createdAt: -1 })
        .limit(25)
        .lean();
      return docs.map(toPublicCiScanMetadataView);
    },

    async getPrSecurityStatus(
      organizationId: string,
      projectId: string,
      prNumber: number
    ): Promise<{
      pullRequestNumber: number;
      latestScan: CiScanStatusResponse | null;
      metadata: PublicCiScanMetadataView | null;
    }> {
      assertValidOrgAndProject(organizationId, projectId);
      const doc = await CiScanMetadataModel.findOne({
        organizationId,
        projectId,
        pullRequestNumber: prNumber,
      })
        .sort({ createdAt: -1 })
        .lean();

      if (!doc) {
        return { pullRequestNumber: prNumber, latestScan: null, metadata: null };
      }

      const latestScan = await this.getCiScanStatus(
        organizationId,
        projectId,
        doc.scanId.toString()
      );
      return {
        pullRequestNumber: prNumber,
        latestScan,
        metadata: toPublicCiScanMetadataView(doc),
      };
    },
  };
}
