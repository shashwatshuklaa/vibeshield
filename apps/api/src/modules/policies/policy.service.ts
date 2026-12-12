import {
  acquireOrganizationMutationLock,
  isValidObjectId,
  OrganizationSecurityPolicyModel,
  PolicyAuditLogModel,
  ProjectModel,
  ProjectPolicyOverrideModel,
  ProjectRepositoryConnectionModel,
  ProjectScanScheduleModel,
  resolveEffectiveSecurityPolicy,
  runInTransaction,
  ScanModel,
  toOrganizationSecurityPolicyView,
  toPolicyAuditLogView,
  toProjectPolicyOverrideView,
  toProjectScanScheduleView,
} from '@vibeshield/database';
import {
  POLICY_SCANNER_NAMES,
  type EffectiveSecurityPolicy,
  type OrganizationSecurityPolicyView,
  type PolicyAuditLogView,
  type PolicyEvaluationResult,
  type ProjectPolicyOverrideView,
  type ProjectScanScheduleView,
  type ScanTriggerSource,
} from '@vibeshield/types';
import { OrganizationError } from '../organizations/organization.types.js';
import { computeNextScheduledRunAt, evaluatePreQueuePolicy } from './policy-evaluation.service.js';
import type {
  EvaluatePolicyInput,
  UpdateOrganizationPolicyInput,
  UpdateProjectPolicyOverrideInput,
  UpdateProjectScheduleInput,
} from './policy.schemas.js';
import { PolicyError } from './policy.types.js';

export interface ProjectEffectivePolicyBundle {
  organizationPolicy: OrganizationSecurityPolicyView;
  projectOverride: ProjectPolicyOverrideView;
  effectivePolicy: EffectiveSecurityPolicy;
}

export interface PolicyService {
  getOrganizationPolicy(organizationId: string): Promise<OrganizationSecurityPolicyView>;
  updateOrganizationPolicy(
    actorUserId: string,
    organizationId: string,
    input: UpdateOrganizationPolicyInput
  ): Promise<OrganizationSecurityPolicyView>;
  getProjectEffectivePolicy(
    organizationId: string,
    projectId: string
  ): Promise<ProjectEffectivePolicyBundle>;
  updateProjectPolicyOverride(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    input: UpdateProjectPolicyOverrideInput
  ): Promise<ProjectEffectivePolicyBundle>;
  evaluatePolicy(
    organizationId: string,
    input: EvaluatePolicyInput
  ): Promise<PolicyEvaluationResult>;
  getProjectSchedule(organizationId: string, projectId: string): Promise<ProjectScanScheduleView>;
  updateProjectSchedule(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    input: UpdateProjectScheduleInput
  ): Promise<ProjectScanScheduleView>;
  listPolicyAuditLogs(organizationId: string, projectId?: string): Promise<PolicyAuditLogView[]>;
}

function assertValidOrgId(organizationId: string): void {
  if (!isValidObjectId(organizationId)) {
    throw new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found');
  }
}

function assertValidProjectId(projectId: string): void {
  if (!isValidObjectId(projectId)) {
    throw new PolicyError(400, 'VALIDATION_ERROR', 'Invalid project identifier');
  }
}

async function assertProjectInOrg(organizationId: string, projectId: string): Promise<void> {
  assertValidOrgId(organizationId);
  assertValidProjectId(projectId);
  const project = await ProjectModel.findOne({ _id: projectId, organizationId }).lean();
  if (!project) {
    throw new PolicyError(404, 'PROJECT_NOT_FOUND', 'Project not found');
  }
}

export function createPolicyService(deps: { now?: () => Date } = {}): PolicyService {
  const getNow = deps.now ?? (() => new Date());

  return {
    async getOrganizationPolicy(organizationId: string): Promise<OrganizationSecurityPolicyView> {
      assertValidOrgId(organizationId);
      const doc = await OrganizationSecurityPolicyModel.findOne({ organizationId }).lean();
      return toOrganizationSecurityPolicyView(organizationId, doc);
    },

    async updateOrganizationPolicy(
      actorUserId: string,
      organizationId: string,
      input: UpdateOrganizationPolicyInput
    ): Promise<OrganizationSecurityPolicyView> {
      assertValidOrgId(organizationId);
      if (!isValidObjectId(actorUserId)) {
        throw new PolicyError(401, 'UNAUTHORIZED', 'Invalid actor identifier');
      }

      return await runInTransaction(async (session) => {
        const locked = await acquireOrganizationMutationLock(organizationId, session);
        if (!locked) {
          throw new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found');
        }

        const existing = await OrganizationSecurityPolicyModel.findOne({ organizationId })
          .session(session)
          .lean();

        const previousVersion = existing ? existing.version : null;
        const nextVersion = existing ? existing.version + 1 : 1;

        const updated = await OrganizationSecurityPolicyModel.findOneAndUpdate(
          { organizationId },
          {
            $set: {
              version: nextVersion,
              scanners: input.scanners,
              severity: input.severity,
              scan: input.scan,
              enforcementMode: input.enforcementMode,
              mandatoryRestrictions: input.mandatoryRestrictions,
              updatedByUserId: actorUserId,
            },
          },
          { upsert: true, returnDocument: 'after', session }
        ).lean();

        await PolicyAuditLogModel.create(
          [
            {
              organizationId,
              projectId: null,
              actorUserId,
              action: existing ? 'ORG_POLICY_UPDATED' : 'ORG_POLICY_CREATED',
              previousVersion,
              newVersion: nextVersion,
              metadata: {
                enforcementMode: input.enforcementMode,
                blockingSeverity: input.severity.blockingSeverity,
                defaultBranchOnly: input.scan.defaultBranchOnly,
                mandatoryRestrictions: input.mandatoryRestrictions,
              },
              createdAt: getNow(),
            },
          ],
          { session }
        );

        return toOrganizationSecurityPolicyView(organizationId, updated);
      });
    },

    async getProjectEffectivePolicy(
      organizationId: string,
      projectId: string
    ): Promise<ProjectEffectivePolicyBundle> {
      await assertProjectInOrg(organizationId, projectId);
      const [orgDoc, overrideDoc] = await Promise.all([
        OrganizationSecurityPolicyModel.findOne({ organizationId }).lean(),
        ProjectPolicyOverrideModel.findOne({ organizationId, projectId }).lean(),
      ]);
      const organizationPolicy = toOrganizationSecurityPolicyView(organizationId, orgDoc);
      const projectOverride = toProjectPolicyOverrideView(organizationId, projectId, overrideDoc);
      const effectivePolicy = resolveEffectiveSecurityPolicy(organizationPolicy, projectOverride);
      return { organizationPolicy, projectOverride, effectivePolicy };
    },

    async updateProjectPolicyOverride(
      actorUserId: string,
      organizationId: string,
      projectId: string,
      input: UpdateProjectPolicyOverrideInput
    ): Promise<ProjectEffectivePolicyBundle> {
      await assertProjectInOrg(organizationId, projectId);
      if (!isValidObjectId(actorUserId)) {
        throw new PolicyError(401, 'UNAUTHORIZED', 'Invalid actor identifier');
      }

      return await runInTransaction(async (session) => {
        const locked = await acquireOrganizationMutationLock(organizationId, session);
        if (!locked) {
          throw new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found');
        }

        const orgDoc = await OrganizationSecurityPolicyModel.findOne({ organizationId })
          .session(session)
          .lean();
        const orgPolicy = toOrganizationSecurityPolicyView(organizationId, orgDoc);

        // Enforce mandatory organization restrictions — reject forbidden overrides explicitly
        if (input.scanners?.enabled) {
          for (const scanner of POLICY_SCANNER_NAMES) {
            const val = input.scanners.enabled[scanner];
            if (typeof val !== 'boolean') continue;
            if (val && !orgPolicy.scanners.enabled[scanner]) {
              throw new PolicyError(
                422,
                'POLICY_OVERRIDE_FORBIDDEN',
                `Cannot enable scanner "${scanner}" because it is disabled at the organization level`
              );
            }
            if (
              !val &&
              (orgPolicy.mandatoryRestrictions.lockScanners || orgPolicy.scanners.required[scanner])
            ) {
              throw new PolicyError(
                422,
                'POLICY_OVERRIDE_FORBIDDEN',
                `Cannot disable required or locked scanner "${scanner}"`
              );
            }
          }
        }

        if (
          input.scan?.defaultBranchOnly === false &&
          (orgPolicy.mandatoryRestrictions.lockDefaultBranchOnly ||
            orgPolicy.scan.defaultBranchOnly)
        ) {
          throw new PolicyError(
            422,
            'POLICY_OVERRIDE_FORBIDDEN',
            'Cannot disable default-branch-only restriction mandated by organization policy'
          );
        }

        if (
          input.severity?.blockingSeverity !== undefined &&
          orgPolicy.mandatoryRestrictions.lockBlockingSeverity &&
          input.severity.blockingSeverity !== orgPolicy.severity.blockingSeverity
        ) {
          throw new PolicyError(
            422,
            'POLICY_OVERRIDE_FORBIDDEN',
            'Blocking severity is locked by organization mandatory restrictions'
          );
        }

        if (
          input.enforcementMode !== undefined &&
          orgPolicy.mandatoryRestrictions.lockEnforcementMode &&
          input.enforcementMode !== orgPolicy.enforcementMode
        ) {
          throw new PolicyError(
            422,
            'POLICY_OVERRIDE_FORBIDDEN',
            'Enforcement mode is locked by organization mandatory restrictions'
          );
        }

        if (
          input.scan?.maxScansPerHour !== undefined &&
          input.scan.maxScansPerHour !== null &&
          orgPolicy.scan.maxScansPerHour !== null &&
          input.scan.maxScansPerHour > orgPolicy.scan.maxScansPerHour
        ) {
          throw new PolicyError(
            422,
            'POLICY_OVERRIDE_FORBIDDEN',
            `Project maxScansPerHour (${input.scan.maxScansPerHour}) cannot exceed organization limit (${orgPolicy.scan.maxScansPerHour})`
          );
        }

        if (
          input.scan?.maxConcurrentScans !== undefined &&
          input.scan.maxConcurrentScans !== null &&
          orgPolicy.scan.maxConcurrentScans !== null &&
          input.scan.maxConcurrentScans > orgPolicy.scan.maxConcurrentScans
        ) {
          throw new PolicyError(
            422,
            'POLICY_OVERRIDE_FORBIDDEN',
            `Project maxConcurrentScans (${input.scan.maxConcurrentScans}) cannot exceed organization limit (${orgPolicy.scan.maxConcurrentScans})`
          );
        }

        const existingOverride = await ProjectPolicyOverrideModel.findOne({
          organizationId,
          projectId,
        })
          .session(session)
          .lean();

        const previousVersion = existingOverride ? existingOverride.version : null;
        const nextVersion = existingOverride ? existingOverride.version + 1 : 1;

        const updatedOverride = await ProjectPolicyOverrideModel.findOneAndUpdate(
          { organizationId, projectId },
          {
            $set: {
              version: nextVersion,
              scanners: input.scanners ?? {},
              severity: input.severity ?? {},
              scan: input.scan ?? {},
              ...(input.enforcementMode !== undefined
                ? { enforcementMode: input.enforcementMode }
                : {}),
              updatedByUserId: actorUserId,
            },
          },
          { upsert: true, returnDocument: 'after', session }
        ).lean();

        const projectOverride = toProjectPolicyOverrideView(
          organizationId,
          projectId,
          updatedOverride
        );
        const effectivePolicy = resolveEffectiveSecurityPolicy(orgPolicy, projectOverride);

        await PolicyAuditLogModel.create(
          [
            {
              organizationId,
              projectId,
              actorUserId,
              action: existingOverride
                ? 'PROJECT_POLICY_OVERRIDE_UPDATED'
                : 'PROJECT_POLICY_OVERRIDE_CREATED',
              previousVersion,
              newVersion: nextVersion,
              metadata: {
                overriddenFields: effectivePolicy.overriddenFields,
                enforcementMode: effectivePolicy.enforcementMode,
              },
              createdAt: getNow(),
            },
          ],
          { session }
        );

        return {
          organizationPolicy: orgPolicy,
          projectOverride,
          effectivePolicy,
        };
      });
    },

    async evaluatePolicy(
      organizationId: string,
      input: EvaluatePolicyInput
    ): Promise<PolicyEvaluationResult> {
      assertValidOrgId(organizationId);
      const now = getNow();
      const oneHourAgo = new Date(now.getTime() - 60 * 60 * 1000);

      let effectivePolicy: EffectiveSecurityPolicy;
      let defaultBranch: string | null = null;

      if (input.projectId) {
        const bundle = await this.getProjectEffectivePolicy(organizationId, input.projectId);
        effectivePolicy = bundle.effectivePolicy;
        const conn = await ProjectRepositoryConnectionModel.findOne({
          organizationId,
          projectId: input.projectId,
          isActive: true,
        }).lean();
        defaultBranch = conn?.defaultBranch ?? null;
      } else {
        const orgPolicy = await this.getOrganizationPolicy(organizationId);
        effectivePolicy = resolveEffectiveSecurityPolicy(orgPolicy, null);
      }

      const scopeFilter = input.projectId
        ? { organizationId, projectId: input.projectId }
        : { organizationId };

      const [scansInLastHour, activeScanCount] = await Promise.all([
        ScanModel.countDocuments({ ...scopeFilter, queuedAt: { $gte: oneHourAgo } }),
        ScanModel.countDocuments({ ...scopeFilter, isActive: true }),
      ]);

      return evaluatePreQueuePolicy({
        policy: effectivePolicy,
        triggerSource: input.triggerSource as ScanTriggerSource,
        requestedRef: input.requestedRef ?? defaultBranch ?? 'main',
        defaultBranch,
        scansInLastHour,
        activeScanCount,
        now,
      });
    },

    async getProjectSchedule(
      organizationId: string,
      projectId: string
    ): Promise<ProjectScanScheduleView> {
      await assertProjectInOrg(organizationId, projectId);
      const doc = await ProjectScanScheduleModel.findOne({ organizationId, projectId }).lean();
      if (!doc) {
        return {
          id: '',
          organizationId,
          projectId,
          enabled: false,
          frequency: 'DAILY',
          dayOfWeek: null,
          timeOfDay: '02:00',
          timezone: 'UTC',
          branch: null,
          nextRunAt: null,
          lastRunAt: null,
          lastScanId: null,
          lastRunStatus: 'IDLE',
          lastRunMessage: null,
          updatedByUserId: null,
          createdAt: null,
          updatedAt: null,
        };
      }
      return toProjectScanScheduleView(doc);
    },

    async updateProjectSchedule(
      actorUserId: string,
      organizationId: string,
      projectId: string,
      input: UpdateProjectScheduleInput
    ): Promise<ProjectScanScheduleView> {
      await assertProjectInOrg(organizationId, projectId);
      if (!isValidObjectId(actorUserId)) {
        throw new PolicyError(401, 'UNAUTHORIZED', 'Invalid actor identifier');
      }

      const now = getNow();

      return await runInTransaction(async (session) => {
        const locked = await acquireOrganizationMutationLock(organizationId, session);
        if (!locked) {
          throw new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found');
        }

        const orgDoc = await OrganizationSecurityPolicyModel.findOne({ organizationId })
          .session(session)
          .lean();
        const orgPolicy = toOrganizationSecurityPolicyView(organizationId, orgDoc);

        if (
          input.enabled &&
          orgPolicy.enforcementMode === 'ENFORCED' &&
          !orgPolicy.scan.allowedTriggerSources.includes('scheduled')
        ) {
          throw new PolicyError(
            422,
            'DISALLOWED_TRIGGER_SOURCE',
            'Scheduled scans are disallowed by the organization security policy'
          );
        }

        const nextRunAt = input.enabled
          ? computeNextScheduledRunAt({
              frequency: input.frequency,
              dayOfWeek: input.frequency === 'WEEKLY' ? input.dayOfWeek : null,
              timeOfDay: input.timeOfDay,
              timezone: input.timezone,
              fromDate: now,
            })
          : null;

        const existing = await ProjectScanScheduleModel.findOne({ organizationId, projectId })
          .session(session)
          .lean();

        const updated = await ProjectScanScheduleModel.findOneAndUpdate(
          { organizationId, projectId },
          {
            $set: {
              enabled: input.enabled,
              frequency: input.frequency,
              dayOfWeek: input.frequency === 'WEEKLY' ? input.dayOfWeek : null,
              timeOfDay: input.timeOfDay,
              timezone: input.timezone,
              branch: input.branch ?? null,
              nextRunAt,
              updatedByUserId: actorUserId,
            },
          },
          { upsert: true, returnDocument: 'after', session }
        );

        await PolicyAuditLogModel.create(
          [
            {
              organizationId,
              projectId,
              actorUserId,
              action: input.enabled
                ? existing
                  ? 'PROJECT_SCHEDULE_UPDATED'
                  : 'PROJECT_SCHEDULE_CREATED'
                : 'PROJECT_SCHEDULE_DISABLED',
              previousVersion: null,
              newVersion: null,
              metadata: {
                enabled: input.enabled,
                frequency: input.frequency,
                dayOfWeek: input.dayOfWeek,
                timeOfDay: input.timeOfDay,
                timezone: input.timezone,
                branch: input.branch ?? null,
              },
              createdAt: now,
            },
          ],
          { session }
        );

        return toProjectScanScheduleView(updated);
      });
    },

    async listPolicyAuditLogs(
      organizationId: string,
      projectId?: string
    ): Promise<PolicyAuditLogView[]> {
      assertValidOrgId(organizationId);
      const filter: Record<string, unknown> = { organizationId };
      if (projectId) {
        assertValidProjectId(projectId);
        filter.projectId = projectId;
      }
      const docs = await PolicyAuditLogModel.find(filter)
        .sort({ createdAt: -1, _id: -1 })
        .limit(50)
        .lean();
      return docs.map(toPolicyAuditLogView);
    },
  };
}
