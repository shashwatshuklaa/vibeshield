import {
  acquireOrganizationMutationLock,
  findFindingByIdInOrganization,
  isValidObjectId,
  listFindingsPagedByProjectInOrganization,
  listScanOccurrencesPagedInOrganization,
  OrganizationMembershipModel,
  ProjectModel,
  runInTransaction,
  updateFindingStatusInOrganization,
  type PublicVulnerabilityFindingRecord,
} from '@vibeshield/database';
import {
  hasOrganizationPermission,
  OrganizationPermission,
  type OrganizationPermissionType,
} from '../organizations/organization.permissions.js';
import { OrganizationError } from '../organizations/organization.types.js';
import {
  FindingError,
  type ListFindingsQuery,
  type ListScanOccurrencesQuery,
  type PaginatedFindingsResult,
  type PaginatedOccurrencesResult,
  type UpdateFindingStatusInput,
} from './finding.types.js';

type TransactionSession = Parameters<Parameters<typeof runInTransaction>[0]>[0];

function assertValidObjectId(value: string, field: string, message: string): void {
  if (!isValidObjectId(value)) {
    throw new FindingError(400, 'VALIDATION_ERROR', message, [{ field, message }]);
  }
}

async function assertActorPermissionInOrganizationTx(
  actorUserId: string,
  organizationId: string,
  permission: OrganizationPermissionType,
  session: TransactionSession
): Promise<void> {
  const locked = await acquireOrganizationMutationLock(organizationId, session);
  if (!locked) {
    throw new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found');
  }

  const membership = await OrganizationMembershipModel.findOne({
    organizationId,
    userId: actorUserId,
    status: 'ACTIVE',
  })
    .session(session)
    .lean();

  if (!membership) {
    throw new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found');
  }

  if (!hasOrganizationPermission(membership.role, permission)) {
    throw new OrganizationError(
      403,
      'FORBIDDEN',
      'You do not have permission to perform this action in this organization'
    );
  }
}

async function assertProjectInOrganization(
  organizationId: string,
  projectId: string,
  session?: TransactionSession
): Promise<void> {
  const query = ProjectModel.findOne({ _id: projectId, organizationId }).select('_id').lean();
  const project = session ? await query.session(session) : await query;
  if (!project) {
    throw new FindingError(404, 'PROJECT_NOT_FOUND', 'Project not found');
  }
}

export interface FindingService {
  listProjectFindings(
    organizationId: string,
    projectId: string,
    query: ListFindingsQuery
  ): Promise<PaginatedFindingsResult>;
  getFindingById(
    organizationId: string,
    projectId: string,
    findingId: string
  ): Promise<PublicVulnerabilityFindingRecord>;
  updateFindingStatus(
    actorUserId: string,
    organizationId: string,
    projectId: string,
    findingId: string,
    input: UpdateFindingStatusInput
  ): Promise<PublicVulnerabilityFindingRecord>;
  listScanOccurrences(
    organizationId: string,
    projectId: string,
    scanId: string,
    query: ListScanOccurrencesQuery
  ): Promise<PaginatedOccurrencesResult>;
}

/**
 * Creates the organization- and project-scoped public vulnerability findings service.
 */
export function createFindingService(): FindingService {
  return {
    async listProjectFindings(
      organizationId: string,
      projectId: string,
      query: ListFindingsQuery
    ): Promise<PaginatedFindingsResult> {
      assertValidObjectId(organizationId, 'organizationId', 'Invalid organization identifier');
      assertValidObjectId(projectId, 'projectId', 'Invalid project identifier');
      await assertProjectInOrganization(organizationId, projectId);

      return await listFindingsPagedByProjectInOrganization({
        organizationId,
        projectId,
        branch: query.branch,
        status: query.status,
        severity: query.severity,
        category: query.category,
        scannerName: query.scannerName,
        page: query.page,
        limit: query.limit,
      });
    },

    async getFindingById(
      organizationId: string,
      projectId: string,
      findingId: string
    ): Promise<PublicVulnerabilityFindingRecord> {
      assertValidObjectId(organizationId, 'organizationId', 'Invalid organization identifier');
      assertValidObjectId(projectId, 'projectId', 'Invalid project identifier');
      assertValidObjectId(findingId, 'findingId', 'Invalid finding identifier');
      await assertProjectInOrganization(organizationId, projectId);

      const finding = await findFindingByIdInOrganization({
        organizationId,
        projectId,
        findingId,
      });
      if (!finding) {
        throw new FindingError(404, 'FINDING_NOT_FOUND', 'Finding not found');
      }
      return finding;
    },

    async updateFindingStatus(
      actorUserId: string,
      organizationId: string,
      projectId: string,
      findingId: string,
      input: UpdateFindingStatusInput
    ): Promise<PublicVulnerabilityFindingRecord> {
      assertValidObjectId(organizationId, 'organizationId', 'Invalid organization identifier');
      assertValidObjectId(projectId, 'projectId', 'Invalid project identifier');
      assertValidObjectId(findingId, 'findingId', 'Invalid finding identifier');

      return await runInTransaction(async (session) => {
        await assertActorPermissionInOrganizationTx(
          actorUserId,
          organizationId,
          OrganizationPermission.FINDING_TRIAGE,
          session
        );
        await assertProjectInOrganization(organizationId, projectId, session);

        const updated = await updateFindingStatusInOrganization(
          {
            organizationId,
            projectId,
            findingId,
            status: input.status,
          },
          session
        );
        if (!updated) {
          throw new FindingError(404, 'FINDING_NOT_FOUND', 'Finding not found');
        }
        return updated;
      });
    },

    async listScanOccurrences(
      organizationId: string,
      projectId: string,
      scanId: string,
      query: ListScanOccurrencesQuery
    ): Promise<PaginatedOccurrencesResult> {
      assertValidObjectId(organizationId, 'organizationId', 'Invalid organization identifier');
      assertValidObjectId(projectId, 'projectId', 'Invalid project identifier');
      assertValidObjectId(scanId, 'scanId', 'Invalid scan identifier');
      await assertProjectInOrganization(organizationId, projectId);

      const result = await listScanOccurrencesPagedInOrganization({
        organizationId,
        projectId,
        scanId,
        severity: query.severity,
        category: query.category,
        page: query.page,
        limit: query.limit,
      });
      if (!result) {
        throw new FindingError(404, 'SCAN_NOT_FOUND', 'Scan not found');
      }
      return result;
    },
  };
}
