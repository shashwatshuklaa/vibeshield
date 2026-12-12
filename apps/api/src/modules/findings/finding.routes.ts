import { Router, type RequestHandler } from 'express';
import { requireOrganizationPermission } from '../../middlewares/authorize-organization.js';
import { OrganizationPermission } from '../organizations/organization.permissions.js';
import {
  createAiRemediationRouter,
  type AiRemediationRouterDependencies,
} from '../ai/ai-remediation.routes.js';
import { createFindingController } from './finding.controller.js';
import { createFindingService, type FindingService } from './finding.service.js';

export interface FindingRouterDependencies {
  requireOrgMembership: RequestHandler;
  findingService?: FindingService;
  aiRemediationService?: AiRemediationRouterDependencies['aiRemediationService'];
  remediationPrService?: AiRemediationRouterDependencies['remediationPrService'];
  aiConfig?: AiRemediationRouterDependencies['aiConfig'];
  githubConfig?: AiRemediationRouterDependencies['githubConfig'];
}

/**
 * Creates the organization-scoped public findings router.
 *
 * Mounted at `/:organizationId/projects/:projectId/findings` via `project.routes.ts`
 * using `Router({ mergeParams: true })`.
 */
export function createFindingRouter(dependencies: FindingRouterDependencies): Router {
  const router: Router = Router({ mergeParams: true });
  const { requireOrgMembership } = dependencies;
  const findingService = dependencies.findingService ?? createFindingService();
  const controller = createFindingController(findingService);

  router.get(
    '/',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.FINDING_READ),
    controller.list
  );

  router.get(
    '/:findingId',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.FINDING_READ),
    controller.getById
  );

  router.patch(
    '/:findingId/status',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.FINDING_TRIAGE),
    controller.updateStatus
  );

  router.use(
    '/:findingId/ai',
    createAiRemediationRouter({
      requireOrgMembership,
      aiRemediationService: dependencies.aiRemediationService,
      remediationPrService: dependencies.remediationPrService,
      aiConfig: dependencies.aiConfig,
      githubConfig: dependencies.githubConfig,
    })
  );

  return router;
}

/**
 * Creates the scan-scoped occurrences sub-router mounted at
 * `/:organizationId/projects/:projectId/scans/:scanId/findings`.
 */
export function createScanFindingRouter(dependencies: FindingRouterDependencies): Router {
  const router: Router = Router({ mergeParams: true });
  const { requireOrgMembership } = dependencies;
  const findingService = dependencies.findingService ?? createFindingService();
  const controller = createFindingController(findingService);

  router.get(
    '/',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.FINDING_READ),
    controller.listScanOccurrences
  );

  return router;
}
