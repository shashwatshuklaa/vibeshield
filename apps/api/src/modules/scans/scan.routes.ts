import { Router, type RequestHandler } from 'express';
import { requireOrganizationPermission } from '../../middlewares/authorize-organization.js';
import { createScanCreationRateLimiter } from '../../middlewares/scan-rate-limit.js';
import { OrganizationPermission } from '../organizations/organization.permissions.js';
import { createScanController } from './scan.controller.js';
import { createScanService, type ScanService } from './scan.service.js';
import {
  createScanFindingRouter,
  type FindingRouterDependencies,
} from '../findings/finding.routes.js';

export interface ScanRouterDependencies {
  requireOrgMembership: RequestHandler;
  scanService?: ScanService;
  scanCreateRateLimiter?: RequestHandler;
  findingService?: FindingRouterDependencies['findingService'];
}

/**
 * Creates the organization-scoped public scan router.
 *
 * Mounted at `/:organizationId/projects/:projectId/scans` via `project.routes.ts`
 * using `Router({ mergeParams: true })` so that `organizationId` and `projectId`
 * are always present in `req.params`.
 *
 * Route protection:
 *   authenticate (org router)
 *   → requireOrgMembership (validates organizationId, sets req.organizationAuth)
 *   → requireOrganizationPermission(SCAN_*)
 *   → scanCreateRateLimiter (fail-closed Redis fixed-window limiter per (org, user) on POST /)
 *   → controller handler
 *
 * No endpoint is reachable before both authentication and RBAC checks pass.
 */
export function createScanRouter(dependencies: ScanRouterDependencies): Router {
  const router: Router = Router({ mergeParams: true });
  const { requireOrgMembership } = dependencies;
  const scanService = dependencies.scanService ?? createScanService();
  const scanCreateRateLimiter =
    dependencies.scanCreateRateLimiter ?? createScanCreationRateLimiter();
  const controller = createScanController(scanService);

  // POST /:projectId/scans — create a new scan
  router.post(
    '/',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.SCAN_CREATE),
    scanCreateRateLimiter,
    controller.create
  );

  // GET /:projectId/scans — list scans with pagination and optional filters
  router.get(
    '/',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.SCAN_READ),
    controller.list
  );

  // GET /:projectId/scans/:scanId — retrieve scan details
  router.get(
    '/:scanId',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.SCAN_READ),
    controller.getById
  );

  // POST /:projectId/scans/:scanId/cancel — request scan cancellation
  router.post(
    '/:scanId/cancel',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.SCAN_CANCEL),
    controller.cancel
  );

  // GET /:projectId/scans/:scanId/findings — list scan occurrences
  router.use(
    '/:scanId/findings',
    createScanFindingRouter({
      requireOrgMembership,
      findingService: dependencies.findingService,
    })
  );

  return router;
}
