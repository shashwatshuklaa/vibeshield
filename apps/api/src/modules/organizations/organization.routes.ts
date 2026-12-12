import { Router } from 'express';
import { createAuthenticateMiddleware } from '../../middlewares/authenticate.js';
import {
  createRequireOrganizationMembershipMiddleware,
  requireOrganizationPermission,
} from '../../middlewares/authorize-organization.js';
import type { AuthService } from '../auth/auth.service.js';
import { createAuthService } from '../auth/auth.service.js';
import type { AuthRuntimeConfig } from '../auth/auth.types.js';
import { createGitHubRouter } from '../github/github.routes.js';
import type { GitHubService } from '../github/github.service.js';
import type { GitHubRepositoryConnectionService } from '../github/github-connection.service.js';
import { createProjectRouter } from '../projects/project.routes.js';
import type { ProjectService } from '../projects/project.service.js';
import type { ScanService } from '../scans/scan.service.js';
import type { FindingService } from '../findings/finding.service.js';
import type { GitHubRuntimeConfig } from '../../config/env.js';
import { createOrganizationController } from './organization.controller.js';
import {
  createOrganizationPostureService,
  type SecurityPostureService,
} from './organization-posture.service.js';
import { OrganizationPermission } from './organization.permissions.js';
import { createOrganizationService, type OrganizationService } from './organization.service.js';
import { OrganizationError } from './organization.types.js';

export interface OrganizationRouterDependencies {
  organizationService?: OrganizationService;
  securityPostureService?: SecurityPostureService;
  projectService?: ProjectService;
  githubService?: GitHubService;
  repositoryConnectionService?: GitHubRepositoryConnectionService;
  githubConfig?: GitHubRuntimeConfig | null;
  authService?: Pick<AuthService, 'authenticateAccessToken'>;
  authConfig?: AuthRuntimeConfig;
  scanService?: ScanService;
  scanCreateRateLimiter?: import('express').RequestHandler;
  findingService?: FindingService;
  aiRemediationService?: import('../ai/ai-remediation.service.js').AiRemediationService;
  remediationPrService?: import('../ai/remediation-pr.service.js').RemediationPrService;
  aiConfig?: import('../../config/env.js').AiRuntimeConfig | null;
}

/**
 * Creates the organization & RBAC router (`/organizations/*`).
 */
export function createOrganizationRouter(
  dependencies: OrganizationRouterDependencies = {}
): Router {
  const router: Router = Router();
  const authService =
    dependencies.authService ?? createAuthService({ config: dependencies.authConfig });
  const organizationService = dependencies.organizationService ?? createOrganizationService();
  const securityPostureService =
    dependencies.securityPostureService ?? createOrganizationPostureService();

  const authenticate = createAuthenticateMiddleware(authService);
  const requireOrgMembership = createRequireOrganizationMembershipMiddleware(organizationService);
  const controller = createOrganizationController(organizationService);

  router.use(authenticate);

  router.post('/', controller.create);
  router.get('/', controller.list);

  router.get(
    '/:organizationId',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.ORG_READ),
    controller.getById
  );
  router.get(
    '/:organizationId/security-posture',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.ORG_READ),
    async (req, res, next) => {
      try {
        if (!req.organizationAuth) {
          next(new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found'));
          return;
        }
        const posture = await securityPostureService.getOrganizationSecurityPosture(
          req.organizationAuth.organization.id
        );
        res.status(200).json({ posture });
      } catch (error) {
        next(error);
      }
    }
  );
  router.patch(
    '/:organizationId',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.ORG_UPDATE),
    controller.update
  );
  router.delete(
    '/:organizationId',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.ORG_DELETE),
    controller.remove
  );

  router.get(
    '/:organizationId/members',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.MEMBER_READ),
    controller.listMembers
  );
  router.post(
    '/:organizationId/members',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.MEMBER_ADD),
    controller.addMember
  );
  router.patch(
    '/:organizationId/members/:membershipId',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.MEMBER_UPDATE),
    controller.updateMember
  );
  router.delete(
    '/:organizationId/members/:membershipId',
    requireOrgMembership,
    controller.removeMember
  );

  router.post(
    '/:organizationId/transfer-ownership',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.OWNERSHIP_TRANSFER),
    controller.transferOwnership
  );

  router.use(
    '/:organizationId/projects',
    createProjectRouter({
      projectService: dependencies.projectService,
      repositoryConnectionService: dependencies.repositoryConnectionService,
      githubConfig: dependencies.githubConfig,
      requireOrgMembership,
      scanService: dependencies.scanService,
      scanCreateRateLimiter: dependencies.scanCreateRateLimiter,
      findingService: dependencies.findingService,
      aiRemediationService: dependencies.aiRemediationService,
      remediationPrService: dependencies.remediationPrService,
      aiConfig: dependencies.aiConfig,
    })
  );

  router.use(
    '/:organizationId/github',
    createGitHubRouter({
      githubService: dependencies.githubService,
      repositoryConnectionService: dependencies.repositoryConnectionService,
      githubConfig: dependencies.githubConfig,
      requireOrgMembership,
    })
  );

  return router;
}
