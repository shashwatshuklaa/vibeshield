import { Router, type RequestHandler } from 'express';
import { isDatabaseConnected } from '@vibeshield/database';
import { createAuthenticateMiddleware } from '../../middlewares/authenticate.js';
import {
  createRequireOrganizationMembershipMiddleware,
  requireOrganizationPermission,
} from '../../middlewares/authorize-organization.js';
import { createInvitationRateLimiter } from '../../middlewares/invitation-rate-limit.js';
import { AuthError } from '../auth/auth.types.js';
import type { AuthService } from '../auth/auth.service.js';
import { createAuthService } from '../auth/auth.service.js';
import type { AuthRuntimeConfig } from '../auth/auth.types.js';
import { createGitHubRouter } from '../github/github.routes.js';
import { createNotificationRouter } from '../notifications/notification.routes.js';
import type { NotificationService } from '../notifications/notification.service.js';
import { createOrganizationPolicyRouter } from '../policies/policy.routes.js';
import type { PolicyService } from '../policies/policy.service.js';
import { createReportRouter } from '../reports/report.routes.js';
import type { ReportService } from '../reports/report.service.js';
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
import {
  createInvitationSchema,
  invitationTokenBodySchema,
  listInvitationsQuerySchema,
  listMembersQuerySchema,
} from './organization.schemas.js';
import { createOrganizationService, type OrganizationService } from './organization.service.js';
import {
  createOrganizationTeamService,
  type OrganizationTeamService,
} from './organization-team.service.js';
import { OrganizationError } from './organization.types.js';

export interface OrganizationRouterDependencies {
  organizationService?: OrganizationService;
  organizationTeamService?: OrganizationTeamService;
  policyService?: PolicyService;
  notificationService?: NotificationService;
  reportService?: ReportService;
  invitationRateLimiter?: RequestHandler;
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
  const teamService = dependencies.organizationTeamService ?? createOrganizationTeamService();
  const invitationRateLimiter = dependencies.invitationRateLimiter ?? createInvitationRateLimiter();
  const securityPostureService =
    dependencies.securityPostureService ?? createOrganizationPostureService();

  const authenticate = createAuthenticateMiddleware(authService);
  const requireOrgMembership = createRequireOrganizationMembershipMiddleware(organizationService);
  const controller = createOrganizationController(organizationService);

  router.use(authenticate);

  router.post('/', controller.create);
  router.get('/', controller.list);

  // Authenticated invitation inspection & acceptance (does not require prior org membership)
  router.post('/invitations/inspect', async (req, res, next) => {
    try {
      if (!req.auth) {
        next(new AuthError(401, 'UNAUTHORIZED', 'Authentication required'));
        return;
      }
      const parsed = invitationTokenBodySchema.parse(req.body);
      const invitation = await teamService.inspectInvitation({ token: parsed.token });
      res.status(200).json({ invitation });
    } catch (error) {
      next(error);
    }
  });

  router.post('/invitations/accept', async (req, res, next) => {
    try {
      if (!req.auth) {
        next(new AuthError(401, 'UNAUTHORIZED', 'Authentication required'));
        return;
      }
      const parsed = invitationTokenBodySchema.parse(req.body);
      const membership = await teamService.acceptInvitation({
        actorUserId: req.auth.user.id,
        actorEmail: req.auth.user.email,
        token: parsed.token,
      });
      res.status(200).json({ membership });
    } catch (error) {
      next(error);
    }
  });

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
    async (req, res, next) => {
      try {
        if (!req.organizationAuth) {
          next(new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found'));
          return;
        }
        const hasPagingOrSearch =
          req.query.page !== undefined ||
          req.query.limit !== undefined ||
          req.query.search !== undefined;
        if (!hasPagingOrSearch) {
          await controller.listMembers(req, res, next);
          return;
        }
        const query = listMembersQuerySchema.parse(req.query);
        const result = await teamService.listMembersPaged({
          organizationId: req.organizationAuth.organization.id,
          page: query.page,
          limit: query.limit,
          search: query.search,
        });
        res.status(200).json(result);
      } catch (error) {
        next(error);
      }
    }
  );
  router.get(
    '/:organizationId/members/:membershipId',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.MEMBER_READ),
    async (req, res, next) => {
      try {
        if (!req.organizationAuth) {
          next(new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found'));
          return;
        }
        const rawId = req.params.membershipId;
        const membershipId = Array.isArray(rawId) ? (rawId[0] ?? '') : (rawId ?? '');
        const member = await teamService.getMemberById({
          organizationId: req.organizationAuth.organization.id,
          membershipId,
        });
        res.status(200).json({ member });
      } catch (error) {
        next(error);
      }
    }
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
    async (req, res, next) => {
      const originalJson = res.json.bind(res);
      res.json = ((body: { member?: { userId?: string; role?: string } }) => {
        if (
          res.statusCode === 200 &&
          body?.member &&
          req.auth &&
          req.organizationAuth &&
          (dependencies.organizationTeamService || isDatabaseConnected())
        ) {
          void teamService
            .recordAuditEvent({
              organizationId: req.organizationAuth.organization.id,
              actorUserId: req.auth.user.id,
              action: 'MEMBER_ROLE_CHANGED',
              targetUserId: body.member.userId ?? null,
              newRole: body.member.role as
                import('@vibeshield/database').OrganizationRole | undefined,
            })
            .catch(() => undefined);
        }
        return originalJson(body);
      }) as typeof res.json;
      await controller.updateMember(req, res, next);
    }
  );
  router.delete(
    '/:organizationId/members/:membershipId',
    requireOrgMembership,
    async (req, res, next) => {
      const originalJson = res.json.bind(res);
      res.json = ((body: unknown) => {
        if (
          res.statusCode === 200 &&
          req.auth &&
          req.organizationAuth &&
          (dependencies.organizationTeamService || isDatabaseConnected())
        ) {
          const isSelfLeave = req.params.membershipId === req.organizationAuth.membership.id;
          void teamService
            .recordAuditEvent({
              organizationId: req.organizationAuth.organization.id,
              actorUserId: req.auth.user.id,
              action: isSelfLeave ? 'MEMBER_LEFT' : 'MEMBER_REMOVED',
            })
            .catch(() => undefined);
        }
        return originalJson(body);
      }) as typeof res.json;
      await controller.removeMember(req, res, next);
    }
  );

  router.post('/:organizationId/leave', requireOrgMembership, async (req, res, next) => {
    try {
      if (!req.auth || !req.organizationAuth) {
        next(new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found'));
        return;
      }
      await organizationService.removeMember(
        req.auth.user.id,
        req.organizationAuth.organization.id,
        req.organizationAuth.membership.id
      );
      if (dependencies.organizationTeamService || isDatabaseConnected()) {
        await teamService
          .recordAuditEvent({
            organizationId: req.organizationAuth.organization.id,
            actorUserId: req.auth.user.id,
            action: 'MEMBER_LEFT',
            targetUserId: req.auth.user.id,
            previousRole: req.organizationAuth.membership.role,
          })
          .catch(() => undefined);
      }
      res.status(200).json({ message: 'You have left the organization' });
    } catch (error) {
      next(error);
    }
  });

  router.post(
    '/:organizationId/invitations',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.MEMBER_ADD),
    invitationRateLimiter,
    async (req, res, next) => {
      try {
        if (!req.auth || !req.organizationAuth) {
          next(new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found'));
          return;
        }
        const parsed = createInvitationSchema.parse(req.body);
        const result = await teamService.createInvitation({
          actorUserId: req.auth.user.id,
          organizationId: req.organizationAuth.organization.id,
          email: parsed.email,
          role: parsed.role,
          appOrigin: req.get('origin') ?? undefined,
        });
        res.status(201).json(result);
      } catch (error) {
        next(error);
      }
    }
  );

  router.get(
    '/:organizationId/invitations',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.MEMBER_READ),
    async (req, res, next) => {
      try {
        if (!req.organizationAuth) {
          next(new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found'));
          return;
        }
        const query = listInvitationsQuerySchema.parse(req.query);
        const result = await teamService.listInvitations({
          organizationId: req.organizationAuth.organization.id,
          status: query.status,
          page: query.page,
          limit: query.limit,
        });
        res.status(200).json(result);
      } catch (error) {
        next(error);
      }
    }
  );

  router.post(
    '/:organizationId/invitations/:invitationId/resend',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.MEMBER_ADD),
    invitationRateLimiter,
    async (req, res, next) => {
      try {
        if (!req.auth || !req.organizationAuth) {
          next(new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found'));
          return;
        }
        const rawId = req.params.invitationId;
        const invitationId = Array.isArray(rawId) ? (rawId[0] ?? '') : (rawId ?? '');
        const result = await teamService.resendInvitation({
          actorUserId: req.auth.user.id,
          organizationId: req.organizationAuth.organization.id,
          invitationId,
          appOrigin: req.get('origin') ?? undefined,
        });
        res.status(200).json(result);
      } catch (error) {
        next(error);
      }
    }
  );

  router.post(
    '/:organizationId/invitations/:invitationId/revoke',
    requireOrgMembership,
    async (req, res, next) => {
      try {
        if (!req.auth || !req.organizationAuth) {
          next(new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found'));
          return;
        }
        const rawId = req.params.invitationId;
        const invitationId = Array.isArray(rawId) ? (rawId[0] ?? '') : (rawId ?? '');
        const invitation = await teamService.revokeInvitation({
          actorUserId: req.auth.user.id,
          organizationId: req.organizationAuth.organization.id,
          invitationId,
        });
        res.status(200).json({ invitation });
      } catch (error) {
        next(error);
      }
    }
  );

  router.get(
    '/:organizationId/audit-logs',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.MEMBER_READ),
    async (req, res, next) => {
      try {
        if (!req.organizationAuth) {
          next(new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found'));
          return;
        }
        const events = await teamService.listAuditLogs({
          organizationId: req.organizationAuth.organization.id,
          limit: 50,
        });
        res.status(200).json({ events });
      } catch (error) {
        next(error);
      }
    }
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
      policyService: dependencies.policyService,
    })
  );

  router.use(
    '/:organizationId/policies',
    createOrganizationPolicyRouter({
      requireOrgMembership,
      policyService: dependencies.policyService,
    })
  );

  router.use(
    '/:organizationId/notifications',
    createNotificationRouter({
      requireOrgMembership,
      notificationService: dependencies.notificationService,
    })
  );

  router.use(
    '/:organizationId/reports',
    createReportRouter({
      requireOrgMembership,
      reportService: dependencies.reportService,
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
