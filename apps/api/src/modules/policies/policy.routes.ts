import { Router, type Request, type RequestHandler } from 'express';
import { requireOrganizationPermission } from '../../middlewares/authorize-organization.js';
import { OrganizationPermission } from '../organizations/organization.permissions.js';
import { OrganizationError } from '../organizations/organization.types.js';
import {
  evaluatePolicySchema,
  updateOrganizationPolicySchema,
  updateProjectPolicyOverrideSchema,
  updateProjectScheduleSchema,
} from './policy.schemas.js';
import { createPolicyService, type PolicyService } from './policy.service.js';
import { PolicyError } from './policy.types.js';

export interface PolicyRouterDependencies {
  requireOrgMembership: RequestHandler;
  policyService?: PolicyService;
}

function getOrgIdFromReq(req: Request): string {
  if (!req.organizationAuth) {
    throw new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found');
  }
  return req.organizationAuth.organization.id;
}

function getActorUserIdFromReq(req: Request): string {
  const userId = req.auth?.user?.id;
  if (!userId) {
    throw new PolicyError(401, 'UNAUTHORIZED', 'Authentication required');
  }
  return userId;
}

function getProjectIdFromReq(req: Request): string {
  const projectId = req.params.projectId;
  if (typeof projectId !== 'string' || projectId.trim().length === 0) {
    throw new PolicyError(400, 'VALIDATION_ERROR', 'Project identifier is required');
  }
  return projectId;
}

/**
 * Organization-level security policy router mounted at `/:organizationId/policies`.
 */
export function createOrganizationPolicyRouter(dependencies: PolicyRouterDependencies): Router {
  const router: Router = Router({ mergeParams: true });
  const { requireOrgMembership } = dependencies;
  const policyService = dependencies.policyService ?? createPolicyService();

  router.get(
    '/',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.ORG_READ),
    async (req, res, next) => {
      try {
        const policy = await policyService.getOrganizationPolicy(getOrgIdFromReq(req));
        res.status(200).json({ policy });
      } catch (error) {
        next(error);
      }
    }
  );

  router.put(
    '/',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.ORG_UPDATE),
    async (req, res, next) => {
      try {
        const parsed = updateOrganizationPolicySchema.safeParse(req.body);
        if (!parsed.success) {
          throw new PolicyError(
            400,
            'VALIDATION_ERROR',
            'Invalid organization security policy payload',
            parsed.error.flatten()
          );
        }
        const policy = await policyService.updateOrganizationPolicy(
          getActorUserIdFromReq(req),
          getOrgIdFromReq(req),
          parsed.data
        );
        res.status(200).json({ policy });
      } catch (error) {
        next(error);
      }
    }
  );

  router.post(
    '/evaluate',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.ORG_READ),
    async (req, res, next) => {
      try {
        const parsed = evaluatePolicySchema.safeParse(req.body ?? {});
        if (!parsed.success) {
          throw new PolicyError(
            400,
            'VALIDATION_ERROR',
            'Invalid policy evaluation payload',
            parsed.error.flatten()
          );
        }
        const evaluation = await policyService.evaluatePolicy(getOrgIdFromReq(req), parsed.data);
        res.status(200).json({ evaluation });
      } catch (error) {
        next(error);
      }
    }
  );

  router.get(
    '/history',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.ORG_READ),
    async (req, res, next) => {
      try {
        const projectId =
          typeof req.query.projectId === 'string' && req.query.projectId.trim().length > 0
            ? req.query.projectId.trim()
            : undefined;
        const events = await policyService.listPolicyAuditLogs(getOrgIdFromReq(req), projectId);
        res.status(200).json({ events });
      } catch (error) {
        next(error);
      }
    }
  );

  return router;
}

/**
 * Project-level policy override & scan schedule router mounted at `/:organizationId/projects/:projectId`.
 */
export function createProjectPolicyAndScheduleRouter(
  dependencies: PolicyRouterDependencies
): Router {
  const router: Router = Router({ mergeParams: true });
  const { requireOrgMembership } = dependencies;
  const policyService = dependencies.policyService ?? createPolicyService();

  router.get(
    '/policy',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.PROJECT_READ),
    async (req, res, next) => {
      try {
        const result = await policyService.getProjectEffectivePolicy(
          getOrgIdFromReq(req),
          getProjectIdFromReq(req)
        );
        res.status(200).json(result);
      } catch (error) {
        next(error);
      }
    }
  );

  router.put(
    '/policy',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.PROJECT_UPDATE),
    async (req, res, next) => {
      try {
        const parsed = updateProjectPolicyOverrideSchema.safeParse(req.body);
        if (!parsed.success) {
          throw new PolicyError(
            400,
            'VALIDATION_ERROR',
            'Invalid project policy override payload',
            parsed.error.flatten()
          );
        }
        const result = await policyService.updateProjectPolicyOverride(
          getActorUserIdFromReq(req),
          getOrgIdFromReq(req),
          getProjectIdFromReq(req),
          parsed.data
        );
        res.status(200).json(result);
      } catch (error) {
        next(error);
      }
    }
  );

  router.get(
    '/schedule',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.PROJECT_READ),
    async (req, res, next) => {
      try {
        const schedule = await policyService.getProjectSchedule(
          getOrgIdFromReq(req),
          getProjectIdFromReq(req)
        );
        res.status(200).json({ schedule });
      } catch (error) {
        next(error);
      }
    }
  );

  router.put(
    '/schedule',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.PROJECT_UPDATE),
    async (req, res, next) => {
      try {
        const parsed = updateProjectScheduleSchema.safeParse(req.body);
        if (!parsed.success) {
          throw new PolicyError(
            400,
            'VALIDATION_ERROR',
            'Invalid scan schedule payload',
            parsed.error.flatten()
          );
        }
        const schedule = await policyService.updateProjectSchedule(
          getActorUserIdFromReq(req),
          getOrgIdFromReq(req),
          getProjectIdFromReq(req),
          parsed.data
        );
        res.status(200).json({ schedule });
      } catch (error) {
        next(error);
      }
    }
  );

  return router;
}
