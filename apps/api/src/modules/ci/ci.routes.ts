import { Router, type Request, type RequestHandler } from 'express';
import { requireOrganizationPermission } from '../../middlewares/authorize-organization.js';
import { OrganizationPermission } from '../organizations/organization.permissions.js';
import { OrganizationError } from '../organizations/organization.types.js';
import { createCiTokenSchema, triggerCiScanSchema } from './ci.schemas.js';
import { createCiService, type CiService } from './ci.service.js';
import { CiError } from './ci.types.js';

export interface ProjectCiRouterDependencies {
  requireOrgMembership: RequestHandler;
  ciService?: CiService;
}

function getOrgId(req: Request): string {
  if (!req.organizationAuth) {
    throw new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found');
  }
  return req.organizationAuth.organization.id;
}

function getProjectId(req: Request): string {
  const projectId = req.params.projectId;
  if (typeof projectId !== 'string' || !projectId.trim()) {
    throw new CiError(400, 'VALIDATION_ERROR', 'Project identifier is required');
  }
  return projectId;
}

function getActorUserId(req: Request): string {
  const userId = req.auth?.user?.id;
  if (!userId) {
    throw new CiError(401, 'UNAUTHORIZED', 'Authentication required');
  }
  return userId;
}

/**
 * User-authenticated CI management router mounted under `/:organizationId/projects/:projectId/ci`.
 */
export function createProjectCiRouter(dependencies: ProjectCiRouterDependencies): Router {
  const router: Router = Router({ mergeParams: true });
  const { requireOrgMembership } = dependencies;
  const service = dependencies.ciService ?? createCiService();

  router.get(
    '/tokens',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.ORG_UPDATE),
    async (req, res, next) => {
      try {
        const tokens = await service.listCiTokens(getOrgId(req), getProjectId(req));
        res.status(200).json({ tokens });
      } catch (error) {
        next(error);
      }
    }
  );

  router.post(
    '/tokens',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.ORG_UPDATE),
    async (req, res, next) => {
      try {
        const parsed = createCiTokenSchema.safeParse(req.body);
        if (!parsed.success) {
          throw new CiError(
            400,
            'VALIDATION_ERROR',
            'Invalid CI token payload',
            parsed.error.flatten()
          );
        }
        const result = await service.createCiToken(
          getActorUserId(req),
          getOrgId(req),
          getProjectId(req),
          parsed.data
        );
        res.status(201).json(result);
      } catch (error) {
        next(error);
      }
    }
  );

  router.delete(
    '/tokens/:tokenId',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.ORG_UPDATE),
    async (req, res, next) => {
      try {
        const tokenId = req.params.tokenId;
        if (typeof tokenId !== 'string' || !tokenId.trim()) {
          throw new CiError(400, 'VALIDATION_ERROR', 'Token identifier is required');
        }
        const token = await service.revokeCiToken(
          getActorUserId(req),
          getOrgId(req),
          getProjectId(req),
          tokenId
        );
        res.status(200).json({ token });
      } catch (error) {
        next(error);
      }
    }
  );

  router.get(
    '/scans',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.SCAN_READ),
    async (req, res, next) => {
      try {
        const scans = await service.listProjectCiScans(getOrgId(req), getProjectId(req));
        res.status(200).json({ scans });
      } catch (error) {
        next(error);
      }
    }
  );

  router.get(
    '/prs/:prNumber/status',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.SCAN_READ),
    async (req, res, next) => {
      try {
        const prNumber = Number.parseInt(String(req.params.prNumber ?? ''), 10);
        if (!Number.isInteger(prNumber) || prNumber < 1) {
          throw new CiError(400, 'VALIDATION_ERROR', 'Valid pull request number is required');
        }
        const status = await service.getPrSecurityStatus(
          getOrgId(req),
          getProjectId(req),
          prNumber
        );
        res.status(200).json(status);
      } catch (error) {
        next(error);
      }
    }
  );

  return router;
}

/**
 * CI-token-authenticated runner router mounted at `/api/v1/ci`.
 */
export function createCiRunnerRouter(dependencies: { ciService?: CiService } = {}): Router {
  const router: Router = Router();
  const service = dependencies.ciService ?? createCiService();

  const requireCiToken: RequestHandler = async (req, res, next) => {
    try {
      const authHeader = req.header('authorization') ?? '';
      const ciHeader = req.header('x-vibeshield-ci-token') ?? '';
      const rawToken = authHeader.startsWith('Bearer ')
        ? authHeader.slice('Bearer '.length).trim()
        : ciHeader.trim();

      if (!rawToken) {
        throw new CiError(401, 'UNAUTHORIZED', 'CI authentication token is required');
      }

      const ciAuth = await service.authenticateCiToken(rawToken);
      if (!ciAuth) {
        throw new CiError(401, 'UNAUTHORIZED', 'Invalid or revoked CI token');
      }

      const { organizationId, projectId } = req.params;
      if (ciAuth.organizationId !== organizationId || ciAuth.projectId !== projectId) {
        throw new CiError(
          403,
          'FORBIDDEN',
          'CI token is not authorized for this organization or project'
        );
      }

      res.locals.ciAuth = ciAuth;
      next();
    } catch (error) {
      next(error);
    }
  };

  router.post(
    '/organizations/:organizationId/projects/:projectId/scans',
    requireCiToken,
    async (req, res, next) => {
      try {
        const parsed = triggerCiScanSchema.safeParse(req.body);
        if (!parsed.success) {
          throw new CiError(
            400,
            'VALIDATION_ERROR',
            'Invalid CI scan request payload',
            parsed.error.flatten()
          );
        }
        const result = await service.triggerCiScan(
          null,
          String(req.params.organizationId),
          String(req.params.projectId),
          parsed.data
        );
        res.status(result.created ? 201 : 200).json(result);
      } catch (error) {
        next(error);
      }
    }
  );

  router.get(
    '/organizations/:organizationId/projects/:projectId/scans/:scanId',
    requireCiToken,
    async (req, res, next) => {
      try {
        const scan = await service.getCiScanStatus(
          String(req.params.organizationId),
          String(req.params.projectId),
          String(req.params.scanId)
        );
        res.status(200).json({ scan });
      } catch (error) {
        next(error);
      }
    }
  );

  router.get(
    '/organizations/:organizationId/projects/:projectId/scans/:scanId/gate',
    requireCiToken,
    async (req, res, next) => {
      try {
        const gate = await service.evaluateAndRecordCiGate(
          null,
          String(req.params.organizationId),
          String(req.params.projectId),
          String(req.params.scanId)
        );
        res.status(200).json({ gate });
      } catch (error) {
        next(error);
      }
    }
  );

  router.get(
    '/organizations/:organizationId/projects/:projectId/prs/:prNumber/status',
    requireCiToken,
    async (req, res, next) => {
      try {
        const prNumber = Number.parseInt(String(req.params.prNumber ?? ''), 10);
        if (!Number.isInteger(prNumber) || prNumber < 1) {
          throw new CiError(400, 'VALIDATION_ERROR', 'Valid pull request number is required');
        }
        const status = await service.getPrSecurityStatus(
          String(req.params.organizationId),
          String(req.params.projectId),
          prNumber
        );
        res.status(200).json(status);
      } catch (error) {
        next(error);
      }
    }
  );

  return router;
}
