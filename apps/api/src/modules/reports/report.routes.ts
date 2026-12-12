import { Router, type Request, type RequestHandler } from 'express';
import { requireOrganizationPermission } from '../../middlewares/authorize-organization.js';
import { OrganizationPermission } from '../organizations/organization.permissions.js';
import { OrganizationError } from '../organizations/organization.types.js';
import { generateReportSchema, listReportHistoryQuerySchema } from './report.schemas.js';
import { createReportService, type ReportService } from './report.service.js';
import { ReportError } from './report.types.js';

export interface ReportRouterDependencies {
  requireOrgMembership: RequestHandler;
  reportService?: ReportService;
}

function getOrgId(req: Request): string {
  if (!req.organizationAuth) {
    throw new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found');
  }
  return req.organizationAuth.organization.id;
}

function getActorUserId(req: Request): string {
  const userId = req.auth?.user?.id;
  if (!userId) {
    throw new ReportError(401, 'UNAUTHORIZED', 'Authentication required');
  }
  return userId;
}

export function createReportRouter(dependencies: ReportRouterDependencies): Router {
  const router: Router = Router({ mergeParams: true });
  const { requireOrgMembership } = dependencies;
  const service = dependencies.reportService ?? createReportService();

  router.get(
    '/types',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.ORG_READ),
    (_req, res) => {
      res.status(200).json({ reportTypes: service.listReportTypes() });
    }
  );

  router.get(
    '/history',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.ORG_READ),
    async (req, res, next) => {
      try {
        const parsed = listReportHistoryQuerySchema.safeParse(req.query);
        if (!parsed.success) {
          throw new ReportError(
            400,
            'VALIDATION_ERROR',
            'Invalid report history query parameters',
            parsed.error.flatten()
          );
        }
        const result = await service.listReportHistory(getOrgId(req), parsed.data);
        res.status(200).json(result);
      } catch (error) {
        next(error);
      }
    }
  );

  router.post(
    '/generate',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.ORG_READ),
    async (req, res, next) => {
      try {
        const parsed = generateReportSchema.safeParse(req.body);
        if (!parsed.success) {
          throw new ReportError(
            400,
            'VALIDATION_ERROR',
            'Invalid report generation payload',
            parsed.error.flatten()
          );
        }
        const report = await service.generateReport(
          getActorUserId(req),
          getOrgId(req),
          parsed.data
        );
        res.status(201).json({ report });
      } catch (error) {
        next(error);
      }
    }
  );

  router.get(
    '/:reportId/download',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.ORG_READ),
    async (req, res, next) => {
      try {
        const reportId = req.params.reportId;
        if (typeof reportId !== 'string' || !reportId.trim()) {
          throw new ReportError(400, 'VALIDATION_ERROR', 'Report identifier is required');
        }
        const file = await service.downloadReport(getActorUserId(req), getOrgId(req), reportId);
        const safeFilename = file.filename.replace(/[^A-Za-z0-9._-]/g, '_');
        res.setHeader('Content-Type', file.contentType);
        res.setHeader('Content-Disposition', `attachment; filename="${safeFilename}"`);
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('Cache-Control', 'private, no-store');
        res.status(200).send(file.buffer);
      } catch (error) {
        next(error);
      }
    }
  );

  return router;
}
