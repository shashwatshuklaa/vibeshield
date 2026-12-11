import type { NextFunction, Request, Response } from 'express';
import { OrganizationError } from '../organizations/organization.types.js';
import {
  findingItemParamsSchema,
  findingProjectParamsSchema,
  findingScanParamsSchema,
  listFindingsQuerySchema,
  listScanOccurrencesQuerySchema,
  updateFindingStatusBodySchema,
} from './finding.schemas.js';
import type { FindingService } from './finding.service.js';

function getSingleParam(value: string | string[] | undefined): string {
  return Array.isArray(value) ? (value[0] ?? '') : (value ?? '');
}

/**
 * Creates thin HTTP controllers for organization- and project-scoped vulnerability findings.
 */
export function createFindingController(findingService: FindingService) {
  return {
    async list(req: Request, res: Response, next: NextFunction): Promise<void> {
      try {
        if (!req.organizationAuth) {
          next(new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found'));
          return;
        }
        const { projectId } = findingProjectParamsSchema.parse({
          projectId: getSingleParam(req.params['projectId']),
        });
        const query = listFindingsQuerySchema.parse(req.query);
        const result = await findingService.listProjectFindings(
          req.organizationAuth.organization.id,
          projectId,
          query
        );
        res.status(200).json(result);
      } catch (error) {
        next(error);
      }
    },

    async getById(req: Request, res: Response, next: NextFunction): Promise<void> {
      try {
        if (!req.organizationAuth) {
          next(new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found'));
          return;
        }
        const { projectId, findingId } = findingItemParamsSchema.parse({
          projectId: getSingleParam(req.params['projectId']),
          findingId: getSingleParam(req.params['findingId']),
        });
        const finding = await findingService.getFindingById(
          req.organizationAuth.organization.id,
          projectId,
          findingId
        );
        res.status(200).json({ finding });
      } catch (error) {
        next(error);
      }
    },

    async updateStatus(req: Request, res: Response, next: NextFunction): Promise<void> {
      try {
        if (!req.auth || !req.organizationAuth) {
          next(new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found'));
          return;
        }
        const { projectId, findingId } = findingItemParamsSchema.parse({
          projectId: getSingleParam(req.params['projectId']),
          findingId: getSingleParam(req.params['findingId']),
        });
        const parsed = updateFindingStatusBodySchema.parse(req.body);
        const finding = await findingService.updateFindingStatus(
          req.auth.user.id,
          req.organizationAuth.organization.id,
          projectId,
          findingId,
          parsed
        );
        res.status(200).json({ finding });
      } catch (error) {
        next(error);
      }
    },

    async listScanOccurrences(req: Request, res: Response, next: NextFunction): Promise<void> {
      try {
        if (!req.organizationAuth) {
          next(new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found'));
          return;
        }
        const { projectId, scanId } = findingScanParamsSchema.parse({
          projectId: getSingleParam(req.params['projectId']),
          scanId: getSingleParam(req.params['scanId']),
        });
        const query = listScanOccurrencesQuerySchema.parse(req.query);
        const result = await findingService.listScanOccurrences(
          req.organizationAuth.organization.id,
          projectId,
          scanId,
          query
        );
        res.status(200).json(result);
      } catch (error) {
        next(error);
      }
    },
  };
}
