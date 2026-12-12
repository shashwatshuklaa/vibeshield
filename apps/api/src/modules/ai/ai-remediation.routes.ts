import { Router, type Request, type RequestHandler } from 'express';
import { requireOrganizationPermission } from '../../middlewares/authorize-organization.js';
import { AuthError } from '../auth/auth.types.js';
import { OrganizationPermission } from '../organizations/organization.permissions.js';
import { OrganizationError } from '../organizations/organization.types.js';
import type { AiRuntimeConfig, GitHubRuntimeConfig } from '../../config/env.js';
import {
  applyRemediationPatchBodySchema,
  createRemediationPrBodySchema,
  decideRemediationSuggestionBodySchema,
  requestAiAnalysisBodySchema,
  requestRemediationSuggestionBodySchema,
} from './ai-remediation.schemas.js';
import { createAiRemediationService, type AiRemediationService } from './ai-remediation.service.js';
import { createRemediationPrService, type RemediationPrService } from './remediation-pr.service.js';

export interface AiRemediationRouterDependencies {
  requireOrgMembership: RequestHandler;
  aiRemediationService?: AiRemediationService;
  remediationPrService?: RemediationPrService;
  aiConfig?: AiRuntimeConfig | null;
  githubConfig?: GitHubRuntimeConfig | null;
}

function getParam(req: Request, key: string): string {
  const val = req.params[key];
  return Array.isArray(val) ? (val[0] ?? '') : (val ?? '');
}

/**
 * Creates the finding-scoped AI analysis & remediation suggestion router.
 * Mounted at `/:organizationId/projects/:projectId/findings/:findingId/ai`.
 */
export function createAiRemediationRouter(dependencies: AiRemediationRouterDependencies): Router {
  const router: Router = Router({ mergeParams: true });
  const { requireOrgMembership } = dependencies;
  const service =
    dependencies.aiRemediationService ??
    createAiRemediationService({ config: dependencies.aiConfig ?? null });
  const prService =
    dependencies.remediationPrService ??
    createRemediationPrService({ githubConfig: dependencies.githubConfig ?? null });

  router.get(
    '/analysis/latest',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.FINDING_READ),
    async (req, res, next) => {
      try {
        if (!req.organizationAuth) {
          next(new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found'));
          return;
        }
        const analysis = await service.getLatestAnalysis({
          organizationId: req.organizationAuth.organization.id,
          projectId: getParam(req, 'projectId'),
          findingId: getParam(req, 'findingId'),
        });
        res.status(200).json({ analysis });
      } catch (err) {
        next(err);
      }
    }
  );

  router.post(
    '/analysis',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.FINDING_TRIAGE),
    async (req, res, next) => {
      try {
        if (!req.auth) {
          next(new AuthError(401, 'UNAUTHORIZED', 'Authentication required'));
          return;
        }
        if (!req.organizationAuth) {
          next(new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found'));
          return;
        }
        const body = requestAiAnalysisBodySchema.parse(req.body);
        const analysis = await service.analyzeFinding({
          actorUserId: req.auth.user.id,
          organizationId: req.organizationAuth.organization.id,
          projectId: getParam(req, 'projectId'),
          findingId: getParam(req, 'findingId'),
          additionalContext: body.additionalContext,
        });
        res.status(201).json({ analysis });
      } catch (err) {
        next(err);
      }
    }
  );

  router.get(
    '/suggestions',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.FINDING_READ),
    async (req, res, next) => {
      try {
        if (!req.organizationAuth) {
          next(new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found'));
          return;
        }
        const suggestions = await service.listSuggestions({
          organizationId: req.organizationAuth.organization.id,
          projectId: getParam(req, 'projectId'),
          findingId: getParam(req, 'findingId'),
        });
        res.status(200).json({ suggestions });
      } catch (err) {
        next(err);
      }
    }
  );

  router.get(
    '/suggestions/:suggestionId',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.FINDING_READ),
    async (req, res, next) => {
      try {
        if (!req.organizationAuth) {
          next(new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found'));
          return;
        }
        const suggestion = await service.getSuggestionById({
          organizationId: req.organizationAuth.organization.id,
          projectId: getParam(req, 'projectId'),
          findingId: getParam(req, 'findingId'),
          suggestionId: getParam(req, 'suggestionId'),
        });
        res.status(200).json({ suggestion });
      } catch (err) {
        next(err);
      }
    }
  );

  router.post(
    '/suggestions',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.FINDING_TRIAGE),
    async (req, res, next) => {
      try {
        if (!req.auth) {
          next(new AuthError(401, 'UNAUTHORIZED', 'Authentication required'));
          return;
        }
        if (!req.organizationAuth) {
          next(new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found'));
          return;
        }
        const body = requestRemediationSuggestionBodySchema.parse(req.body);
        const suggestion = await service.generateSuggestion({
          actorUserId: req.auth.user.id,
          organizationId: req.organizationAuth.organization.id,
          projectId: getParam(req, 'projectId'),
          findingId: getParam(req, 'findingId'),
          analysisId: body.analysisId,
          additionalContext: body.additionalContext,
        });
        res.status(201).json({ suggestion });
      } catch (err) {
        next(err);
      }
    }
  );

  router.post(
    '/suggestions/:suggestionId/decision',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.FINDING_TRIAGE),
    async (req, res, next) => {
      try {
        if (!req.auth) {
          next(new AuthError(401, 'UNAUTHORIZED', 'Authentication required'));
          return;
        }
        if (!req.organizationAuth) {
          next(new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found'));
          return;
        }
        const body = decideRemediationSuggestionBodySchema.parse(req.body);
        const suggestion = await service.decideSuggestion({
          actorUserId: req.auth.user.id,
          organizationId: req.organizationAuth.organization.id,
          projectId: getParam(req, 'projectId'),
          findingId: getParam(req, 'findingId'),
          suggestionId: getParam(req, 'suggestionId'),
          patchVersion: body.patchVersion,
          decision: body.decision,
          note: body.note,
        });
        res.status(200).json({ suggestion });
      } catch (err) {
        next(err);
      }
    }
  );

  router.get(
    '/suggestions/:suggestionId/preview',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.FINDING_READ),
    async (req, res, next) => {
      try {
        if (!req.auth || !req.organizationAuth) {
          next(new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found'));
          return;
        }
        const preview = await service.previewSuggestionPatch({
          actorUserId: req.auth.user.id,
          organizationId: req.organizationAuth.organization.id,
          projectId: getParam(req, 'projectId'),
          findingId: getParam(req, 'findingId'),
          suggestionId: getParam(req, 'suggestionId'),
        });
        res.status(200).json({ preview });
      } catch (err) {
        next(err);
      }
    }
  );

  router.post(
    '/suggestions/:suggestionId/apply',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.FINDING_TRIAGE),
    async (req, res, next) => {
      try {
        if (!req.auth) {
          next(new AuthError(401, 'UNAUTHORIZED', 'Authentication required'));
          return;
        }
        if (!req.organizationAuth) {
          next(new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found'));
          return;
        }
        const body = applyRemediationPatchBodySchema.parse(req.body);
        await service.applySuggestionPatch({
          actorUserId: req.auth.user.id,
          organizationId: req.organizationAuth.organization.id,
          projectId: getParam(req, 'projectId'),
          findingId: getParam(req, 'findingId'),
          suggestionId: getParam(req, 'suggestionId'),
          patchVersion: body.patchVersion,
          expectedBaseSha256: body.expectedBaseSha256,
        });
      } catch (err) {
        next(err);
      }
    }
  );

  router.get(
    '/audit',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.FINDING_READ),
    async (req, res, next) => {
      try {
        if (!req.organizationAuth) {
          next(new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found'));
          return;
        }
        const events = await service.listAuditEvents({
          organizationId: req.organizationAuth.organization.id,
          projectId: getParam(req, 'projectId'),
          findingId: getParam(req, 'findingId'),
        });
        res.status(200).json({ events });
      } catch (err) {
        next(err);
      }
    }
  );

  router.get(
    '/github-capability',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.FINDING_READ),
    async (req, res, next) => {
      try {
        if (!req.organizationAuth) {
          next(new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found'));
          return;
        }
        const capability = await prService.getGitHubCapability({
          organizationId: req.organizationAuth.organization.id,
          projectId: getParam(req, 'projectId'),
          findingId: getParam(req, 'findingId'),
        });
        res.status(200).json({ capability });
      } catch (err) {
        next(err);
      }
    }
  );

  router.get(
    '/pull-requests',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.FINDING_READ),
    async (req, res, next) => {
      try {
        if (!req.organizationAuth) {
          next(new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found'));
          return;
        }
        const pullRequests = await prService.listPullRequests({
          organizationId: req.organizationAuth.organization.id,
          projectId: getParam(req, 'projectId'),
          findingId: getParam(req, 'findingId'),
        });
        res.status(200).json({ pullRequests });
      } catch (err) {
        next(err);
      }
    }
  );

  router.post(
    '/suggestions/:suggestionId/create-pr',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.FINDING_TRIAGE),
    async (req, res, next) => {
      try {
        if (!req.auth) {
          next(new AuthError(401, 'UNAUTHORIZED', 'Authentication required'));
          return;
        }
        if (!req.organizationAuth) {
          next(new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found'));
          return;
        }
        const body = createRemediationPrBodySchema.parse(req.body);
        const result = await prService.createRemediationPullRequest({
          actorUserId: req.auth.user.id,
          organizationId: req.organizationAuth.organization.id,
          projectId: getParam(req, 'projectId'),
          findingId: getParam(req, 'findingId'),
          suggestionId: getParam(req, 'suggestionId'),
          patchVersion: body.patchVersion,
          baseBranch: body.baseBranch,
        });
        res.status(result.created ? 201 : 200).json(result);
      } catch (err) {
        next(err);
      }
    }
  );

  return router;
}
