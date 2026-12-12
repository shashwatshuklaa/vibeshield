import { Router, type RequestHandler } from 'express';
import {
  GitHubInstallationModel,
  IntegrationAuditActionValue,
  IntegrationAuditLogModel,
  isValidObjectId,
} from '@vibeshield/database';
import type { GitHubRuntimeConfig } from '../../config/env.js';
import { requireOrganizationPermission } from '../../middlewares/authorize-organization.js';
import { OrganizationPermission } from '../organizations/organization.permissions.js';
import { OrganizationError } from '../organizations/organization.types.js';
import { createGitHubClient, type GitHubClient } from './github.client.js';
import { createGitHubController } from './github.controller.js';
import { createGitHubService, type GitHubService } from './github.service.js';
import { GitHubError, hasRemediationWritePermissions } from './github.types.js';
import { createGitHubRepositoryConnectionController } from './github-connection.controller.js';
import {
  createGitHubRepositoryConnectionService,
  type GitHubRepositoryConnectionService,
} from './github-connection.service.js';

export interface GitHubRouterDependencies {
  githubService?: GitHubService;
  repositoryConnectionService?: GitHubRepositoryConnectionService;
  githubConfig?: GitHubRuntimeConfig | null;
  githubClient?: GitHubClient | null;
  requireOrgMembership: RequestHandler;
}

/**
 * Creates the organization-scoped GitHub App integration router (`/:organizationId/github/*`).
 */
export function createGitHubRouter(dependencies: GitHubRouterDependencies): Router {
  const router: Router = Router({ mergeParams: true });
  const githubService =
    dependencies.githubService ?? createGitHubService({ config: dependencies.githubConfig });
  const repositoryConnectionService =
    dependencies.repositoryConnectionService ??
    createGitHubRepositoryConnectionService({ config: dependencies.githubConfig });
  const controller = createGitHubController(githubService);
  const connectionController = createGitHubRepositoryConnectionController(
    repositoryConnectionService
  );
  const { requireOrgMembership } = dependencies;

  router.post(
    '/installations/start',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.GITHUB_INTEGRATION_MANAGE),
    controller.startInstallation
  );
  router.post(
    '/installations/authorize-list',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.GITHUB_INTEGRATION_MANAGE),
    controller.discoverUserInstallations
  );
  router.post(
    '/installations/complete',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.GITHUB_INTEGRATION_MANAGE),
    controller.completeInstallation
  );
  router.get(
    '/installations',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.GITHUB_INTEGRATION_READ),
    controller.listInstallations
  );
  router.get(
    '/repositories',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.GITHUB_INTEGRATION_READ),
    controller.listRepositories
  );
  router.get(
    '/connections',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.GITHUB_INTEGRATION_READ),
    connectionController.listByOrganization
  );

  router.post(
    '/installations/:installationRecordId/upgrade-permissions',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.GITHUB_INTEGRATION_MANAGE),
    async (req, res, next) => {
      try {
        if (!req.auth || !req.organizationAuth) {
          next(new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found'));
          return;
        }
        const rawId = req.params.installationRecordId;
        const installationRecordId = Array.isArray(rawId) ? (rawId[0] ?? '') : (rawId ?? '');
        if (!isValidObjectId(installationRecordId)) {
          throw new GitHubError(400, 'VALIDATION_ERROR', 'Invalid installationRecordId');
        }
        const inst = await GitHubInstallationModel.findOne({
          _id: installationRecordId,
          organizationId: req.organizationAuth.organization.id,
          isActive: true,
        }).lean();
        if (!inst) {
          throw new GitHubError(404, 'INSTALLATION_NOT_FOUND', 'GitHub installation not found');
        }
        const upgradeUrl = `https://github.com/settings/installations/${inst.githubInstallationId}`;
        await IntegrationAuditLogModel.create({
          organizationId: req.organizationAuth.organization.id,
          projectId: null,
          actorType: 'USER',
          actorUserId: req.auth.user.id,
          action: IntegrationAuditActionValue.INSTALLATION_CONNECTED,
          githubInstallationId: inst.githubInstallationId,
          githubRepositoryId: null,
          metadata: { event: 'WRITE_PERMISSION_UPGRADE_INITIATED' },
          createdAt: new Date(),
        });
        res.status(200).json({
          upgradeUrl,
          requestedPermissions: { contents: 'write', pull_requests: 'write' },
          reason:
            'contents:write and pull_requests:write are required to create dedicated remediation branches and pull requests from approved AI patches.',
        });
      } catch (err) {
        next(err);
      }
    }
  );

  router.post(
    '/installations/:installationRecordId/sync-permissions',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.GITHUB_INTEGRATION_MANAGE),
    async (req, res, next) => {
      try {
        if (!req.auth || !req.organizationAuth) {
          next(new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found'));
          return;
        }
        const rawId = req.params.installationRecordId;
        const installationRecordId = Array.isArray(rawId) ? (rawId[0] ?? '') : (rawId ?? '');
        if (!isValidObjectId(installationRecordId)) {
          throw new GitHubError(400, 'VALIDATION_ERROR', 'Invalid installationRecordId');
        }
        const client =
          dependencies.githubClient !== undefined
            ? dependencies.githubClient
            : dependencies.githubConfig
              ? createGitHubClient({ config: dependencies.githubConfig })
              : null;
        if (!client) {
          throw new GitHubError(
            503,
            'GITHUB_INTEGRATION_NOT_CONFIGURED',
            'GitHub integration is not configured on this server'
          );
        }
        const inst = await GitHubInstallationModel.findOne({
          _id: installationRecordId,
          organizationId: req.organizationAuth.organization.id,
          isActive: true,
        }).lean();
        if (!inst) {
          throw new GitHubError(404, 'INSTALLATION_NOT_FOUND', 'GitHub installation not found');
        }
        const live = await client.getAppInstallation(inst.githubInstallationId);
        await GitHubInstallationModel.updateOne(
          { _id: installationRecordId, organizationId: req.organizationAuth.organization.id },
          {
            $set: {
              grantedPermissions: live.grantedPermissions,
              lastSyncedAt: new Date(),
            },
          }
        );
        res.status(200).json({
          grantedPermissions: live.grantedPermissions,
          writeSupported: hasRemediationWritePermissions(live.grantedPermissions),
        });
      } catch (err) {
        next(err);
      }
    }
  );

  return router;
}
