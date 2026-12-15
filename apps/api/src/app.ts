import express, { type Express, type RequestHandler } from 'express';
import cookieParser from 'cookie-parser';
import helmet from 'helmet';
import type { AiRuntimeConfig, GitHubRuntimeConfig } from './config/env.js';
import type { AuthRouterDependencies } from './modules/auth/auth.routes.js';
import type { AuthRuntimeConfig } from './modules/auth/auth.types.js';
import type { GitHubService } from './modules/github/github.service.js';
import type { GitHubRepositoryConnectionService } from './modules/github/github-connection.service.js';
import { createGitHubWebhookRouter } from './modules/github/github-webhook.routes.js';
import type { GitHubWebhookService } from './modules/github/github-webhook.service.js';
import type { HealthDependencies } from './modules/health/health.controller.js';
import type { OrganizationRouterDependencies } from './modules/organizations/organization.routes.js';
import type { SecurityPostureService } from './modules/organizations/organization-posture.service.js';
import type { ProjectService } from './modules/projects/project.service.js';
import type { ScanService } from './modules/scans/scan.service.js';
import type { FindingService } from './modules/findings/finding.service.js';
import type { AiRemediationService } from './modules/ai/ai-remediation.service.js';
import type { RemediationPrService } from './modules/ai/remediation-pr.service.js';
import { createApiRouter } from './routes/index.js';
import { notFoundHandler } from './middlewares/not-found.js';
import { errorHandler } from './middlewares/error-handler.js';
import { createRequestTelemetryMiddleware } from './utils/observability.js';

export interface CreateAppOptions {
  apiPrefix?: string;
  bodyLimit?: string;
  webhookBodyLimit?: string;
  health?: HealthDependencies;
  auth?: AuthRouterDependencies;
  authConfig?: AuthRuntimeConfig;
  organizations?: OrganizationRouterDependencies;
  projectService?: ProjectService;
  githubService?: GitHubService;
  repositoryConnectionService?: GitHubRepositoryConnectionService;
  webhookService?: GitHubWebhookService;
  githubConfig?: GitHubRuntimeConfig | null;
  /** Optional scan service override — primarily for testing. */
  scanService?: ScanService;
  /** Optional scan creation rate limiter middleware override. */
  scanCreateRateLimiter?: RequestHandler;
  /** Optional finding service override — primarily for testing. */
  findingService?: FindingService;
  /** Optional organization security posture service override — primarily for testing. */
  securityPostureService?: SecurityPostureService;
  /** Optional AI remediation service override — primarily for testing. */
  aiRemediationService?: AiRemediationService;
  /** Optional remediation PR service override — primarily for testing. */
  remediationPrService?: RemediationPrService;
  /** Optional AI runtime config. */
  aiConfig?: AiRuntimeConfig | null;
}

/**
 * Creates and configures the Express application instance.
 * Decoupled from network port listening and database connection for fast integration testing.
 */
export function createApp(options: CreateAppOptions = {}): Express {
  const {
    apiPrefix = '/api/v1',
    bodyLimit = '1mb',
    webhookBodyLimit,
    health,
    auth,
    authConfig,
    organizations,
    projectService,
    githubService,
    repositoryConnectionService,
    webhookService,
    githubConfig,
    scanService,
    scanCreateRateLimiter,
    findingService,
    securityPostureService,
    aiRemediationService,
    remediationPrService,
    aiConfig,
  } = options;
  const app = express();
  app.set('trust proxy', 1);

  // 1. Security Headers and Request Telemetry
  app.use(helmet());
  app.use(createRequestTelemetryMiddleware());

  // 2. Scoped GitHub Webhook Router BEFORE global express.json() so X-Hub-Signature-256
  // is verified strictly against exact raw request bytes without re-serialization
  app.use(
    `${apiPrefix}/webhooks`,
    createGitHubWebhookRouter({
      webhookService,
      githubConfig,
      webhookBodyLimit,
    })
  );

  // 3. Request body and cookie parsing with strict payload limit for all standard JSON routes
  app.use(express.json({ limit: bodyLimit }));
  app.use(cookieParser());

  // 3. Root service info endpoint
  app.get('/', (_req, res) => {
    res.status(200).json({
      name: 'VibeShield API',
      status: 'operational',
      version: '0.1.0',
      docs: `${apiPrefix}/health`,
    });
  });

  // 4. API v1 routes
  const resolvedAuthDeps = auth ?? (authConfig ? { config: authConfig } : undefined);
  const resolvedOrgDeps: OrganizationRouterDependencies | undefined = organizations
    ? {
        ...organizations,
        ...(projectService && !organizations.projectService ? { projectService } : {}),
        ...(githubService && !organizations.githubService ? { githubService } : {}),
        ...(repositoryConnectionService && !organizations.repositoryConnectionService
          ? { repositoryConnectionService }
          : {}),
        ...(githubConfig !== undefined && organizations.githubConfig === undefined
          ? { githubConfig }
          : {}),
        ...(scanService && !organizations.scanService ? { scanService } : {}),
        ...(scanCreateRateLimiter && !organizations.scanCreateRateLimiter
          ? { scanCreateRateLimiter }
          : {}),
        ...(findingService && !organizations.findingService ? { findingService } : {}),
        ...(securityPostureService && !organizations.securityPostureService
          ? { securityPostureService }
          : {}),
        ...(aiRemediationService && !organizations.aiRemediationService
          ? { aiRemediationService }
          : {}),
        ...(remediationPrService && !organizations.remediationPrService
          ? { remediationPrService }
          : {}),
        ...(aiConfig !== undefined && organizations.aiConfig === undefined ? { aiConfig } : {}),
      }
    : resolvedAuthDeps ||
        projectService ||
        githubService ||
        repositoryConnectionService ||
        githubConfig !== undefined ||
        scanService ||
        scanCreateRateLimiter ||
        findingService ||
        securityPostureService ||
        aiRemediationService ||
        remediationPrService ||
        aiConfig !== undefined
      ? {
          authService: resolvedAuthDeps?.authService,
          authConfig: resolvedAuthDeps?.config,
          projectService,
          githubService,
          repositoryConnectionService,
          githubConfig,
          scanService,
          scanCreateRateLimiter,
          findingService,
          securityPostureService,
          aiRemediationService,
          remediationPrService,
          aiConfig,
        }
      : undefined;

  app.use(
    apiPrefix,
    createApiRouter({
      health,
      auth: resolvedAuthDeps,
      organizations: resolvedOrgDeps,
    })
  );

  // 5. 404 Handler for unmatched routes
  app.use(notFoundHandler);

  // 6. Centralized Error Handler (must be registered last with 4 arguments)
  app.use(errorHandler);

  return app;
}
