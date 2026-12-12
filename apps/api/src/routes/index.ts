import { Router } from 'express';
import { createAuthRouter, type AuthRouterDependencies } from '../modules/auth/auth.routes.js';
import { createCiRunnerRouter } from '../modules/ci/ci.routes.js';
import type { CiService } from '../modules/ci/ci.service.js';
import type { HealthDependencies } from '../modules/health/health.controller.js';
import { createHealthRouter } from '../modules/health/health.routes.js';
import {
  createOrganizationRouter,
  type OrganizationRouterDependencies,
} from '../modules/organizations/organization.routes.js';

export interface ApiRouterDependencies {
  health?: HealthDependencies;
  auth?: AuthRouterDependencies;
  organizations?: OrganizationRouterDependencies;
  ciService?: CiService;
}

/**
 * Creates the versioned API router with optional dependency overrides for testing.
 */
export function createApiRouter(dependencies: ApiRouterDependencies = {}): Router {
  const router: Router = Router();

  // Mount module routes
  router.use(createHealthRouter(dependencies.health));
  router.use('/auth', createAuthRouter(dependencies.auth));
  router.use('/organizations', createOrganizationRouter(dependencies.organizations));
  router.use('/ci', createCiRunnerRouter({ ciService: dependencies.ciService }));

  return router;
}

export const apiRouter: Router = createApiRouter();
