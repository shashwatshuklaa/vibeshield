import { Router, type RequestHandler } from 'express';
import { createAuthenticateMiddleware } from '../../middlewares/authenticate.js';
import { createAuthRateLimiter } from '../../middlewares/auth-rate-limit.js';
import { createVerifyOriginMiddleware } from '../../middlewares/verify-origin.js';
import { createAuthController } from './auth.controller.js';
import { createAuthService, type AuthService } from './auth.service.js';
import type { AuthRuntimeConfig } from './auth.types.js';

export interface AuthRouterDependencies {
  authService?: AuthService;
  config?: AuthRuntimeConfig;
  authRateLimiter?: RequestHandler;
}

/**
 * Creates the authentication router (`/auth/*`) with injectable service/config for testing.
 */
export function createAuthRouter(dependencies: AuthRouterDependencies = {}): Router {
  const router: Router = Router();
  const authService =
    dependencies.authService ?? createAuthService({ config: dependencies.config });
  const controller = createAuthController(authService, dependencies.config);
  const authenticate = createAuthenticateMiddleware(authService);
  const verifyOrigin = createVerifyOriginMiddleware(dependencies.config?.allowedOrigins ?? []);
  const authRateLimiter = dependencies.authRateLimiter ?? createAuthRateLimiter();

  router.post('/register', authRateLimiter, controller.register);
  router.post('/login', authRateLimiter, controller.login);
  router.post('/refresh', authRateLimiter, verifyOrigin, controller.refresh);
  router.get('/me', authenticate, controller.me);
  router.post('/logout', verifyOrigin, controller.logout);

  return router;
}
