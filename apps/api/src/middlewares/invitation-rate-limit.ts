import type { NextFunction, Request, RequestHandler, Response } from 'express';
import { AuthError } from '../modules/auth/auth.types.js';
import { OrganizationError } from '../modules/organizations/organization.types.js';
import { HttpError } from '../utils/http-error.js';

export const DEFAULT_INVITATION_RATE_LIMIT_MAX_REQUESTS = 15;
export const DEFAULT_INVITATION_RATE_LIMIT_WINDOW_MS = 60_000;

export interface InvitationRateLimiterOptions {
  maxRequests?: number;
  windowMs?: number;
  now?: () => number;
}

/**
 * Per-(organizationId, userId) sliding-window rate limiter for organization invitation creation/resend.
 * Must run AFTER `authenticate`, `requireOrgMembership`, and permission enforcement.
 */
export function createInvitationRateLimiter(
  options: InvitationRateLimiterOptions = {}
): RequestHandler {
  const maxRequests = options.maxRequests ?? DEFAULT_INVITATION_RATE_LIMIT_MAX_REQUESTS;
  const windowMs = options.windowMs ?? DEFAULT_INVITATION_RATE_LIMIT_WINDOW_MS;
  const now = options.now ?? (() => Date.now());
  const buckets = new Map<string, number[]>();

  return (req: Request, res: Response, next: NextFunction): void => {
    const userId = req.auth?.user.id;
    if (!userId) {
      next(new AuthError(401, 'UNAUTHORIZED', 'Authentication required'));
      return;
    }

    const organizationId = req.organizationAuth?.organization.id;
    if (!organizationId) {
      next(new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found'));
      return;
    }

    const currentMs = now();
    const cutoffMs = currentMs - windowMs;
    const key = `${organizationId}:${userId}`;
    const timestamps = (buckets.get(key) ?? []).filter((ts) => ts > cutoffMs);

    if (timestamps.length >= maxRequests) {
      const oldest = timestamps[0] ?? currentMs;
      const retryAfterSeconds = Math.max(1, Math.ceil((oldest + windowMs - currentMs) / 1000));
      res.setHeader('Retry-After', String(retryAfterSeconds));
      res.setHeader('X-RateLimit-Limit', String(maxRequests));
      res.setHeader('X-RateLimit-Remaining', '0');
      next(
        new HttpError(
          429,
          'RATE_LIMIT_EXCEEDED',
          'Too many invitation requests. Please wait before sending more invitations.'
        )
      );
      return;
    }

    timestamps.push(currentMs);
    buckets.set(key, timestamps);
    if (buckets.size > 5000) {
      for (const [k, arr] of buckets.entries()) {
        if (arr.every((ts) => ts <= cutoffMs)) {
          buckets.delete(k);
        }
      }
    }

    res.setHeader('X-RateLimit-Limit', String(maxRequests));
    res.setHeader('X-RateLimit-Remaining', String(Math.max(0, maxRequests - timestamps.length)));
    next();
  };
}
