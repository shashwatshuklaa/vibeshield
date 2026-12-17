import type { NextFunction, Request, RequestHandler, Response } from 'express';
import { HttpError } from '../utils/http-error.js';

export const DEFAULT_AUTH_RATE_LIMIT_MAX_REQUESTS = 60;
export const DEFAULT_AUTH_RATE_LIMIT_WINDOW_MS = 60_000;

export interface AuthRateLimiterOptions {
  maxRequests?: number;
  windowMs?: number;
  now?: () => number;
  keyPrefix?: string;
}

/**
 * In-memory per-IP sliding-window rate limiter for unauthenticated `/auth/*` endpoints
 * (`/login`, `/register`, `/refresh`) to mitigate credential stuffing and registration spam.
 * Relies on Express `trust proxy` configuration for `req.ip` behind Nginx/TLS proxies.
 */
export function createAuthRateLimiter(options: AuthRateLimiterOptions = {}): RequestHandler {
  const maxRequests = options.maxRequests ?? DEFAULT_AUTH_RATE_LIMIT_MAX_REQUESTS;
  const windowMs = options.windowMs ?? DEFAULT_AUTH_RATE_LIMIT_WINDOW_MS;
  const now = options.now ?? (() => Date.now());
  const keyPrefix = options.keyPrefix ?? 'auth';
  const buckets = new Map<string, number[]>();

  return (req: Request, res: Response, next: NextFunction): void => {
    const clientIp = req.ip || req.socket.remoteAddress || 'unknown';
    const currentMs = now();
    const cutoffMs = currentMs - windowMs;
    const key = `${keyPrefix}:${clientIp}`;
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
          'Too many authentication requests. Please try again later.'
        )
      );
      return;
    }

    timestamps.push(currentMs);
    buckets.set(key, timestamps);
    if (buckets.size > 5000) {
      for (const [bucketKey, arr] of buckets.entries()) {
        if (arr.every((ts) => ts <= cutoffMs)) {
          buckets.delete(bucketKey);
        }
      }
    }

    res.setHeader('X-RateLimit-Limit', String(maxRequests));
    res.setHeader('X-RateLimit-Remaining', String(Math.max(0, maxRequests - timestamps.length)));
    next();
  };
}
