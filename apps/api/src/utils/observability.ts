import type { NextFunction, Request, RequestHandler, Response } from 'express';

const LATENCY_WINDOW_SIZE = 512;
const SLOW_REQUEST_THRESHOLD_MS = 1_000;

export type ApiRouteGroup =
  | 'health'
  | 'auth'
  | 'organizations'
  | 'projects'
  | 'scans'
  | 'findings'
  | 'reports'
  | 'github'
  | 'ci'
  | 'notifications'
  | 'policies'
  | 'ai'
  | 'webhooks'
  | 'other';

export interface ApiObservabilitySnapshot {
  totalRequests: number;
  inFlightRequests: number;
  statusClasses: {
    s2xx: number;
    s3xx: number;
    s4xx: number;
    s5xx: number;
  };
  latencyMs: {
    sampleCount: number;
    avg: number;
    p95: number;
    max: number;
  };
  slowRequestsTotal: number;
  routeGroupCounts: Record<ApiRouteGroup, number>;
}

export interface ApiMetricsRecorder {
  recordRequest(input: { routeGroup: ApiRouteGroup; statusCode: number; durationMs: number }): void;
  incrementInFlight(): void;
  decrementInFlight(): void;
  getSnapshot(): ApiObservabilitySnapshot;
  reset(): void;
}

export function classifyApiRouteGroup(rawPath: string): ApiRouteGroup {
  const path = rawPath.toLowerCase();
  if (path.includes('/health')) return 'health';
  if (path.includes('/webhooks')) return 'webhooks';
  if (path.includes('/auth')) return 'auth';
  if (path.includes('/findings')) return 'findings';
  if (path.includes('/scans')) return 'scans';
  if (path.includes('/reports')) return 'reports';
  if (path.includes('/github')) return 'github';
  if (path.includes('/ci')) return 'ci';
  if (path.includes('/notifications')) return 'notifications';
  if (path.includes('/policies')) return 'policies';
  if (path.includes('/ai')) return 'ai';
  if (path.includes('/projects')) return 'projects';
  if (path.includes('/organizations')) return 'organizations';
  return 'other';
}

export function sanitizePathForLog(rawPath: string): string {
  return rawPath
    .split('?')[0]!
    .replace(/\/[0-9a-f]{24}(?=\/|$)/gi, '/:id')
    .replace(/\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=\/|$)/gi, '/:uuid');
}

export function createApiMetricsRecorder(): ApiMetricsRecorder {
  let totalRequests = 0;
  let inFlightRequests = 0;
  let slowRequestsTotal = 0;
  let s2xx = 0;
  let s3xx = 0;
  let s4xx = 0;
  let s5xx = 0;
  let latencySum = 0;
  let latencyCount = 0;
  let latencyMax = 0;
  const recentLatencies: number[] = [];
  let ringCursor = 0;

  const routeGroupCounts: Record<ApiRouteGroup, number> = {
    health: 0,
    auth: 0,
    organizations: 0,
    projects: 0,
    scans: 0,
    findings: 0,
    reports: 0,
    github: 0,
    ci: 0,
    notifications: 0,
    policies: 0,
    ai: 0,
    webhooks: 0,
    other: 0,
  };

  return {
    incrementInFlight(): void {
      inFlightRequests += 1;
    },
    decrementInFlight(): void {
      inFlightRequests = Math.max(0, inFlightRequests - 1);
    },
    recordRequest({ routeGroup, statusCode, durationMs }): void {
      const safeDuration = Math.max(0, Math.round(durationMs * 100) / 100);
      totalRequests += 1;
      routeGroupCounts[routeGroup] += 1;

      if (statusCode >= 500) {
        s5xx += 1;
      } else if (statusCode >= 400) {
        s4xx += 1;
      } else if (statusCode >= 300) {
        s3xx += 1;
      } else {
        s2xx += 1;
      }

      if (safeDuration >= SLOW_REQUEST_THRESHOLD_MS) {
        slowRequestsTotal += 1;
      }

      latencySum += safeDuration;
      latencyCount += 1;
      if (safeDuration > latencyMax) {
        latencyMax = safeDuration;
      }

      if (recentLatencies.length < LATENCY_WINDOW_SIZE) {
        recentLatencies.push(safeDuration);
      } else {
        recentLatencies[ringCursor] = safeDuration;
        ringCursor = (ringCursor + 1) % LATENCY_WINDOW_SIZE;
      }
    },
    getSnapshot(): ApiObservabilitySnapshot {
      let p95 = 0;
      if (recentLatencies.length > 0) {
        const sorted = [...recentLatencies].sort((a, b) => a - b);
        const idx = Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95));
        p95 = sorted[idx] ?? 0;
      }

      return {
        totalRequests,
        inFlightRequests,
        statusClasses: { s2xx, s3xx, s4xx, s5xx },
        latencyMs: {
          sampleCount: recentLatencies.length,
          avg: latencyCount > 0 ? Math.round((latencySum / latencyCount) * 100) / 100 : 0,
          p95,
          max: latencyMax,
        },
        slowRequestsTotal,
        routeGroupCounts: { ...routeGroupCounts },
      };
    },
    reset(): void {
      totalRequests = 0;
      inFlightRequests = 0;
      slowRequestsTotal = 0;
      s2xx = 0;
      s3xx = 0;
      s4xx = 0;
      s5xx = 0;
      latencySum = 0;
      latencyCount = 0;
      latencyMax = 0;
      recentLatencies.length = 0;
      ringCursor = 0;
      for (const key of Object.keys(routeGroupCounts) as ApiRouteGroup[]) {
        routeGroupCounts[key] = 0;
      }
    },
  };
}

export const defaultApiMetrics = createApiMetricsRecorder();

export interface RequestTelemetryOptions {
  recorder?: ApiMetricsRecorder;
  slowThresholdMs?: number;
  logErrorsAndSlowRequests?: boolean;
  logger?: {
    warn?: (message: string) => void;
    error?: (message: string) => void;
  };
}

/**
 * Records low-cardinality request latency/status metrics and logs slow or 5xx responses
 * without ever capturing authorization headers, cookies, query tokens, or request bodies.
 */
export function createRequestTelemetryMiddleware(
  options: RequestTelemetryOptions = {}
): RequestHandler {
  const recorder = options.recorder ?? defaultApiMetrics;
  const slowThresholdMs = options.slowThresholdMs ?? SLOW_REQUEST_THRESHOLD_MS;
  const logErrorsAndSlow = options.logErrorsAndSlowRequests ?? process.env.NODE_ENV !== 'test';
  const warn = options.logger?.warn ?? ((msg: string) => console.warn(msg));
  const error = options.logger?.error ?? ((msg: string) => console.error(msg));

  return (req: Request, res: Response, next: NextFunction): void => {
    const startNs = process.hrtime.bigint();
    let finalized = false;
    recorder.incrementInFlight();

    const finalize = (): void => {
      if (finalized) {
        return;
      }
      finalized = true;
      recorder.decrementInFlight();

      const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1_000_000;
      const routePath = (req.originalUrl || req.path || '/').split('?')[0] || '/';
      const routeGroup = classifyApiRouteGroup(routePath);
      const statusCode = res.statusCode;

      recorder.recordRequest({
        routeGroup,
        statusCode,
        durationMs: elapsedMs,
      });

      if (logErrorsAndSlow && (statusCode >= 500 || elapsedMs >= slowThresholdMs)) {
        const safePath = sanitizePathForLog(routePath);
        const logLine = JSON.stringify({
          event: statusCode >= 500 ? 'http_server_error' : 'http_slow_request',
          method: req.method,
          path: safePath,
          routeGroup,
          statusCode,
          durationMs: Math.round(elapsedMs * 100) / 100,
        });
        if (statusCode >= 500) {
          error(logLine);
        } else {
          warn(logLine);
        }
      }
    };

    res.once('finish', finalize);
    res.once('close', finalize);
    next();
  };
}
