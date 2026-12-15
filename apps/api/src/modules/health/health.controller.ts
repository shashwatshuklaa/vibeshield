import type { Request, Response } from 'express';
import {
  getDatabaseStatus,
  type DatabaseConnectionState,
  type DatabaseConnectionStatus,
} from '@vibeshield/database';
import type {
  QueueHealthSummary,
  RedisConnectionState,
  RedisConnectionStatus,
} from '@vibeshield/queue';
import {
  defaultApiMetrics,
  type ApiMetricsRecorder,
  type ApiObservabilitySnapshot,
} from '../../utils/observability.js';

export interface HealthCheckResponse {
  status: 'ok';
  service: 'vibeshield-api';
  timestamp: string;
  uptime: number;
  environment: string;
  version: string;
}

export type QueueReadinessStatus = 'disabled' | 'connected' | 'unavailable' | 'not_initialized';

export interface ReadinessCheckResponse {
  status: 'ready' | 'not_ready';
  service: 'vibeshield-api';
  timestamp: string;
  checks: {
    database: {
      status: 'up' | 'down';
      state: DatabaseConnectionState;
    };
    queue: {
      status: QueueReadinessStatus;
      state: RedisConnectionState;
      required: boolean;
    };
  };
}

export interface HealthMetricsResponse {
  service: 'vibeshield-api';
  timestamp: string;
  uptimeSeconds: number;
  processMemoryBytes: {
    rss: number;
    heapUsed: number;
    heapTotal: number;
  };
  api: ApiObservabilitySnapshot;
  queue: QueueHealthSummary | null;
}

export interface HealthDependencies {
  getDatabaseStatus?: () => DatabaseConnectionStatus;
  pingDatabase?: () => Promise<boolean>;
  getQueueStatus?: () => RedisConnectionStatus & { required?: boolean };
  pingQueue?: () => Promise<boolean>;
  getQueueHealth?: () => Promise<QueueHealthSummary | null>;
  isShuttingDown?: () => boolean;
  metricsRecorder?: ApiMetricsRecorder;
}

/**
 * Liveness handler indicating process operability.
 * Explicitly independent of MongoDB availability.
 */
export function getLivenessStatus(_req: Request, res: Response): void {
  const response: HealthCheckResponse = {
    status: 'ok',
    service: 'vibeshield-api',
    timestamp: new Date().toISOString(),
    uptime: Math.floor(process.uptime()),
    environment: process.env.NODE_ENV || 'development',
    version: '0.1.0',
  };

  res.status(200).json(response);
}

/**
 * Backward-compatible alias for the root `/health` endpoint.
 */
export const getHealthStatus = getLivenessStatus;

/**
 * Creates a readiness check handler verifying MongoDB and required Redis connectivity
 * and failing closed while the server is draining during graceful shutdown.
 */
export function createReadinessHandler(
  dependencies: HealthDependencies = {}
): (_req: Request, res: Response) => Promise<void> {
  const resolveDatabaseStatus = dependencies.getDatabaseStatus ?? getDatabaseStatus;
  const resolveQueueStatus = dependencies.getQueueStatus;
  const pingDatabaseFn = dependencies.pingDatabase;
  const pingQueueFn = dependencies.pingQueue;
  const isShuttingDown = dependencies.isShuttingDown;

  return async (_req: Request, res: Response): Promise<void> => {
    if (isShuttingDown?.()) {
      res.status(503).json({
        status: 'not_ready',
        service: 'vibeshield-api',
        timestamp: new Date().toISOString(),
        checks: {
          database: {
            status: 'down',
            state: 'disconnecting',
          },
          queue: {
            status: 'unavailable',
            state: 'disconnecting',
            required: false,
          },
        },
      } satisfies ReadinessCheckResponse);
      return;
    }

    let dbState: DatabaseConnectionState = 'disconnected';
    let isDbConnected = false;

    try {
      const dbStatus = resolveDatabaseStatus();
      dbState = dbStatus.state;
      isDbConnected = dbStatus.isConnected;
      if (isDbConnected && pingDatabaseFn) {
        const pingOk = await pingDatabaseFn().catch(() => false);
        if (!pingOk) {
          isDbConnected = false;
          dbState = 'disconnected';
        }
      }
    } catch {
      dbState = 'disconnected';
      isDbConnected = false;
    }

    let queueCheckStatus: QueueReadinessStatus = 'disabled';
    let queueConnectionState: RedisConnectionState = 'disabled';
    let queueRequired = false;

    if (resolveQueueStatus) {
      try {
        const qStatus = resolveQueueStatus();
        queueRequired = Boolean(qStatus.required);
        if (!qStatus.enabled) {
          queueCheckStatus = 'disabled';
          queueConnectionState = 'disabled';
        } else if (qStatus.isConnected) {
          if (pingQueueFn) {
            const pingOk = await pingQueueFn().catch(() => false);
            if (pingOk) {
              queueCheckStatus = 'connected';
              queueConnectionState = qStatus.state;
            } else {
              queueCheckStatus = 'unavailable';
              queueConnectionState = 'unavailable';
            }
          } else {
            queueCheckStatus = 'connected';
            queueConnectionState = qStatus.state;
          }
        } else if (qStatus.state === 'not_initialized') {
          queueCheckStatus = 'not_initialized';
          queueConnectionState = 'not_initialized';
        } else {
          queueCheckStatus = 'unavailable';
          queueConnectionState = qStatus.state;
        }
      } catch {
        queueCheckStatus = 'unavailable';
        queueConnectionState = 'unavailable';
      }
    }

    const queueBlocksReadiness = queueRequired && queueCheckStatus !== 'connected';
    const isOverallReady = isDbConnected && !queueBlocksReadiness;

    const response: ReadinessCheckResponse = {
      status: isOverallReady ? 'ready' : 'not_ready',
      service: 'vibeshield-api',
      timestamp: new Date().toISOString(),
      checks: {
        database: {
          status: isDbConnected ? 'up' : 'down',
          state: dbState,
        },
        queue: {
          status: queueCheckStatus,
          state: queueConnectionState,
          required: queueRequired,
        },
      },
    };

    res.status(isOverallReady ? 200 : 503).json(response);
  };
}

/**
 * Exposes non-sensitive in-process API latency/error metrics and queue depth summary.
 */
export function createMetricsHandler(
  dependencies: HealthDependencies = {}
): (_req: Request, res: Response) => Promise<void> {
  const recorder = dependencies.metricsRecorder ?? defaultApiMetrics;
  const getQueueHealth = dependencies.getQueueHealth;

  return async (_req: Request, res: Response): Promise<void> => {
    const mem = process.memoryUsage();
    let queue: QueueHealthSummary | null = null;
    if (getQueueHealth) {
      queue = await getQueueHealth().catch(() => null);
    }

    const payload: HealthMetricsResponse = {
      service: 'vibeshield-api',
      timestamp: new Date().toISOString(),
      uptimeSeconds: Math.floor(process.uptime()),
      processMemoryBytes: {
        rss: mem.rss,
        heapUsed: mem.heapUsed,
        heapTotal: mem.heapTotal,
      },
      api: recorder.getSnapshot(),
      queue,
    };

    res.status(200).json(payload);
  };
}
