import { describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import { DatabaseConnectionManager, type MongooseClientLike } from '@vibeshield/database';
import { RedisConnectionManager } from '@vibeshield/queue';
import { createApp } from '../app.js';
import {
  listFindingsQuerySchema,
  listScanOccurrencesQuerySchema,
} from '../modules/findings/finding.schemas.js';
import {
  listInvitationsQuerySchema,
  listMembersQuerySchema,
} from '../modules/organizations/organization.schemas.js';
import {
  classifyApiRouteGroup,
  createApiMetricsRecorder,
  defaultApiMetrics,
  sanitizePathForLog,
} from '../utils/observability.js';

describe('API & Infrastructure Performance & Reliability Tests', () => {
  describe('Bounded pagination schemas', () => {
    it('enforces page <= 10_000 and limit <= 100 across finding and organization query schemas', () => {
      expect(() => listFindingsQuerySchema.parse({ page: 10_001 })).toThrow();
      expect(() => listScanOccurrencesQuerySchema.parse({ page: 10_001 })).toThrow();
      expect(() => listMembersQuerySchema.parse({ page: 10_001 })).toThrow();
      expect(() => listInvitationsQuerySchema.parse({ page: 10_001 })).toThrow();

      expect(listFindingsQuerySchema.parse({ page: '2', limit: '50' })).toEqual({
        page: 2,
        limit: 50,
      });
      expect(listMembersQuerySchema.parse({ page: '3', limit: '25', search: 'alice' })).toEqual({
        page: 3,
        limit: 25,
        search: 'alice',
      });
    });
  });

  describe('Readiness active pings, shutdown drain, and observability metrics', () => {
    it('fails readiness (503) when active database or required Redis ping fails or server is shutting down', async () => {
      const dbDownApp = createApp({
        health: {
          getDatabaseStatus: () => ({ state: 'connected', readyState: 1, isConnected: true }),
          pingDatabase: async () => false,
        },
      });
      const dbDownRes = await request(dbDownApp).get('/api/v1/health/ready');
      expect(dbDownRes.status).toBe(503);
      expect(dbDownRes.body.status).toBe('not_ready');
      expect(dbDownRes.body.checks.database.status).toBe('down');

      const redisDownApp = createApp({
        health: {
          getDatabaseStatus: () => ({ state: 'connected', readyState: 1, isConnected: true }),
          pingDatabase: async () => true,
          getQueueStatus: () => ({
            enabled: true,
            state: 'connected',
            isConnected: true,
            required: true,
          }),
          pingQueue: async () => false,
        },
      });
      const redisDownRes = await request(redisDownApp).get('/api/v1/health/ready');
      expect(redisDownRes.status).toBe(503);
      expect(redisDownRes.body.checks.queue.status).toBe('unavailable');

      let shuttingDown = false;
      const drainApp = createApp({
        health: {
          getDatabaseStatus: () => ({ state: 'connected', readyState: 1, isConnected: true }),
          pingDatabase: async () => true,
          isShuttingDown: () => shuttingDown,
        },
      });
      expect((await request(drainApp).get('/api/v1/health/ready')).status).toBe(200);
      shuttingDown = true;
      expect((await request(drainApp).get('/api/v1/health/ready')).status).toBe(503);
    });

    it('exposes bounded, low-cardinality metrics on /health/metrics without sensitive details', async () => {
      const app = createApp({
        health: {
          getDatabaseStatus: () => ({ state: 'connected', readyState: 1, isConnected: true }),
          getQueueHealth: async () => ({
            queueName: 'vibeshield-v1-scan-jobs',
            redis: { enabled: true, state: 'connected', isConnected: true },
            counts: { waiting: 2, active: 1, delayed: 0, failed: 0, completed: 5 },
          }),
        },
      });

      await request(app).get('/api/v1/health/live');
      const res = await request(app).get('/api/v1/health/metrics');

      expect(res.status).toBe(200);
      expect(res.body.service).toBe('vibeshield-api');
      expect(res.body.api.totalRequests).toBeGreaterThanOrEqual(1);
      expect(res.body.api.latencyMs.sampleCount).toBeGreaterThanOrEqual(1);
      expect(res.body.queue).toEqual({
        queueName: 'vibeshield-v1-scan-jobs',
        redis: { enabled: true, state: 'connected', isConnected: true },
        counts: { waiting: 2, active: 1, delayed: 0, failed: 0, completed: 5 },
      });
    });

    it('classifies mounted sub-router endpoints accurately in routeGroupCounts without falling into other', async () => {
      defaultApiMetrics.reset();
      const app = createApp({
        health: {
          getDatabaseStatus: () => ({ state: 'connected', readyState: 1, isConnected: true }),
        },
      });

      await request(app).post('/api/v1/auth/login').send({});
      await request(app).get('/api/v1/organizations?search=/health');
      await request(app).get('/api/v1/health/live');
      const res = await request(app).get('/api/v1/health/metrics');

      expect(res.status).toBe(200);
      expect(res.body.api.routeGroupCounts.auth).toBe(1);
      expect(res.body.api.routeGroupCounts.organizations).toBe(1);
      expect(res.body.api.routeGroupCounts.health).toBe(1);
      expect(res.body.api.routeGroupCounts.other).toBe(0);
    });

    it('normalizes ObjectIds and UUIDs in log paths and classifies route groups with fixed cardinality', () => {
      expect(
        sanitizePathForLog(
          '/organizations/507f1f77bcf86cd799439011/projects/550e8400-e29b-41d4-a716-446655440000/scans?token=secret'
        )
      ).toBe('/organizations/:id/projects/:uuid/scans');

      expect(classifyApiRouteGroup('/api/v1/organizations/123/scans')).toBe('scans');
      expect(classifyApiRouteGroup('/api/v1/organizations/123/findings')).toBe('findings');
      expect(classifyApiRouteGroup('/api/v1/auth/login')).toBe('auth');

      const recorder = createApiMetricsRecorder();
      recorder.recordRequest({ routeGroup: 'scans', statusCode: 201, durationMs: 42.5 });
      recorder.recordRequest({ routeGroup: 'scans', statusCode: 500, durationMs: 1250 });
      const snap = recorder.getSnapshot();
      expect(snap.totalRequests).toBe(2);
      expect(snap.statusClasses).toEqual({ s2xx: 1, s3xx: 0, s4xx: 0, s5xx: 1 });
      expect(snap.slowRequestsTotal).toBe(1);
      expect(snap.latencyMs.max).toBe(1250);
    });
  });

  describe('Database and Redis ping timeout safety', () => {
    it('returns false when MongoDB admin ping stalls past timeout', async () => {
      const client: MongooseClientLike = {
        connect: vi.fn(async () => undefined),
        disconnect: vi.fn(async () => undefined),
        connection: {
          readyState: 1,
          db: {
            admin: () => ({
              ping: () => new Promise(() => undefined),
            }),
          },
        },
      };
      const manager = new DatabaseConnectionManager({ client, logger: {} });
      await expect(manager.ping(30)).resolves.toBe(false);
    });

    it('returns false when Redis ping stalls past timeout', async () => {
      const manager = new RedisConnectionManager({
        logger: {},
        createClient: () =>
          ({
            status: 'ready',
            on: vi.fn(),
            connect: vi.fn(async () => undefined),
            ping: vi.fn(async () => 'PONG'),
            set: vi.fn(async () => 'OK'),
            quit: vi.fn(async () => 'OK'),
            disconnect: vi.fn(),
          }) as never,
      });
      await manager.connect({ url: 'redis://127.0.0.1:6379/0' });
      // Override ping on connected client to simulate half-open socket stall
      const internalClient = manager.getQueueClient();
      internalClient.ping = () => new Promise(() => undefined);
      await expect(manager.ping(30)).resolves.toBe(false);
      await manager.disconnect();
    });
  });
});
