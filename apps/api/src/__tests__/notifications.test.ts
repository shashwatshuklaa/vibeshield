import express from 'express';
import request from 'supertest';
import { describe, expect, it, vi } from 'vitest';
import {
  emitOrganizationSecurityNotifications,
  sanitizeNotificationText,
} from '@vibeshield/database';
import { Severity } from '@vibeshield/types';
import {
  computeWebhookSignature,
  createNoopNotificationEmailProvider,
  deliverSignedWebhook,
  isBlockedIpAddress,
  validateWebhookDestinationUrl,
} from '../modules/notifications/notification-delivery.js';
import { createNotificationRouter } from '../modules/notifications/notification.routes.js';
import type { NotificationService } from '../modules/notifications/notification.service.js';
import { errorHandler } from '../middlewares/error-handler.js';

describe('Security Notifications — Unit, SSRF & RBAC Tests', () => {
  it('redacts GitHub tokens and secrets in notification text', () => {
    const raw = 'Scan failed with token ghp_1234567890abcdef1234567890abcdef1234';
    const sanitized = sanitizeNotificationText(raw, 200);
    expect(sanitized).not.toContain('ghp_1234567890abcdef1234567890abcdef1234');
    expect(sanitized).toContain('[REDACTED');
  });

  it('blocks private, loopback, link-local, and DNS-rebound webhook destinations', async () => {
    expect(isBlockedIpAddress('127.0.0.1')).toBe(true);
    expect(isBlockedIpAddress('10.0.0.1')).toBe(true);
    expect(isBlockedIpAddress('172.16.0.5')).toBe(true);
    expect(isBlockedIpAddress('192.168.1.10')).toBe(true);
    expect(isBlockedIpAddress('169.254.169.254')).toBe(true);
    expect(isBlockedIpAddress('::1')).toBe(true);
    expect(isBlockedIpAddress('::ffff:127.0.0.1')).toBe(true);
    expect(isBlockedIpAddress('93.184.216.34')).toBe(false);

    await expect(validateWebhookDestinationUrl('http://example.com/hook')).rejects.toThrow(
      /HTTPS/i
    );
    await expect(validateWebhookDestinationUrl('https://localhost/hook')).rejects.toThrow(
      /not permitted/i
    );
    await expect(
      validateWebhookDestinationUrl('https://user:pass@example.com/hook')
    ).rejects.toThrow(/credentials/i);
    await expect(
      validateWebhookDestinationUrl('https://169.254.169.254/latest/meta-data')
    ).rejects.toThrow(/blocked/i);

    // DNS rebinding simulation: hostname resolves to private IP
    await expect(
      validateWebhookDestinationUrl('https://rebind.example.com/hook', {
        lookupHostname: async () => [{ address: '10.10.0.5', family: 4 }],
      })
    ).rejects.toThrow(/blocked/i);

    const okUrl = await validateWebhookDestinationUrl('https://hooks.example.com/vs', {
      lookupHostname: async () => [{ address: '93.184.216.34', family: 4 }],
    });
    expect(okUrl.hostname).toBe('hooks.example.com');
  });

  it('signs webhook payloads with HMAC-SHA256 and rejects 3xx redirects', async () => {
    const fetchRedirect = vi.fn(
      async () => new Response(null, { status: 302 })
    ) as unknown as typeof fetch;

    const redirectRes = await deliverSignedWebhook({
      url: 'https://hooks.example.com/vs',
      signingSecret: 'whsec_test_secret_1234',
      organizationId: 'org-1',
      eventId: 'evt_1',
      eventType: 'SCAN_FAILED',
      severity: Severity.HIGH,
      title: 'Scan failed',
      message: 'Scanner failed',
      targetHref: '/scans/1',
      lookupHostname: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: fetchRedirect,
    });
    expect(redirectRes.delivered).toBe(false);
    expect(redirectRes.error).toMatch(/redirect/i);

    let capturedHeaders: Record<string, string> = {};
    let capturedBody = '';
    const fetchOk = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
      capturedHeaders = (init?.headers ?? {}) as Record<string, string>;
      capturedBody = String(init?.body ?? '');
      return new Response('ok', { status: 200 });
    }) as unknown as typeof fetch;

    const now = new Date('2026-12-12T12:00:00.000Z');
    const okRes = await deliverSignedWebhook({
      url: 'https://hooks.example.com/vs',
      signingSecret: 'whsec_test_secret_1234',
      organizationId: 'org-1',
      eventId: 'evt_2',
      eventType: 'CRITICAL_HIGH_FINDINGS',
      severity: Severity.CRITICAL,
      title: 'Critical finding',
      message: '1 critical finding detected',
      targetHref: '/scans/2',
      now,
      lookupHostname: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: fetchOk,
    });

    expect(okRes.delivered).toBe(true);
    const expectedSig = computeWebhookSignature(
      'whsec_test_secret_1234',
      Math.floor(now.getTime() / 1000),
      'evt_2',
      capturedBody
    );
    expect(capturedHeaders['X-VibeShield-Signature']).toBe(expectedSig);
    expect(capturedHeaders['X-VibeShield-Event-Id']).toBe('evt_2');
  });

  it('never claims email delivery when no email provider is configured', async () => {
    const provider = createNoopNotificationEmailProvider();
    const res = await provider.sendNotificationEmail({
      toEmail: 'user@example.com',
      organizationId: 'org-1',
      eventId: 'evt-1',
      eventType: 'SCAN_COMPLETED',
      severity: Severity.INFO,
      title: 'Done',
      message: 'Scan done',
      targetHref: '/scans/1',
    });
    expect(res.delivered).toBe(false);
    expect(res.mode).toBe('not_configured');
  });

  it('never throws from emitOrganizationSecurityNotifications even on invalid input or DB errors', async () => {
    const res = await emitOrganizationSecurityNotifications({
      organizationId: 'invalid-org-id',
      eventType: 'SCAN_COMPLETED',
      category: 'SCANS',
      severity: Severity.INFO,
      priority: 'LOW',
      title: 'Done',
      message: 'Done',
      deduplicationKey: 'k1',
    });
    expect(res).toEqual({ createdCount: 0, outboxCount: 0 });
  });

  it('enforces RBAC on notification and webhook routes', async () => {
    const orgId = '507f1f77bcf86cd799439011';
    let currentRole: 'OWNER' | 'ADMIN' | 'MEMBER' | 'VIEWER' = 'VIEWER';

    const mockService: NotificationService = {
      listNotifications: vi.fn(async () => ({
        notifications: [],
        pagination: { page: 1, limit: 20, total: 0, totalPages: 0 },
      })),
      getUnreadCount: vi.fn(async () => 2),
      markNotificationRead: vi.fn(),
      markAllNotificationsRead: vi.fn(async () => 2),
      getPreferences: vi.fn(),
      updatePreferences: vi.fn(),
      listWebhooks: vi.fn(async () => []),
      createWebhook: vi.fn(async () => ({
        webhook: {
          id: 'wh-1',
          organizationId: orgId,
          name: 'SIEM',
          url: 'https://hooks.example.com/vs',
          signingSecretPreview: '••••1234',
          enabled: true,
          eventTypes: ['SCAN_FAILED'],
          minimumSeverity: Severity.HIGH,
          failureCount: 0,
          lastDeliveryAt: null,
          lastDeliveryStatus: null,
          lastError: null,
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
        },
        oneTimeSigningSecret: 'whsec_secret_1234',
      })),
      updateWebhook: vi.fn(),
      listWebhookDeliveries: vi.fn(async () => []),
    };

    const app = express();
    app.use(express.json());
    app.use((req, _res, next) => {
      req.auth = {
        user: {
          id: '507f1f77bcf86cd799439099',
          email: 'u@test.com',
          displayName: 'User',
          createdAt: new Date(),
        },
        sessionId: 'sess-1',
      };
      next();
    });
    const requireOrgMembership: express.RequestHandler = (req, _res, next) => {
      req.organizationAuth = {
        organization: { id: orgId, name: 'Org', slug: 'org' },
        membership: { id: 'm1', role: currentRole, status: 'ACTIVE' },
      };
      next();
    };
    app.use(
      '/organizations/:organizationId/notifications',
      createNotificationRouter({ requireOrgMembership, notificationService: mockService })
    );
    app.use(errorHandler);

    // VIEWER can read own notifications & unread count
    expect(
      (await request(app).get(`/organizations/${orgId}/notifications/unread-count`)).status
    ).toBe(200);

    // VIEWER & MEMBER cannot manage webhooks
    for (const role of ['VIEWER', 'MEMBER'] as const) {
      currentRole = role;
      expect(
        (await request(app).get(`/organizations/${orgId}/notifications/webhooks`)).status
      ).toBe(403);
      expect(
        (
          await request(app)
            .post(`/organizations/${orgId}/notifications/webhooks`)
            .send({
              name: 'SIEM',
              url: 'https://hooks.example.com/vs',
              eventTypes: ['SCAN_FAILED'],
              minimumSeverity: Severity.HIGH,
              enabled: true,
            })
        ).status
      ).toBe(403);
    }

    // OWNER can create webhook and receives oneTimeSigningSecret
    currentRole = 'OWNER';
    const createRes = await request(app)
      .post(`/organizations/${orgId}/notifications/webhooks`)
      .send({
        name: 'SIEM',
        url: 'https://hooks.example.com/vs',
        eventTypes: ['SCAN_FAILED'],
        minimumSeverity: Severity.HIGH,
        enabled: true,
      });
    expect(createRes.status).toBe(201);
    expect(createRes.body.oneTimeSigningSecret).toBe('whsec_secret_1234');
  });
});
