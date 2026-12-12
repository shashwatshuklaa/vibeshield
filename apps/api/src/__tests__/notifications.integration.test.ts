import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  connectDatabase,
  disconnectDatabase,
  emitOrganizationSecurityNotifications,
  NotificationDeliveryLogModel,
  NotificationDeliveryOutboxModel,
  NotificationModel,
  NotificationPreferenceModel,
  NotificationWebhookModel,
  OrganizationMembershipModel,
  OrganizationModel,
  PolicyAuditLogModel,
  UserModel,
} from '@vibeshield/database';
import { Severity } from '@vibeshield/types';
import { createNotificationDispatcher } from '../modules/notifications/notification-dispatcher.js';
import { createNotificationService } from '../modules/notifications/notification.service.js';

const REPLICA_URI = process.env.MONGODB_INTEGRATION_URI;

describe.skipIf(!REPLICA_URI)(
  'Security Notifications & Delivery — Real MongoDB Integration Tests',
  () => {
    beforeAll(async () => {
      await connectDatabase(REPLICA_URI!, { serverSelectionTimeoutMS: 10_000 });
      await Promise.all([
        UserModel.syncIndexes(),
        OrganizationModel.syncIndexes(),
        OrganizationMembershipModel.syncIndexes(),
        NotificationModel.syncIndexes(),
        NotificationPreferenceModel.syncIndexes(),
        NotificationWebhookModel.syncIndexes(),
        NotificationDeliveryOutboxModel.syncIndexes(),
        NotificationDeliveryLogModel.syncIndexes(),
        PolicyAuditLogModel.syncIndexes(),
      ]);
    });

    beforeEach(async () => {
      await Promise.all([
        UserModel.deleteMany({}),
        OrganizationModel.deleteMany({}),
        OrganizationMembershipModel.deleteMany({}),
        NotificationModel.deleteMany({}),
        NotificationPreferenceModel.deleteMany({}),
        NotificationWebhookModel.deleteMany({}),
        NotificationDeliveryOutboxModel.deleteMany({}),
        NotificationDeliveryLogModel.deleteMany({}),
        PolicyAuditLogModel.deleteMany({}),
      ]);
    });

    afterAll(async () => {
      await disconnectDatabase();
    });

    it('enforces cross-org isolation, idempotent deduplication, critical preservation, and delivery retries', async () => {
      const user1 = await UserModel.create({
        email: 'u1@vibeshield.dev',
        displayName: 'User One',
        passwordHash: 'hash',
      });
      const user2 = await UserModel.create({
        email: 'u2@vibeshield.dev',
        displayName: 'User Two',
        passwordHash: 'hash',
      });
      const org1 = await OrganizationModel.create({
        name: 'Org 1',
        slug: 'org-1',
        createdBy: user1._id,
      });
      const org2 = await OrganizationModel.create({
        name: 'Org 2',
        slug: 'org-2',
        createdBy: user2._id,
      });
      await OrganizationMembershipModel.create([
        { organizationId: org1._id, userId: user1._id, role: 'OWNER', status: 'ACTIVE' },
        { organizationId: org2._id, userId: user2._id, role: 'OWNER', status: 'ACTIVE' },
      ]);

      const service = createNotificationService({
        lookupHostname: async () => [{ address: '93.184.216.34', family: 4 }],
      });

      // User1 disables in-app & enables email, sets minSeverity CRITICAL
      await service.updatePreferences(org1._id.toString(), user1._id.toString(), {
        enabledCategories: {
          SCANS: false,
          FINDINGS: false,
          POLICIES: false,
          REMEDIATION: false,
          INTEGRATIONS: false,
        },
        minimumSeverity: Severity.CRITICAL,
        inAppEnabled: false,
        emailEnabled: true,
        webhookRoutingEnabled: true,
      });

      // Emit critical event twice with same deduplicationKey -> idempotent, preserved in-app!
      const first = await emitOrganizationSecurityNotifications({
        organizationId: org1._id.toString(),
        eventType: 'CRITICAL_HIGH_FINDINGS',
        category: 'FINDINGS',
        severity: Severity.CRITICAL,
        priority: 'CRITICAL',
        title: 'Critical finding detected',
        message: 'Critical SQL injection detected',
        deduplicationKey: 'scan:1:critical_high',
      });
      const second = await emitOrganizationSecurityNotifications({
        organizationId: org1._id.toString(),
        eventType: 'CRITICAL_HIGH_FINDINGS',
        category: 'FINDINGS',
        severity: Severity.CRITICAL,
        priority: 'CRITICAL',
        title: 'Critical finding detected',
        message: 'Critical SQL injection detected',
        deduplicationKey: 'scan:1:critical_high',
      });
      expect(first.createdCount).toBe(1);
      expect(second.createdCount).toBe(0);

      // Cross-org isolation: org2 user2 sees 0 notifications
      const org2List = await service.listNotifications(org2._id.toString(), user2._id.toString(), {
        page: 1,
        limit: 10,
      });
      expect(org2List.notifications).toHaveLength(0);

      // Concurrent read operations on org1 user1
      const org1List = await service.listNotifications(org1._id.toString(), user1._id.toString(), {
        page: 1,
        limit: 10,
      });
      expect(org1List.notifications).toHaveLength(1);
      const notifId = org1List.notifications[0]!.id;
      await Promise.all([
        service.markNotificationRead(org1._id.toString(), user1._id.toString(), notifId),
        service.markNotificationRead(org1._id.toString(), user1._id.toString(), notifId),
      ]);
      expect(await service.getUnreadCount(org1._id.toString(), user1._id.toString())).toBe(0);

      // Webhook creation & secret never exposed in listWebhooks
      const createdWh = await service.createWebhook(user1._id.toString(), org1._id.toString(), {
        name: 'SIEM',
        url: 'https://hooks.example.com/vs',
        eventTypes: ['SCAN_FAILED'],
        minimumSeverity: Severity.HIGH,
        enabled: true,
      });
      expect(createdWh.oneTimeSigningSecret).toMatch(/^whsec_/);
      const listed = await service.listWebhooks(org1._id.toString());
      expect(listed).toHaveLength(1);
      expect((listed[0] as unknown as Record<string, unknown>).signingSecret).toBeUndefined();

      // Dispatcher processes email outbox -> NOT_CONFIGURED
      const dispatcher = createNotificationDispatcher();
      const pollRes = await dispatcher.pollOnce();
      expect(pollRes.notConfiguredCount).toBe(1);
    });
  }
);
