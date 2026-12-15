import { randomBytes } from 'node:crypto';
import {
  isValidObjectId,
  NotificationDeliveryLogModel,
  NotificationModel,
  NotificationPreferenceModel,
  NotificationWebhookModel,
  PolicyAuditLogModel,
  toNotificationDeliveryLogView,
  toNotificationPreferenceView,
  toPublicNotificationRecord,
  toPublicNotificationWebhookView,
} from '@vibeshield/database';
import type {
  NotificationDeliveryLogView,
  NotificationPreferenceView,
  PublicNotificationRecord,
  PublicNotificationWebhookView,
} from '@vibeshield/types';
import { OrganizationError } from '../organizations/organization.types.js';
import { validateWebhookDestinationUrl, type LookupHostnameFn } from './notification-delivery.js';
import type {
  CreateWebhookInput,
  ListNotificationsQuery,
  UpdateNotificationPreferencesInput,
  UpdateWebhookInput,
} from './notification.schemas.js';
import { NotificationError } from './notification.types.js';

export interface PaginatedNotificationsResult {
  notifications: PublicNotificationRecord[];
  pagination: {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
  };
}

export interface NotificationService {
  listNotifications(
    organizationId: string,
    userId: string,
    query: ListNotificationsQuery
  ): Promise<PaginatedNotificationsResult>;
  getUnreadCount(organizationId: string, userId: string): Promise<number>;
  markNotificationRead(
    organizationId: string,
    userId: string,
    notificationId: string
  ): Promise<PublicNotificationRecord>;
  markAllNotificationsRead(organizationId: string, userId: string): Promise<number>;
  getPreferences(organizationId: string, userId: string): Promise<NotificationPreferenceView>;
  updatePreferences(
    organizationId: string,
    userId: string,
    input: UpdateNotificationPreferencesInput
  ): Promise<NotificationPreferenceView>;
  listWebhooks(organizationId: string): Promise<PublicNotificationWebhookView[]>;
  createWebhook(
    actorUserId: string,
    organizationId: string,
    input: CreateWebhookInput
  ): Promise<{ webhook: PublicNotificationWebhookView; oneTimeSigningSecret: string }>;
  updateWebhook(
    actorUserId: string,
    organizationId: string,
    webhookId: string,
    input: UpdateWebhookInput
  ): Promise<PublicNotificationWebhookView>;
  listWebhookDeliveries(
    organizationId: string,
    webhookId?: string
  ): Promise<NotificationDeliveryLogView[]>;
}

function assertValidOrgAndUser(organizationId: string, userId: string): void {
  if (!isValidObjectId(organizationId)) {
    throw new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found');
  }
  if (!isValidObjectId(userId)) {
    throw new NotificationError(401, 'UNAUTHORIZED', 'Invalid user identifier');
  }
}

export function createNotificationService(
  deps: { now?: () => Date; lookupHostname?: LookupHostnameFn } = {}
): NotificationService {
  const getNow = deps.now ?? (() => new Date());

  return {
    async listNotifications(
      organizationId: string,
      userId: string,
      query: ListNotificationsQuery
    ): Promise<PaginatedNotificationsResult> {
      assertValidOrgAndUser(organizationId, userId);

      const filter: Record<string, unknown> = {
        organizationId,
        recipientUserId: userId,
      };
      if (query.eventType) filter.eventType = query.eventType;
      if (query.severity) filter.severity = query.severity;
      if (query.unreadOnly) filter.isRead = false;

      const skip = (query.page - 1) * query.limit;
      const [docs, total] = await Promise.all([
        NotificationModel.find(filter)
          .sort({ createdAt: -1, _id: -1 })
          .skip(skip)
          .limit(query.limit)
          .lean(),
        NotificationModel.countDocuments(filter),
      ]);

      return {
        notifications: docs.map(toPublicNotificationRecord),
        pagination: {
          page: query.page,
          limit: query.limit,
          total,
          totalPages: total === 0 ? 0 : Math.ceil(total / query.limit),
        },
      };
    },

    async getUnreadCount(organizationId: string, userId: string): Promise<number> {
      assertValidOrgAndUser(organizationId, userId);
      return await NotificationModel.countDocuments({
        organizationId,
        recipientUserId: userId,
        isRead: false,
      });
    },

    async markNotificationRead(
      organizationId: string,
      userId: string,
      notificationId: string
    ): Promise<PublicNotificationRecord> {
      assertValidOrgAndUser(organizationId, userId);
      if (!isValidObjectId(notificationId)) {
        throw new NotificationError(400, 'VALIDATION_ERROR', 'Invalid notification identifier');
      }

      const now = getNow();
      const updated = await NotificationModel.findOneAndUpdate(
        {
          _id: notificationId,
          organizationId,
          recipientUserId: userId,
        },
        [
          {
            $set: {
              isRead: true,
              readAt: { $ifNull: ['$readAt', now] },
            },
          },
        ],
        { returnDocument: 'after', updatePipeline: true }
      ).lean();

      if (!updated) {
        throw new NotificationError(404, 'NOTIFICATION_NOT_FOUND', 'Notification not found');
      }

      return toPublicNotificationRecord(updated);
    },

    async markAllNotificationsRead(organizationId: string, userId: string): Promise<number> {
      assertValidOrgAndUser(organizationId, userId);
      const now = getNow();
      const res = await NotificationModel.updateMany(
        {
          organizationId,
          recipientUserId: userId,
          isRead: false,
        },
        {
          $set: { isRead: true, readAt: now },
        }
      );
      return res.modifiedCount ?? 0;
    },

    async getPreferences(
      organizationId: string,
      userId: string
    ): Promise<NotificationPreferenceView> {
      assertValidOrgAndUser(organizationId, userId);
      const doc = await NotificationPreferenceModel.findOne({ organizationId, userId }).lean();
      return toNotificationPreferenceView(organizationId, userId, doc);
    },

    async updatePreferences(
      organizationId: string,
      userId: string,
      input: UpdateNotificationPreferencesInput
    ): Promise<NotificationPreferenceView> {
      assertValidOrgAndUser(organizationId, userId);
      const updated = await NotificationPreferenceModel.findOneAndUpdate(
        { organizationId, userId },
        {
          $set: {
            enabledCategories: input.enabledCategories,
            minimumSeverity: input.minimumSeverity,
            inAppEnabled: input.inAppEnabled,
            emailEnabled: input.emailEnabled,
            webhookRoutingEnabled: input.webhookRoutingEnabled,
          },
        },
        { upsert: true, returnDocument: 'after' }
      ).lean();

      return toNotificationPreferenceView(organizationId, userId, updated);
    },

    async listWebhooks(organizationId: string): Promise<PublicNotificationWebhookView[]> {
      if (!isValidObjectId(organizationId)) {
        throw new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found');
      }
      const docs = await NotificationWebhookModel.find({ organizationId })
        .select('-signingSecret')
        .sort({ createdAt: -1 })
        .limit(200)
        .lean();
      return docs.map(toPublicNotificationWebhookView);
    },

    async createWebhook(
      actorUserId: string,
      organizationId: string,
      input: CreateWebhookInput
    ): Promise<{ webhook: PublicNotificationWebhookView; oneTimeSigningSecret: string }> {
      assertValidOrgAndUser(organizationId, actorUserId);

      try {
        await validateWebhookDestinationUrl(input.url, {
          lookupHostname: deps.lookupHostname,
        });
      } catch (err) {
        throw new NotificationError(
          400,
          'INVALID_WEBHOOK_URL',
          err instanceof Error ? err.message : 'Invalid webhook destination URL'
        );
      }

      const rawSecret = `whsec_${randomBytes(24).toString('hex')}`;
      const preview = `••••${rawSecret.slice(-4)}`;

      const created = await NotificationWebhookModel.create({
        organizationId,
        name: input.name,
        url: input.url,
        signingSecret: rawSecret,
        signingSecretPreview: preview,
        enabled: input.enabled,
        eventTypes: input.eventTypes,
        minimumSeverity: input.minimumSeverity,
        createdByUserId: actorUserId,
        updatedByUserId: actorUserId,
      });

      await PolicyAuditLogModel.create({
        organizationId,
        projectId: null,
        actorUserId,
        action: 'NOTIFICATION_WEBHOOK_CREATED',
        previousVersion: null,
        newVersion: null,
        metadata: {
          webhookId: created._id.toString(),
          name: input.name,
          enabled: input.enabled,
        },
        createdAt: getNow(),
      }).catch(() => undefined);

      return {
        webhook: toPublicNotificationWebhookView(created),
        oneTimeSigningSecret: rawSecret,
      };
    },

    async updateWebhook(
      actorUserId: string,
      organizationId: string,
      webhookId: string,
      input: UpdateWebhookInput
    ): Promise<PublicNotificationWebhookView> {
      assertValidOrgAndUser(organizationId, actorUserId);
      if (!isValidObjectId(webhookId)) {
        throw new NotificationError(400, 'VALIDATION_ERROR', 'Invalid webhook identifier');
      }

      if (input.url) {
        try {
          await validateWebhookDestinationUrl(input.url, {
            lookupHostname: deps.lookupHostname,
          });
        } catch (err) {
          throw new NotificationError(
            400,
            'INVALID_WEBHOOK_URL',
            err instanceof Error ? err.message : 'Invalid webhook destination URL'
          );
        }
      }

      const updated = await NotificationWebhookModel.findOneAndUpdate(
        { _id: webhookId, organizationId },
        {
          $set: {
            ...(input.name !== undefined ? { name: input.name } : {}),
            ...(input.url !== undefined ? { url: input.url } : {}),
            ...(input.eventTypes !== undefined ? { eventTypes: input.eventTypes } : {}),
            ...(input.minimumSeverity !== undefined
              ? { minimumSeverity: input.minimumSeverity }
              : {}),
            ...(input.enabled !== undefined ? { enabled: input.enabled } : {}),
            updatedByUserId: actorUserId,
          },
        },
        { returnDocument: 'after' }
      ).lean();

      if (!updated) {
        throw new NotificationError(404, 'WEBHOOK_NOT_FOUND', 'Webhook destination not found');
      }

      await PolicyAuditLogModel.create({
        organizationId,
        projectId: null,
        actorUserId,
        action: 'NOTIFICATION_WEBHOOK_UPDATED',
        previousVersion: null,
        newVersion: null,
        metadata: {
          webhookId,
          enabled: updated.enabled,
        },
        createdAt: getNow(),
      }).catch(() => undefined);

      return toPublicNotificationWebhookView(updated);
    },

    async listWebhookDeliveries(
      organizationId: string,
      webhookId?: string
    ): Promise<NotificationDeliveryLogView[]> {
      if (!isValidObjectId(organizationId)) {
        throw new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found');
      }
      const filter: Record<string, unknown> = { organizationId, channel: 'WEBHOOK' };
      if (webhookId) {
        if (!isValidObjectId(webhookId)) {
          throw new NotificationError(400, 'VALIDATION_ERROR', 'Invalid webhook identifier');
        }
        filter.webhookId = webhookId;
      }
      const docs = await NotificationDeliveryLogModel.find(filter)
        .sort({ createdAt: -1, _id: -1 })
        .limit(50)
        .lean();
      return docs.map(toNotificationDeliveryLogView);
    },
  };
}
