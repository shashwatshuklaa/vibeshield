import { randomUUID } from 'node:crypto';
import {
  Severity,
  type NotificationCategory,
  type NotificationEventType,
  type NotificationPriority,
} from '@vibeshield/types';
import { isValidObjectId } from '../utils/normalization.js';
import {
  buildDefaultNotificationPreferences,
  NotificationDeliveryOutboxModel,
  NotificationModel,
  NotificationPreferenceModel,
  NotificationWebhookModel,
  sanitizeNotificationText,
  toNotificationPreferenceView,
} from '../models/notification.model.js';
import { OrganizationMembershipModel } from '../models/organization-membership.model.js';
import { compareSeverityRank } from '../models/security-policy.model.js';
import { UserModel } from '../models/user.model.js';

export interface EmitSecurityNotificationInput {
  organizationId: string;
  eventType: NotificationEventType;
  category: NotificationCategory;
  severity: Severity;
  priority: NotificationPriority;
  title: string;
  message: string;
  deduplicationKey: string;
  projectId?: string | null;
  resourceType?: string | null;
  resourceId?: string | null;
  targetHref?: string | null;
  now?: Date;
}

const CRITICAL_EVENT_TYPES = new Set<NotificationEventType>([
  'CRITICAL_HIGH_FINDINGS',
  'NEW_SECRETS_DETECTED',
  'POLICY_VIOLATION',
  'GITHUB_INTEGRATION_DISCONNECTED',
  'SCAN_FAILED',
  'REMEDIATION_PR_FAILED',
]);

function isCriticalSecurityEvent(input: EmitSecurityNotificationInput): boolean {
  return (
    compareSeverityRank(input.severity, Severity.HIGH) >= 0 ||
    input.priority === 'CRITICAL' ||
    input.priority === 'HIGH' ||
    CRITICAL_EVENT_TYPES.has(input.eventType)
  );
}

/**
 * Emits idempotent in-app notifications and queues asynchronous email/webhook deliveries.
 *
 * Guarantees:
 * - Never performs synchronous external network calls.
 * - Never leaks cross-organization data or unredacted secrets.
 * - Critical security events always preserve an in-app record regardless of preference opt-out.
 * - Never throws into caller lifecycle transactions (errors are swallowed safely).
 */
export async function emitOrganizationSecurityNotifications(
  input: EmitSecurityNotificationInput
): Promise<{ createdCount: number; outboxCount: number }> {
  try {
    if (!isValidObjectId(input.organizationId)) {
      return { createdCount: 0, outboxCount: 0 };
    }

    const now = input.now ?? new Date();
    const safeTitle = sanitizeNotificationText(input.title, 200);
    const safeMessage = sanitizeNotificationText(input.message, 500);
    const eventId = `evt_${randomUUID().replace(/-/g, '')}`;
    const isCritical = isCriticalSecurityEvent(input);

    const memberships = await OrganizationMembershipModel.find({
      organizationId: input.organizationId,
      status: 'ACTIVE',
    })
      .select({ userId: 1 })
      .lean();

    if (memberships.length === 0) {
      return { createdCount: 0, outboxCount: 0 };
    }

    const recipientIds = memberships.map((m) => m.userId.toString());
    const [prefsDocs, usersDocs, webhooks] = await Promise.all([
      NotificationPreferenceModel.find({
        organizationId: input.organizationId,
        userId: { $in: recipientIds },
      }).lean(),
      UserModel.find({ _id: { $in: recipientIds } })
        .select({ _id: 1, email: 1 })
        .lean(),
      NotificationWebhookModel.find({
        organizationId: input.organizationId,
        enabled: true,
      }).lean(),
    ]);

    const prefsByUser = new Map<string, ReturnType<typeof toNotificationPreferenceView>>();
    for (const p of prefsDocs) {
      prefsByUser.set(
        p.userId.toString(),
        toNotificationPreferenceView(input.organizationId, p.userId.toString(), p)
      );
    }

    const emailByUser = new Map<string, string>();
    for (const u of usersDocs) {
      if (typeof u.email === 'string' && u.email.trim().length > 0) {
        emailByUser.set(u._id.toString(), u.email.trim().toLowerCase());
      }
    }

    let createdCount = 0;
    let outboxCount = 0;

    for (const recipientId of recipientIds) {
      const pref =
        prefsByUser.get(recipientId) ??
        buildDefaultNotificationPreferences(input.organizationId, recipientId);

      const categoryEnabled = pref.enabledCategories[input.category] !== false;
      const severityMatches = compareSeverityRank(input.severity, pref.minimumSeverity) >= 0;

      // Critical security events are ALWAYS persisted in-app so they never silently disappear.
      const shouldCreateInApp =
        isCritical || (pref.inAppEnabled && categoryEnabled && severityMatches);
      if (!shouldCreateInApp) {
        continue;
      }

      const recipientEmail = emailByUser.get(recipientId) ?? null;
      const shouldSendEmail =
        pref.emailEnabled &&
        Boolean(recipientEmail) &&
        (isCritical || (categoryEnabled && severityMatches));

      const upsertRes = await NotificationModel.updateOne(
        {
          organizationId: input.organizationId,
          recipientUserId: recipientId,
          deduplicationKey: input.deduplicationKey,
        },
        {
          $setOnInsert: {
            organizationId: input.organizationId,
            recipientUserId: recipientId,
            eventType: input.eventType,
            category: input.category,
            severity: input.severity,
            priority: input.priority,
            title: safeTitle,
            message: safeMessage,
            deduplicationKey: input.deduplicationKey,
            projectId: input.projectId && isValidObjectId(input.projectId) ? input.projectId : null,
            resourceType: input.resourceType ?? null,
            resourceId: input.resourceId ?? null,
            targetHref: input.targetHref ?? null,
            isRead: false,
            readAt: null,
            deliveredAt: now,
            emailDeliveryStatus: shouldSendEmail ? 'PENDING' : 'SKIPPED',
          },
        },
        { upsert: true }
      );

      if (upsertRes.upsertedCount > 0) {
        createdCount += 1;

        if (shouldSendEmail && recipientEmail && upsertRes.upsertedId) {
          const emailDedupKey = `email:${recipientId}:${input.deduplicationKey}`;
          const emailOutboxRes = await NotificationDeliveryOutboxModel.updateOne(
            {
              organizationId: input.organizationId,
              deduplicationKey: emailDedupKey,
            },
            {
              $setOnInsert: {
                organizationId: input.organizationId,
                channel: 'EMAIL',
                notificationId: upsertRes.upsertedId,
                recipientEmail,
                webhookId: null,
                eventId,
                eventType: input.eventType,
                severity: input.severity,
                title: safeTitle,
                message: safeMessage,
                targetHref: input.targetHref ?? null,
                deduplicationKey: emailDedupKey,
                state: 'PENDING',
                attempts: 0,
                maxAttempts: 5,
                nextAttemptAt: now,
              },
            },
            { upsert: true }
          );
          if (emailOutboxRes.upsertedCount > 0) {
            outboxCount += 1;
          }
        }
      }
    }

    // Enqueue organization webhook deliveries (idempotent per webhook + deduplicationKey)
    for (const wh of webhooks) {
      const matchesEvent = wh.eventTypes.includes(input.eventType);
      const matchesSeverity = compareSeverityRank(input.severity, wh.minimumSeverity) >= 0;
      if (!matchesEvent && !isCritical) {
        continue;
      }
      if (!matchesSeverity && !isCritical) {
        continue;
      }

      const whDedupKey = `webhook:${wh._id.toString()}:${input.deduplicationKey}`;
      const whOutboxRes = await NotificationDeliveryOutboxModel.updateOne(
        {
          organizationId: input.organizationId,
          deduplicationKey: whDedupKey,
        },
        {
          $setOnInsert: {
            organizationId: input.organizationId,
            channel: 'WEBHOOK',
            notificationId: null,
            recipientEmail: null,
            webhookId: wh._id,
            eventId,
            eventType: input.eventType,
            severity: input.severity,
            title: safeTitle,
            message: safeMessage,
            targetHref: input.targetHref ?? null,
            deduplicationKey: whDedupKey,
            state: 'PENDING',
            attempts: 0,
            maxAttempts: 5,
            nextAttemptAt: now,
          },
        },
        { upsert: true }
      );
      if (whOutboxRes.upsertedCount > 0) {
        outboxCount += 1;
      }
    }

    return { createdCount, outboxCount };
  } catch {
    return { createdCount: 0, outboxCount: 0 };
  }
}
