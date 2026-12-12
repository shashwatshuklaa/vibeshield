import { Schema, type HydratedDocument, type Model, type Types } from 'mongoose';
import {
  NOTIFICATION_CATEGORIES,
  NOTIFICATION_DELIVERY_STATUSES,
  NOTIFICATION_EVENT_TYPES,
  NOTIFICATION_PRIORITIES,
  Severity,
  type NotificationCategory,
  type NotificationDeliveryLogView,
  type NotificationDeliveryStatus,
  type NotificationEventType,
  type NotificationPreferenceView,
  type NotificationPriority,
  type PublicNotificationRecord,
  type PublicNotificationWebhookView,
} from '@vibeshield/types';
import { getOrCreateModel } from '../utils/normalization.js';
import { redactGitHubSecrets, sanitizeSingleLineSafeText } from '../utils/redaction.js';

export const NOTIFICATION_RETENTION_DAYS = 90;

export function sanitizeNotificationText(value: unknown, maxLength: number): string {
  if (typeof value !== 'string') return '';
  const redacted = redactGitHubSecrets(value);
  return sanitizeSingleLineSafeText(redacted, maxLength);
}

export function buildDefaultNotificationPreferences(
  organizationId: string,
  userId: string
): NotificationPreferenceView {
  return {
    organizationId,
    userId,
    enabledCategories: {
      SCANS: true,
      FINDINGS: true,
      POLICIES: true,
      REMEDIATION: true,
      INTEGRATIONS: true,
    },
    minimumSeverity: Severity.INFO,
    inAppEnabled: true,
    emailEnabled: false,
    webhookRoutingEnabled: true,
    updatedAt: null,
  };
}

export interface NotificationAttributes {
  organizationId: Types.ObjectId;
  recipientUserId: Types.ObjectId;
  eventType: NotificationEventType;
  category: NotificationCategory;
  severity: Severity;
  priority: NotificationPriority;
  title: string;
  message: string;
  deduplicationKey: string;
  projectId: Types.ObjectId | null;
  resourceType: string | null;
  resourceId: string | null;
  targetHref: string | null;
  isRead: boolean;
  readAt: Date | null;
  deliveredAt: Date | null;
  emailDeliveryStatus: NotificationDeliveryStatus;
  expiresAt: Date;
  createdAt: Date;
  updatedAt: Date;
}

export type NotificationDocument = HydratedDocument<NotificationAttributes>;

export const notificationSchema = new Schema<NotificationAttributes>(
  {
    organizationId: { type: Schema.Types.ObjectId, ref: 'Organization', required: true },
    recipientUserId: { type: Schema.Types.ObjectId, ref: 'User', required: true },
    eventType: { type: String, enum: NOTIFICATION_EVENT_TYPES, required: true },
    category: { type: String, enum: NOTIFICATION_CATEGORIES, required: true },
    severity: { type: String, enum: Object.values(Severity), required: true },
    priority: { type: String, enum: NOTIFICATION_PRIORITIES, required: true },
    title: {
      type: String,
      required: true,
      maxlength: 200,
      set: (v: unknown) => sanitizeNotificationText(v, 200),
    },
    message: {
      type: String,
      required: true,
      maxlength: 500,
      set: (v: unknown) => sanitizeNotificationText(v, 500),
    },
    deduplicationKey: { type: String, required: true, maxlength: 255 },
    projectId: { type: Schema.Types.ObjectId, ref: 'Project', default: null },
    resourceType: { type: String, maxlength: 64, default: null },
    resourceId: { type: String, maxlength: 128, default: null },
    targetHref: { type: String, maxlength: 255, default: null },
    isRead: { type: Boolean, required: true, default: false },
    readAt: { type: Date, default: null },
    deliveredAt: { type: Date, default: () => new Date() },
    emailDeliveryStatus: {
      type: String,
      enum: NOTIFICATION_DELIVERY_STATUSES,
      required: true,
      default: 'SKIPPED',
    },
    expiresAt: {
      type: Date,
      required: true,
      default: () => new Date(Date.now() + NOTIFICATION_RETENTION_DAYS * 24 * 60 * 60 * 1000),
    },
  },
  {
    collection: 'notifications',
    timestamps: true,
  }
);

notificationSchema.index(
  { organizationId: 1, recipientUserId: 1, deduplicationKey: 1 },
  { unique: true, name: 'notifications_org_recipient_dedup_unique' }
);
notificationSchema.index(
  { organizationId: 1, recipientUserId: 1, isRead: 1, createdAt: -1 },
  { name: 'notifications_org_recipient_read_created_idx' }
);
notificationSchema.index(
  { expiresAt: 1 },
  { expireAfterSeconds: 0, name: 'notifications_ttl_idx' }
);

export const NotificationModel: Model<NotificationAttributes> =
  getOrCreateModel<NotificationAttributes>('Notification', notificationSchema);

export function toPublicNotificationRecord(
  doc: NotificationAttributes & { _id: { toString(): string } }
): PublicNotificationRecord {
  return {
    id: doc._id.toString(),
    organizationId: doc.organizationId.toString(),
    recipientUserId: doc.recipientUserId.toString(),
    eventType: doc.eventType,
    category: doc.category,
    severity: doc.severity,
    priority: doc.priority,
    title: doc.title,
    message: doc.message,
    projectId: doc.projectId ? doc.projectId.toString() : null,
    resourceType: doc.resourceType ?? null,
    resourceId: doc.resourceId ?? null,
    targetHref: doc.targetHref ?? null,
    isRead: Boolean(doc.isRead),
    readAt: doc.readAt ? doc.readAt.toISOString() : null,
    deliveredAt: doc.deliveredAt ? doc.deliveredAt.toISOString() : null,
    emailDeliveryStatus: doc.emailDeliveryStatus,
    createdAt: doc.createdAt.toISOString(),
    updatedAt: doc.updatedAt.toISOString(),
  };
}

export interface NotificationPreferenceAttributes {
  organizationId: Types.ObjectId;
  userId: Types.ObjectId;
  enabledCategories: Record<NotificationCategory, boolean>;
  minimumSeverity: Severity;
  inAppEnabled: boolean;
  emailEnabled: boolean;
  webhookRoutingEnabled: boolean;
  createdAt: Date;
  updatedAt: Date;
}

export type NotificationPreferenceDocument = HydratedDocument<NotificationPreferenceAttributes>;

export const notificationPreferenceSchema = new Schema<NotificationPreferenceAttributes>(
  {
    organizationId: { type: Schema.Types.ObjectId, ref: 'Organization', required: true },
    userId: { type: Schema.Types.ObjectId, ref: 'User', required: true },
    enabledCategories: {
      type: new Schema<Record<NotificationCategory, boolean>>(
        {
          SCANS: { type: Boolean, required: true, default: true },
          FINDINGS: { type: Boolean, required: true, default: true },
          POLICIES: { type: Boolean, required: true, default: true },
          REMEDIATION: { type: Boolean, required: true, default: true },
          INTEGRATIONS: { type: Boolean, required: true, default: true },
        },
        { _id: false, strict: 'throw' }
      ),
      required: true,
    },
    minimumSeverity: {
      type: String,
      enum: Object.values(Severity),
      required: true,
      default: Severity.INFO,
    },
    inAppEnabled: { type: Boolean, required: true, default: true },
    emailEnabled: { type: Boolean, required: true, default: false },
    webhookRoutingEnabled: { type: Boolean, required: true, default: true },
  },
  {
    collection: 'notification_preferences',
    timestamps: true,
  }
);

notificationPreferenceSchema.index(
  { organizationId: 1, userId: 1 },
  { unique: true, name: 'notification_preferences_org_user_unique' }
);

export const NotificationPreferenceModel: Model<NotificationPreferenceAttributes> =
  getOrCreateModel<NotificationPreferenceAttributes>(
    'NotificationPreference',
    notificationPreferenceSchema
  );

export function toNotificationPreferenceView(
  organizationId: string,
  userId: string,
  doc: NotificationPreferenceAttributes | null
): NotificationPreferenceView {
  if (!doc) {
    return buildDefaultNotificationPreferences(organizationId, userId);
  }
  return {
    organizationId: doc.organizationId.toString(),
    userId: doc.userId.toString(),
    enabledCategories: {
      SCANS: Boolean(doc.enabledCategories.SCANS),
      FINDINGS: Boolean(doc.enabledCategories.FINDINGS),
      POLICIES: Boolean(doc.enabledCategories.POLICIES),
      REMEDIATION: Boolean(doc.enabledCategories.REMEDIATION),
      INTEGRATIONS: Boolean(doc.enabledCategories.INTEGRATIONS),
    },
    minimumSeverity: doc.minimumSeverity,
    inAppEnabled: Boolean(doc.inAppEnabled),
    emailEnabled: Boolean(doc.emailEnabled),
    webhookRoutingEnabled: Boolean(doc.webhookRoutingEnabled),
    updatedAt: doc.updatedAt ? doc.updatedAt.toISOString() : null,
  };
}

export interface NotificationWebhookAttributes {
  organizationId: Types.ObjectId;
  name: string;
  url: string;
  signingSecret: string;
  signingSecretPreview: string;
  enabled: boolean;
  eventTypes: NotificationEventType[];
  minimumSeverity: Severity;
  failureCount: number;
  lastDeliveryAt: Date | null;
  lastDeliveryStatus: NotificationDeliveryStatus | null;
  lastError: string | null;
  createdByUserId: Types.ObjectId;
  updatedByUserId: Types.ObjectId;
  createdAt: Date;
  updatedAt: Date;
}

export type NotificationWebhookDocument = HydratedDocument<NotificationWebhookAttributes>;

export const notificationWebhookSchema = new Schema<NotificationWebhookAttributes>(
  {
    organizationId: { type: Schema.Types.ObjectId, ref: 'Organization', required: true },
    name: { type: String, required: true, trim: true, maxlength: 100 },
    url: { type: String, required: true, trim: true, maxlength: 512 },
    signingSecret: { type: String, required: true, select: false },
    signingSecretPreview: { type: String, required: true, maxlength: 32 },
    enabled: { type: Boolean, required: true, default: true },
    eventTypes: {
      type: [String],
      enum: NOTIFICATION_EVENT_TYPES,
      required: true,
    },
    minimumSeverity: {
      type: String,
      enum: Object.values(Severity),
      required: true,
      default: Severity.LOW,
    },
    failureCount: { type: Number, required: true, default: 0, min: 0 },
    lastDeliveryAt: { type: Date, default: null },
    lastDeliveryStatus: {
      type: String,
      enum: [...NOTIFICATION_DELIVERY_STATUSES, null],
      default: null,
    },
    lastError: {
      type: String,
      maxlength: 300,
      default: null,
      set: (v: unknown) =>
        v === null || v === undefined ? null : sanitizeNotificationText(v, 300),
    },
    createdByUserId: { type: Schema.Types.ObjectId, ref: 'User', required: true },
    updatedByUserId: { type: Schema.Types.ObjectId, ref: 'User', required: true },
  },
  {
    collection: 'notification_webhooks',
    timestamps: true,
  }
);

notificationWebhookSchema.index(
  { organizationId: 1, enabled: 1 },
  { name: 'notification_webhooks_org_enabled_idx' }
);

export const NotificationWebhookModel: Model<NotificationWebhookAttributes> =
  getOrCreateModel<NotificationWebhookAttributes>('NotificationWebhook', notificationWebhookSchema);

export function toPublicNotificationWebhookView(
  doc: NotificationWebhookAttributes & { _id: { toString(): string } }
): PublicNotificationWebhookView {
  return {
    id: doc._id.toString(),
    organizationId: doc.organizationId.toString(),
    name: doc.name,
    url: doc.url,
    signingSecretPreview: doc.signingSecretPreview,
    enabled: Boolean(doc.enabled),
    eventTypes: [...doc.eventTypes],
    minimumSeverity: doc.minimumSeverity,
    failureCount: doc.failureCount ?? 0,
    lastDeliveryAt: doc.lastDeliveryAt ? doc.lastDeliveryAt.toISOString() : null,
    lastDeliveryStatus: doc.lastDeliveryStatus ?? null,
    lastError: doc.lastError ?? null,
    createdAt: doc.createdAt.toISOString(),
    updatedAt: doc.updatedAt.toISOString(),
  };
}

export interface NotificationDeliveryOutboxAttributes {
  organizationId: Types.ObjectId;
  channel: 'EMAIL' | 'WEBHOOK';
  notificationId: Types.ObjectId | null;
  recipientEmail: string | null;
  webhookId: Types.ObjectId | null;
  eventId: string;
  eventType: NotificationEventType;
  severity: Severity;
  title: string;
  message: string;
  targetHref: string | null;
  deduplicationKey: string;
  state: 'PENDING' | 'DELIVERED' | 'FAILED' | 'NOT_CONFIGURED';
  attempts: number;
  maxAttempts: number;
  nextAttemptAt: Date;
  lastError: string | null;
  deliveredAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

export const notificationDeliveryOutboxSchema = new Schema<NotificationDeliveryOutboxAttributes>(
  {
    organizationId: { type: Schema.Types.ObjectId, ref: 'Organization', required: true },
    channel: { type: String, enum: ['EMAIL', 'WEBHOOK'], required: true },
    notificationId: { type: Schema.Types.ObjectId, ref: 'Notification', default: null },
    recipientEmail: { type: String, maxlength: 254, default: null },
    webhookId: { type: Schema.Types.ObjectId, ref: 'NotificationWebhook', default: null },
    eventId: { type: String, required: true, maxlength: 128 },
    eventType: { type: String, enum: NOTIFICATION_EVENT_TYPES, required: true },
    severity: { type: String, enum: Object.values(Severity), required: true },
    title: {
      type: String,
      required: true,
      maxlength: 200,
      set: (v: unknown) => sanitizeNotificationText(v, 200),
    },
    message: {
      type: String,
      required: true,
      maxlength: 500,
      set: (v: unknown) => sanitizeNotificationText(v, 500),
    },
    targetHref: { type: String, maxlength: 255, default: null },
    deduplicationKey: { type: String, required: true, maxlength: 255 },
    state: {
      type: String,
      enum: ['PENDING', 'DELIVERED', 'FAILED', 'NOT_CONFIGURED'],
      required: true,
      default: 'PENDING',
    },
    attempts: { type: Number, required: true, default: 0, min: 0 },
    maxAttempts: { type: Number, required: true, default: 5, min: 1, max: 10 },
    nextAttemptAt: { type: Date, required: true, default: () => new Date() },
    lastError: {
      type: String,
      maxlength: 300,
      default: null,
      set: (v: unknown) =>
        v === null || v === undefined ? null : sanitizeNotificationText(v, 300),
    },
    deliveredAt: { type: Date, default: null },
  },
  {
    collection: 'notification_delivery_outbox',
    timestamps: true,
  }
);

notificationDeliveryOutboxSchema.index(
  { organizationId: 1, deduplicationKey: 1 },
  { unique: true, name: 'notification_delivery_outbox_dedup_unique' }
);
notificationDeliveryOutboxSchema.index(
  { state: 1, nextAttemptAt: 1 },
  { name: 'notification_delivery_outbox_pending_idx' }
);

export const NotificationDeliveryOutboxModel: Model<NotificationDeliveryOutboxAttributes> =
  getOrCreateModel<NotificationDeliveryOutboxAttributes>(
    'NotificationDeliveryOutbox',
    notificationDeliveryOutboxSchema
  );

export interface NotificationDeliveryLogAttributes {
  organizationId: Types.ObjectId;
  channel: 'EMAIL' | 'WEBHOOK';
  webhookId: Types.ObjectId | null;
  eventId: string;
  eventType: NotificationEventType;
  status: NotificationDeliveryStatus;
  attempts: number;
  httpStatus: number | null;
  error: string | null;
  deliveredAt: Date | null;
  createdAt: Date;
}

export const notificationDeliveryLogSchema = new Schema<NotificationDeliveryLogAttributes>(
  {
    organizationId: { type: Schema.Types.ObjectId, ref: 'Organization', required: true },
    channel: { type: String, enum: ['EMAIL', 'WEBHOOK'], required: true },
    webhookId: { type: Schema.Types.ObjectId, ref: 'NotificationWebhook', default: null },
    eventId: { type: String, required: true, maxlength: 128 },
    eventType: { type: String, enum: NOTIFICATION_EVENT_TYPES, required: true },
    status: { type: String, enum: NOTIFICATION_DELIVERY_STATUSES, required: true },
    attempts: { type: Number, required: true, min: 1 },
    httpStatus: { type: Number, default: null },
    error: {
      type: String,
      maxlength: 300,
      default: null,
      set: (v: unknown) =>
        v === null || v === undefined ? null : sanitizeNotificationText(v, 300),
    },
    deliveredAt: { type: Date, default: null },
    createdAt: { type: Date, default: () => new Date(), required: true },
  },
  {
    collection: 'notification_delivery_logs',
    timestamps: false,
  }
);

notificationDeliveryLogSchema.index(
  { organizationId: 1, createdAt: -1 },
  { name: 'notification_delivery_logs_org_created_idx' }
);

export const NotificationDeliveryLogModel: Model<NotificationDeliveryLogAttributes> =
  getOrCreateModel<NotificationDeliveryLogAttributes>(
    'NotificationDeliveryLog',
    notificationDeliveryLogSchema
  );

export function toNotificationDeliveryLogView(
  doc: NotificationDeliveryLogAttributes & { _id: { toString(): string } }
): NotificationDeliveryLogView {
  return {
    id: doc._id.toString(),
    organizationId: doc.organizationId.toString(),
    channel: doc.channel,
    webhookId: doc.webhookId ? doc.webhookId.toString() : null,
    eventId: doc.eventId,
    eventType: doc.eventType,
    status: doc.status,
    attempts: doc.attempts,
    httpStatus: doc.httpStatus ?? null,
    error: doc.error ?? null,
    deliveredAt: doc.deliveredAt ? doc.deliveredAt.toISOString() : null,
    createdAt: doc.createdAt.toISOString(),
  };
}
