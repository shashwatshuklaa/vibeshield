import type { Severity } from '../enums/severity.js';

export const NOTIFICATION_EVENT_TYPES = [
  'SCAN_COMPLETED',
  'SCAN_FAILED',
  'CRITICAL_HIGH_FINDINGS',
  'NEW_SECRETS_DETECTED',
  'POLICY_VIOLATION',
  'SCHEDULED_SCAN_SKIPPED',
  'SCHEDULED_SCAN_FAILED',
  'REMEDIATION_SUGGESTION_CREATED',
  'REMEDIATION_PR_CREATED',
  'REMEDIATION_PR_FAILED',
  'GITHUB_INTEGRATION_DISCONNECTED',
] as const;

export type NotificationEventType = (typeof NOTIFICATION_EVENT_TYPES)[number];

export const NOTIFICATION_CATEGORIES = [
  'SCANS',
  'FINDINGS',
  'POLICIES',
  'REMEDIATION',
  'INTEGRATIONS',
] as const;

export type NotificationCategory = (typeof NOTIFICATION_CATEGORIES)[number];

export const NOTIFICATION_PRIORITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const;
export type NotificationPriority = (typeof NOTIFICATION_PRIORITIES)[number];

export const NOTIFICATION_DELIVERY_STATUSES = [
  'PENDING',
  'DELIVERED',
  'NOT_CONFIGURED',
  'FAILED',
  'SKIPPED',
] as const;

export type NotificationDeliveryStatus = (typeof NOTIFICATION_DELIVERY_STATUSES)[number];

export interface PublicNotificationRecord {
  id: string;
  organizationId: string;
  recipientUserId: string;
  eventType: NotificationEventType;
  category: NotificationCategory;
  severity: Severity;
  priority: NotificationPriority;
  title: string;
  message: string;
  projectId: string | null;
  resourceType: string | null;
  resourceId: string | null;
  targetHref: string | null;
  isRead: boolean;
  readAt: string | null;
  deliveredAt: string | null;
  emailDeliveryStatus: NotificationDeliveryStatus;
  createdAt: string;
  updatedAt: string;
}

export interface NotificationPreferenceView {
  organizationId: string;
  userId: string;
  enabledCategories: Record<NotificationCategory, boolean>;
  minimumSeverity: Severity;
  inAppEnabled: boolean;
  emailEnabled: boolean;
  webhookRoutingEnabled: boolean;
  updatedAt: string | null;
}

export interface PublicNotificationWebhookView {
  id: string;
  organizationId: string;
  name: string;
  url: string;
  signingSecretPreview: string;
  enabled: boolean;
  eventTypes: NotificationEventType[];
  minimumSeverity: Severity;
  failureCount: number;
  lastDeliveryAt: string | null;
  lastDeliveryStatus: NotificationDeliveryStatus | null;
  lastError: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface NotificationDeliveryLogView {
  id: string;
  organizationId: string;
  channel: 'EMAIL' | 'WEBHOOK';
  webhookId: string | null;
  eventId: string;
  eventType: NotificationEventType;
  status: NotificationDeliveryStatus;
  attempts: number;
  httpStatus: number | null;
  error: string | null;
  deliveredAt: string | null;
  createdAt: string;
}
