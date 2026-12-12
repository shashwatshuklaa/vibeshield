import { z } from 'zod';
import { NOTIFICATION_EVENT_TYPES, Severity } from '@vibeshield/types';

export const listNotificationsQuerySchema = z.object({
  page: z.coerce.number().int().min(1).max(1000).default(1),
  limit: z.coerce.number().int().min(1).max(50).default(20),
  eventType: z.enum(NOTIFICATION_EVENT_TYPES).optional(),
  severity: z.nativeEnum(Severity).optional(),
  unreadOnly: z
    .enum(['true', 'false'])
    .transform((v) => v === 'true')
    .optional(),
});

export type ListNotificationsQuery = z.infer<typeof listNotificationsQuerySchema>;

export const updateNotificationPreferencesSchema = z
  .object({
    enabledCategories: z
      .object({
        SCANS: z.boolean(),
        FINDINGS: z.boolean(),
        POLICIES: z.boolean(),
        REMEDIATION: z.boolean(),
        INTEGRATIONS: z.boolean(),
      })
      .strict(),
    minimumSeverity: z.nativeEnum(Severity),
    inAppEnabled: z.boolean(),
    emailEnabled: z.boolean(),
    webhookRoutingEnabled: z.boolean(),
  })
  .strict();

export type UpdateNotificationPreferencesInput = z.infer<
  typeof updateNotificationPreferencesSchema
>;

export const createWebhookSchema = z
  .object({
    name: z.string().trim().min(2).max(100),
    url: z.string().trim().url().max(512),
    eventTypes: z.array(z.enum(NOTIFICATION_EVENT_TYPES)).min(1).max(20),
    minimumSeverity: z.nativeEnum(Severity).default(Severity.LOW),
    enabled: z.boolean().default(true),
  })
  .strict();

export type CreateWebhookInput = z.infer<typeof createWebhookSchema>;

export const updateWebhookSchema = z
  .object({
    name: z.string().trim().min(2).max(100).optional(),
    url: z.string().trim().url().max(512).optional(),
    eventTypes: z.array(z.enum(NOTIFICATION_EVENT_TYPES)).min(1).max(20).optional(),
    minimumSeverity: z.nativeEnum(Severity).optional(),
    enabled: z.boolean().optional(),
  })
  .strict();

export type UpdateWebhookInput = z.infer<typeof updateWebhookSchema>;
