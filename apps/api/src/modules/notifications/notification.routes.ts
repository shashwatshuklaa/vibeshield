import { Router, type Request, type RequestHandler } from 'express';
import { requireOrganizationPermission } from '../../middlewares/authorize-organization.js';
import { OrganizationPermission } from '../organizations/organization.permissions.js';
import { OrganizationError } from '../organizations/organization.types.js';
import {
  createWebhookSchema,
  listNotificationsQuerySchema,
  updateNotificationPreferencesSchema,
  updateWebhookSchema,
} from './notification.schemas.js';
import { createNotificationService, type NotificationService } from './notification.service.js';
import { NotificationError } from './notification.types.js';

export interface NotificationRouterDependencies {
  requireOrgMembership: RequestHandler;
  notificationService?: NotificationService;
}

function getOrgId(req: Request): string {
  if (!req.organizationAuth) {
    throw new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found');
  }
  return req.organizationAuth.organization.id;
}

function getActorUserId(req: Request): string {
  const userId = req.auth?.user?.id;
  if (!userId) {
    throw new NotificationError(401, 'UNAUTHORIZED', 'Authentication required');
  }
  return userId;
}

export function createNotificationRouter(dependencies: NotificationRouterDependencies): Router {
  const router: Router = Router({ mergeParams: true });
  const { requireOrgMembership } = dependencies;
  const service = dependencies.notificationService ?? createNotificationService();

  router.get(
    '/',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.ORG_READ),
    async (req, res, next) => {
      try {
        const parsed = listNotificationsQuerySchema.safeParse(req.query);
        if (!parsed.success) {
          throw new NotificationError(
            400,
            'VALIDATION_ERROR',
            'Invalid notification query parameters',
            parsed.error.flatten()
          );
        }
        const result = await service.listNotifications(
          getOrgId(req),
          getActorUserId(req),
          parsed.data
        );
        res.status(200).json(result);
      } catch (error) {
        next(error);
      }
    }
  );

  router.get(
    '/unread-count',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.ORG_READ),
    async (req, res, next) => {
      try {
        const unreadCount = await service.getUnreadCount(getOrgId(req), getActorUserId(req));
        res.status(200).json({ unreadCount });
      } catch (error) {
        next(error);
      }
    }
  );

  router.post(
    '/read-all',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.ORG_READ),
    async (req, res, next) => {
      try {
        const updatedCount = await service.markAllNotificationsRead(
          getOrgId(req),
          getActorUserId(req)
        );
        res.status(200).json({ updatedCount });
      } catch (error) {
        next(error);
      }
    }
  );

  router.post(
    '/:notificationId/read',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.ORG_READ),
    async (req, res, next) => {
      try {
        const notificationId = req.params.notificationId;
        if (typeof notificationId !== 'string' || !notificationId.trim()) {
          throw new NotificationError(400, 'VALIDATION_ERROR', 'Notification ID is required');
        }
        const notification = await service.markNotificationRead(
          getOrgId(req),
          getActorUserId(req),
          notificationId
        );
        res.status(200).json({ notification });
      } catch (error) {
        next(error);
      }
    }
  );

  router.get(
    '/preferences',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.ORG_READ),
    async (req, res, next) => {
      try {
        const preferences = await service.getPreferences(getOrgId(req), getActorUserId(req));
        res.status(200).json({ preferences });
      } catch (error) {
        next(error);
      }
    }
  );

  router.put(
    '/preferences',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.ORG_READ),
    async (req, res, next) => {
      try {
        const parsed = updateNotificationPreferencesSchema.safeParse(req.body);
        if (!parsed.success) {
          throw new NotificationError(
            400,
            'VALIDATION_ERROR',
            'Invalid notification preferences payload',
            parsed.error.flatten()
          );
        }
        const preferences = await service.updatePreferences(
          getOrgId(req),
          getActorUserId(req),
          parsed.data
        );
        res.status(200).json({ preferences });
      } catch (error) {
        next(error);
      }
    }
  );

  router.get(
    '/webhooks',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.ORG_UPDATE),
    async (req, res, next) => {
      try {
        const webhooks = await service.listWebhooks(getOrgId(req));
        res.status(200).json({ webhooks });
      } catch (error) {
        next(error);
      }
    }
  );

  router.post(
    '/webhooks',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.ORG_UPDATE),
    async (req, res, next) => {
      try {
        const parsed = createWebhookSchema.safeParse(req.body);
        if (!parsed.success) {
          throw new NotificationError(
            400,
            'VALIDATION_ERROR',
            'Invalid webhook destination payload',
            parsed.error.flatten()
          );
        }
        const result = await service.createWebhook(getActorUserId(req), getOrgId(req), parsed.data);
        res.status(201).json(result);
      } catch (error) {
        next(error);
      }
    }
  );

  router.patch(
    '/webhooks/:webhookId',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.ORG_UPDATE),
    async (req, res, next) => {
      try {
        const webhookId = req.params.webhookId;
        if (typeof webhookId !== 'string' || !webhookId.trim()) {
          throw new NotificationError(400, 'VALIDATION_ERROR', 'Webhook ID is required');
        }
        const parsed = updateWebhookSchema.safeParse(req.body);
        if (!parsed.success) {
          throw new NotificationError(
            400,
            'VALIDATION_ERROR',
            'Invalid webhook update payload',
            parsed.error.flatten()
          );
        }
        const webhook = await service.updateWebhook(
          getActorUserId(req),
          getOrgId(req),
          webhookId,
          parsed.data
        );
        res.status(200).json({ webhook });
      } catch (error) {
        next(error);
      }
    }
  );

  router.get(
    '/webhooks/deliveries',
    requireOrgMembership,
    requireOrganizationPermission(OrganizationPermission.ORG_UPDATE),
    async (req, res, next) => {
      try {
        const webhookId =
          typeof req.query.webhookId === 'string' && req.query.webhookId.trim().length > 0
            ? req.query.webhookId.trim()
            : undefined;
        const deliveries = await service.listWebhookDeliveries(getOrgId(req), webhookId);
        res.status(200).json({ deliveries });
      } catch (error) {
        next(error);
      }
    }
  );

  return router;
}
