import {
  formatSafeError,
  NotificationDeliveryLogModel,
  NotificationDeliveryOutboxModel,
  NotificationModel,
  NotificationWebhookModel,
} from '@vibeshield/database';
import {
  createNoopNotificationEmailProvider,
  deliverSignedWebhook,
  type LookupHostnameFn,
  type NotificationEmailProvider,
} from './notification-delivery.js';

export interface NotificationDispatcherLogger {
  info?: (message: string) => void;
  warn?: (message: string) => void;
  error?: (message: string) => void;
}

export interface NotificationDispatcherDependencies {
  pollIntervalMs?: number;
  batchSize?: number;
  isDatabaseReady?: () => boolean;
  emailProvider?: NotificationEmailProvider;
  lookupHostname?: LookupHostnameFn;
  fetchFn?: typeof fetch;
  now?: () => Date;
  logger?: NotificationDispatcherLogger;
}

export interface NotificationDispatcherPollSummary {
  outcome: 'completed' | 'skipped_db_unavailable' | 'skipped_stopped' | 'error';
  processedCount: number;
  deliveredCount: number;
  retriedCount: number;
  failedCount: number;
  notConfiguredCount: number;
}

export interface NotificationDispatcher {
  start(): void;
  stop(): Promise<void>;
  pollOnce(): Promise<NotificationDispatcherPollSummary>;
}

const DEFAULT_POLL_INTERVAL_MS = 10_000;
const DEFAULT_BATCH_SIZE = 25;

export function createNotificationDispatcher(
  deps: NotificationDispatcherDependencies = {}
): NotificationDispatcher {
  const pollIntervalMs = Math.max(deps.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS, 500);
  const batchSize = Math.min(Math.max(deps.batchSize ?? DEFAULT_BATCH_SIZE, 1), 100);
  const isDatabaseReady = deps.isDatabaseReady ?? (() => true);
  const emailProvider = deps.emailProvider ?? createNoopNotificationEmailProvider();
  const getNow = deps.now ?? (() => new Date());
  const logger = deps.logger ?? {};

  let timer: ReturnType<typeof setTimeout> | null = null;
  let running = false;
  let stopped = false;
  let inFlightPoll: Promise<NotificationDispatcherPollSummary> | null = null;

  const scheduleNextTick = (): void => {
    if (!running || stopped) return;
    timer = setTimeout(() => {
      void runPoll().finally(() => {
        scheduleNextTick();
      });
    }, pollIntervalMs);
    timer.unref?.();
  };

  const runPoll = async (): Promise<NotificationDispatcherPollSummary> => {
    if (inFlightPoll) {
      return await inFlightPoll;
    }

    const execute = async (): Promise<NotificationDispatcherPollSummary> => {
      if (stopped) {
        return {
          outcome: 'skipped_stopped',
          processedCount: 0,
          deliveredCount: 0,
          retriedCount: 0,
          failedCount: 0,
          notConfiguredCount: 0,
        };
      }
      if (!isDatabaseReady()) {
        return {
          outcome: 'skipped_db_unavailable',
          processedCount: 0,
          deliveredCount: 0,
          retriedCount: 0,
          failedCount: 0,
          notConfiguredCount: 0,
        };
      }

      const now = getNow();
      let processedCount = 0;
      let deliveredCount = 0;
      let retriedCount = 0;
      let failedCount = 0;
      let notConfiguredCount = 0;

      try {
        const candidates = await NotificationDeliveryOutboxModel.find({
          state: 'PENDING',
          nextAttemptAt: { $lte: now },
        })
          .sort({ nextAttemptAt: 1 })
          .limit(batchSize)
          .lean();

        for (const item of candidates) {
          if (stopped) break;

          // Atomically claim attempt by advancing nextAttemptAt slightly so concurrent pollers don't double-deliver
          const claimed = await NotificationDeliveryOutboxModel.findOneAndUpdate(
            {
              _id: item._id,
              state: 'PENDING',
              attempts: item.attempts,
            },
            {
              $set: { nextAttemptAt: new Date(now.getTime() + 60_000) },
            },
            { returnDocument: 'after' }
          ).lean();

          if (!claimed) continue;

          processedCount += 1;
          const nextAttemptNum = claimed.attempts + 1;

          if (claimed.channel === 'EMAIL') {
            const res = await emailProvider.sendNotificationEmail({
              toEmail: claimed.recipientEmail ?? '',
              organizationId: claimed.organizationId.toString(),
              eventId: claimed.eventId,
              eventType: claimed.eventType,
              severity: claimed.severity,
              title: claimed.title,
              message: claimed.message,
              targetHref: claimed.targetHref ?? null,
            });

            if (res.mode === 'not_configured') {
              notConfiguredCount += 1;
              await NotificationDeliveryOutboxModel.updateOne(
                { _id: claimed._id },
                {
                  $set: {
                    state: 'NOT_CONFIGURED',
                    attempts: nextAttemptNum,
                    lastError: res.reason ?? 'Email provider not configured',
                  },
                }
              );
              if (claimed.notificationId) {
                await NotificationModel.updateOne(
                  { _id: claimed.notificationId },
                  { $set: { emailDeliveryStatus: 'NOT_CONFIGURED' } }
                );
              }
              await NotificationDeliveryLogModel.create({
                organizationId: claimed.organizationId,
                channel: 'EMAIL',
                webhookId: null,
                eventId: claimed.eventId,
                eventType: claimed.eventType,
                status: 'NOT_CONFIGURED',
                attempts: nextAttemptNum,
                httpStatus: null,
                error: res.reason ?? null,
                deliveredAt: null,
                createdAt: now,
              });
              continue;
            }

            if (res.delivered) {
              deliveredCount += 1;
              await NotificationDeliveryOutboxModel.updateOne(
                { _id: claimed._id },
                { $set: { state: 'DELIVERED', attempts: nextAttemptNum, deliveredAt: now } }
              );
              if (claimed.notificationId) {
                await NotificationModel.updateOne(
                  { _id: claimed.notificationId },
                  { $set: { emailDeliveryStatus: 'DELIVERED' } }
                );
              }
              await NotificationDeliveryLogModel.create({
                organizationId: claimed.organizationId,
                channel: 'EMAIL',
                webhookId: null,
                eventId: claimed.eventId,
                eventType: claimed.eventType,
                status: 'DELIVERED',
                attempts: nextAttemptNum,
                httpStatus: null,
                error: null,
                deliveredAt: now,
                createdAt: now,
              });
              continue;
            }

            // Email transient failure -> retry or mark failed
            const exhausted = nextAttemptNum >= claimed.maxAttempts;
            const backoffMs = Math.min(300_000, 2_000 * Math.pow(2, nextAttemptNum - 1));
            await NotificationDeliveryOutboxModel.updateOne(
              { _id: claimed._id },
              {
                $set: {
                  state: exhausted ? 'FAILED' : 'PENDING',
                  attempts: nextAttemptNum,
                  lastError: res.reason ?? 'Email delivery failed',
                  nextAttemptAt: new Date(now.getTime() + backoffMs),
                },
              }
            );
            if (exhausted) {
              failedCount += 1;
              if (claimed.notificationId) {
                await NotificationModel.updateOne(
                  { _id: claimed.notificationId },
                  { $set: { emailDeliveryStatus: 'FAILED' } }
                );
              }
            } else {
              retriedCount += 1;
            }
            await NotificationDeliveryLogModel.create({
              organizationId: claimed.organizationId,
              channel: 'EMAIL',
              webhookId: null,
              eventId: claimed.eventId,
              eventType: claimed.eventType,
              status: exhausted ? 'FAILED' : 'PENDING',
              attempts: nextAttemptNum,
              httpStatus: null,
              error: res.reason ?? 'Email delivery failed',
              deliveredAt: null,
              createdAt: now,
            });
            continue;
          }

          // WEBHOOK channel
          const webhook = claimed.webhookId
            ? await NotificationWebhookModel.findOne({
                _id: claimed.webhookId,
                organizationId: claimed.organizationId,
              })
                .select('+signingSecret')
                .lean()
            : null;

          if (!webhook || !webhook.enabled) {
            await NotificationDeliveryOutboxModel.updateOne(
              { _id: claimed._id },
              {
                $set: {
                  state: 'FAILED',
                  attempts: nextAttemptNum,
                  lastError: 'Webhook destination missing or disabled',
                },
              }
            );
            failedCount += 1;
            continue;
          }

          const whRes = await deliverSignedWebhook({
            url: webhook.url,
            signingSecret: webhook.signingSecret,
            organizationId: claimed.organizationId.toString(),
            eventId: claimed.eventId,
            eventType: claimed.eventType,
            severity: claimed.severity,
            title: claimed.title,
            message: claimed.message,
            targetHref: claimed.targetHref ?? null,
            now,
            lookupHostname: deps.lookupHostname,
            fetchFn: deps.fetchFn,
          });

          if (whRes.delivered) {
            deliveredCount += 1;
            await NotificationDeliveryOutboxModel.updateOne(
              { _id: claimed._id },
              {
                $set: {
                  state: 'DELIVERED',
                  attempts: nextAttemptNum,
                  lastError: null,
                  deliveredAt: now,
                },
              }
            );
            await NotificationWebhookModel.updateOne(
              { _id: webhook._id },
              {
                $set: {
                  lastDeliveryAt: now,
                  lastDeliveryStatus: 'DELIVERED',
                  lastError: null,
                  failureCount: 0,
                },
              }
            );
            await NotificationDeliveryLogModel.create({
              organizationId: claimed.organizationId,
              channel: 'WEBHOOK',
              webhookId: webhook._id,
              eventId: claimed.eventId,
              eventType: claimed.eventType,
              status: 'DELIVERED',
              attempts: nextAttemptNum,
              httpStatus: whRes.httpStatus,
              error: null,
              deliveredAt: now,
              createdAt: now,
            });
          } else {
            const exhausted = nextAttemptNum >= claimed.maxAttempts;
            const backoffMs = Math.min(300_000, 2_000 * Math.pow(2, nextAttemptNum - 1));
            await NotificationDeliveryOutboxModel.updateOne(
              { _id: claimed._id },
              {
                $set: {
                  state: exhausted ? 'FAILED' : 'PENDING',
                  attempts: nextAttemptNum,
                  lastError: whRes.error ?? 'Webhook delivery failed',
                  nextAttemptAt: new Date(now.getTime() + backoffMs),
                },
              }
            );
            await NotificationWebhookModel.updateOne(
              { _id: webhook._id },
              {
                $set: {
                  lastDeliveryAt: now,
                  lastDeliveryStatus: exhausted ? 'FAILED' : 'PENDING',
                  lastError: whRes.error ?? 'Webhook delivery failed',
                },
                $inc: { failureCount: 1 },
              }
            );
            await NotificationDeliveryLogModel.create({
              organizationId: claimed.organizationId,
              channel: 'WEBHOOK',
              webhookId: webhook._id,
              eventId: claimed.eventId,
              eventType: claimed.eventType,
              status: exhausted ? 'FAILED' : 'PENDING',
              attempts: nextAttemptNum,
              httpStatus: whRes.httpStatus,
              error: whRes.error ?? 'Webhook delivery failed',
              deliveredAt: null,
              createdAt: now,
            });
            if (exhausted) failedCount += 1;
            else retriedCount += 1;
          }
        }

        return {
          outcome: 'completed',
          processedCount,
          deliveredCount,
          retriedCount,
          failedCount,
          notConfiguredCount,
        };
      } catch (error) {
        logger.error?.(
          `[VibeShield NotificationDispatcher] Poll failed: ${formatSafeError(error)}`
        );
        return {
          outcome: 'error',
          processedCount,
          deliveredCount,
          retriedCount,
          failedCount,
          notConfiguredCount,
        };
      }
    };

    inFlightPoll = execute().finally(() => {
      inFlightPoll = null;
    });
    return await inFlightPoll;
  };

  return {
    start(): void {
      if (running || stopped) return;
      running = true;
      scheduleNextTick();
    },
    async stop(): Promise<void> {
      stopped = true;
      running = false;
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      if (inFlightPoll) {
        await inFlightPoll.catch(() => undefined);
      }
    },
    async pollOnce(): Promise<NotificationDispatcherPollSummary> {
      return await runPoll();
    },
  };
}
