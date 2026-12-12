import {
  createQueuedScanWithOutbox,
  emitOrganizationSecurityNotifications,
  formatSafeError,
  getEffectiveConnectionStatus,
  GitHubInstallationModel,
  GitHubInstallationStatusValue,
  OrganizationSecurityPolicyModel,
  ProjectModel,
  ProjectPolicyOverrideModel,
  ProjectRepositoryConnectionModel,
  ProjectScanScheduleModel,
  resolveEffectiveSecurityPolicy,
  runInTransaction,
  ScanModel,
  toOrganizationSecurityPolicyView,
  toProjectPolicyOverrideView,
  type ProjectScanScheduleAttributes,
} from '@vibeshield/database';
import { Severity } from '@vibeshield/types';
import {
  buildScanPolicySnapshot,
  computeNextScheduledRunAt,
  evaluatePreQueuePolicy,
} from './policy-evaluation.service.js';

export interface ScanScheduleDispatcherLogger {
  info?: (message: string) => void;
  warn?: (message: string) => void;
  error?: (message: string) => void;
}

export interface ScanScheduleDispatcherConfig {
  pollIntervalMs?: number;
  batchSize?: number;
}

export interface ScanScheduleDispatcherDependencies {
  config?: ScanScheduleDispatcherConfig;
  isDatabaseReady?: () => boolean;
  now?: () => Date;
  logger?: ScanScheduleDispatcherLogger;
}

export interface ScanSchedulePollSummary {
  outcome: 'completed' | 'skipped_db_unavailable' | 'skipped_stopped' | 'error';
  claimedCount: number;
  enqueuedCount: number;
  skippedCount: number;
  failedCount: number;
}

export interface ScanScheduleDispatcher {
  start(): void;
  stop(): Promise<void>;
  pollOnce(): Promise<ScanSchedulePollSummary>;
}

const DEFAULT_POLL_INTERVAL_MS = 30_000;
const DEFAULT_BATCH_SIZE = 20;

export async function processDueScanSchedule(
  schedule: ProjectScanScheduleAttributes & { _id: { toString(): string } },
  now: Date
): Promise<'ENQUEUED' | 'SKIPPED' | 'FAILED'> {
  const organizationId = schedule.organizationId.toString();
  const projectId = schedule.projectId.toString();
  const scheduleId = schedule._id.toString();

  try {
    const project = await ProjectModel.findOne({ _id: projectId, organizationId }).lean();
    if (!project || project.archivedAt !== null) {
      await ProjectScanScheduleModel.updateOne(
        { _id: schedule._id },
        {
          $set: {
            lastRunAt: now,
            lastRunStatus: 'SKIPPED_POLICY',
            lastRunMessage: 'Project is missing or archived',
          },
        }
      );
      return 'SKIPPED';
    }

    const connection = await ProjectRepositoryConnectionModel.findOne({
      organizationId,
      projectId,
      isActive: true,
    }).lean();
    if (
      !connection ||
      getEffectiveConnectionStatus(connection) !== 'CONNECTED' ||
      connection.isArchivedOnGitHub === true
    ) {
      await ProjectScanScheduleModel.updateOne(
        { _id: schedule._id },
        {
          $set: {
            lastRunAt: now,
            lastRunStatus: 'SKIPPED_POLICY',
            lastRunMessage: 'Repository is not actively connected',
          },
        }
      );
      return 'SKIPPED';
    }

    const installation = await GitHubInstallationModel.findOne({
      _id: connection.installationRecordId,
      organizationId,
    }).lean();
    if (
      !installation ||
      installation.status !== GitHubInstallationStatusValue.ACTIVE ||
      installation.isActive !== true ||
      installation.githubInstallationId !== connection.githubInstallationId
    ) {
      await ProjectScanScheduleModel.updateOne(
        { _id: schedule._id },
        {
          $set: {
            lastRunAt: now,
            lastRunStatus: 'SKIPPED_POLICY',
            lastRunMessage: 'GitHub installation is unavailable',
          },
        }
      );
      return 'SKIPPED';
    }

    const activeScanCount = await ScanModel.countDocuments({
      organizationId,
      projectId,
      isActive: true,
    });
    if (activeScanCount > 0) {
      await ProjectScanScheduleModel.updateOne(
        { _id: schedule._id },
        {
          $set: {
            lastRunAt: now,
            lastRunStatus: 'SKIPPED_ACTIVE_SCAN',
            lastRunMessage: 'Skipped scheduled run because an active scan is already in progress',
          },
        }
      );
      return 'SKIPPED';
    }

    const [orgPolicyDoc, projectOverrideDoc] = await Promise.all([
      OrganizationSecurityPolicyModel.findOne({ organizationId }).lean(),
      ProjectPolicyOverrideModel.findOne({ organizationId, projectId }).lean(),
    ]);
    const effectivePolicy = resolveEffectiveSecurityPolicy(
      toOrganizationSecurityPolicyView(organizationId, orgPolicyDoc),
      toProjectPolicyOverrideView(organizationId, projectId, projectOverrideDoc)
    );

    const oneHourAgo = new Date(now.getTime() - 60 * 60 * 1000);
    const scansInLastHour = await ScanModel.countDocuments({
      organizationId,
      projectId,
      queuedAt: { $gte: oneHourAgo },
    });

    const requestedRef = schedule.branch ?? connection.defaultBranch;
    const evaluation = evaluatePreQueuePolicy({
      policy: effectivePolicy,
      triggerSource: 'scheduled',
      requestedRef,
      defaultBranch: connection.defaultBranch,
      scansInLastHour,
      activeScanCount,
      now,
    });

    if (!evaluation.allowedToQueue) {
      const skipMsg =
        evaluation.violations[0]?.message ?? 'Scheduled scan blocked by security policy';
      await ProjectScanScheduleModel.updateOne(
        { _id: schedule._id },
        {
          $set: {
            lastRunAt: now,
            lastRunStatus: 'SKIPPED_POLICY',
            lastRunMessage: skipMsg,
          },
        }
      );
      void emitOrganizationSecurityNotifications({
        organizationId,
        eventType: 'SCHEDULED_SCAN_SKIPPED',
        category: 'POLICIES',
        severity: Severity.MEDIUM,
        priority: 'MEDIUM',
        title: 'Scheduled scan skipped by policy',
        message: skipMsg,
        deduplicationKey: `sched:${scheduleId}:${Math.floor(now.getTime() / 60_000)}:skipped_policy`,
        projectId,
        resourceType: 'PROJECT',
        resourceId: projectId,
        targetHref: `/projects/${projectId}`,
      });
      return 'SKIPPED';
    }

    const policySnapshot = buildScanPolicySnapshot(effectivePolicy, evaluation);
    const slotKey = Math.floor(now.getTime() / 60_000);
    const idempotencyKey = `sched_${scheduleId}_${slotKey}`;

    const createdScan = await runInTransaction(async (session) => {
      const result = await createQueuedScanWithOutbox(
        {
          organizationId,
          projectId,
          repositoryConnectionId: connection._id.toString(),
          githubInstallationId: connection.githubInstallationId,
          githubRepositoryId: connection.githubRepositoryId,
          requestedRef,
          triggerSource: 'scheduled',
          createdByUserId: null,
          idempotencyKey,
          correlationId: `sched_${scheduleId}`,
          policySnapshot,
          now,
        },
        session
      );
      return result.scan;
    });

    await ProjectScanScheduleModel.updateOne(
      { _id: schedule._id },
      {
        $set: {
          lastRunAt: now,
          lastScanId: createdScan.id,
          lastRunStatus: 'ENQUEUED',
          lastRunMessage: `Enqueued scheduled scan for ${requestedRef}`,
        },
      }
    );

    return 'ENQUEUED';
  } catch (error) {
    const safeErr = formatSafeError(error).slice(0, 450);
    await ProjectScanScheduleModel.updateOne(
      { _id: schedule._id },
      {
        $set: {
          lastRunAt: now,
          lastRunStatus: 'FAILED',
          lastRunMessage: safeErr,
        },
      }
    ).catch(() => undefined);
    void emitOrganizationSecurityNotifications({
      organizationId,
      eventType: 'SCHEDULED_SCAN_FAILED',
      category: 'SCANS',
      severity: Severity.HIGH,
      priority: 'HIGH',
      title: 'Scheduled scan failed to enqueue',
      message: safeErr,
      deduplicationKey: `sched:${scheduleId}:${Math.floor(now.getTime() / 60_000)}:failed`,
      projectId,
      resourceType: 'PROJECT',
      resourceId: projectId,
      targetHref: `/projects/${projectId}`,
    });
    return 'FAILED';
  }
}

export function createScanScheduleDispatcher(
  dependencies: ScanScheduleDispatcherDependencies = {}
): ScanScheduleDispatcher {
  const pollIntervalMs = Math.max(
    dependencies.config?.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS,
    1_000
  );
  const batchSize = Math.min(Math.max(dependencies.config?.batchSize ?? DEFAULT_BATCH_SIZE, 1), 50);
  const isDatabaseReady = dependencies.isDatabaseReady ?? (() => true);
  const getNow = dependencies.now ?? (() => new Date());
  const logger = dependencies.logger ?? {};

  let timer: ReturnType<typeof setTimeout> | null = null;
  let running = false;
  let stopped = false;
  let inFlightPoll: Promise<ScanSchedulePollSummary> | null = null;

  const scheduleNextTick = (): void => {
    if (!running || stopped) return;
    timer = setTimeout(() => {
      void runPoll().finally(() => {
        scheduleNextTick();
      });
    }, pollIntervalMs);
    timer.unref?.();
  };

  const runPoll = async (): Promise<ScanSchedulePollSummary> => {
    if (inFlightPoll) {
      return await inFlightPoll;
    }

    const execute = async (): Promise<ScanSchedulePollSummary> => {
      if (stopped) {
        return {
          outcome: 'skipped_stopped',
          claimedCount: 0,
          enqueuedCount: 0,
          skippedCount: 0,
          failedCount: 0,
        };
      }
      if (!isDatabaseReady()) {
        return {
          outcome: 'skipped_db_unavailable',
          claimedCount: 0,
          enqueuedCount: 0,
          skippedCount: 0,
          failedCount: 0,
        };
      }

      const now = getNow();
      let claimedCount = 0;
      let enqueuedCount = 0;
      let skippedCount = 0;
      let failedCount = 0;

      try {
        for (let i = 0; i < batchSize; i += 1) {
          if (stopped) break;

          // Find a due schedule and atomically advance its nextRunAt so missed/delayed schedules
          // never burst duplicate scans across concurrent API instances.
          const candidate = await ProjectScanScheduleModel.findOne({
            enabled: true,
            nextRunAt: { $lte: now },
          })
            .sort({ nextRunAt: 1 })
            .lean();

          if (!candidate) {
            break;
          }

          const nextRunAt = computeNextScheduledRunAt({
            frequency: candidate.frequency,
            dayOfWeek: candidate.dayOfWeek,
            timeOfDay: candidate.timeOfDay,
            timezone: candidate.timezone,
            fromDate: now,
          });

          const claimed = await ProjectScanScheduleModel.findOneAndUpdate(
            {
              _id: candidate._id,
              enabled: true,
              nextRunAt: candidate.nextRunAt,
            },
            {
              $set: { nextRunAt },
            },
            { returnDocument: 'after' }
          ).lean();

          if (!claimed) {
            continue;
          }

          claimedCount += 1;
          const outcome = await processDueScanSchedule(claimed, now);
          if (outcome === 'ENQUEUED') enqueuedCount += 1;
          else if (outcome === 'SKIPPED') skippedCount += 1;
          else failedCount += 1;
        }

        return {
          outcome: 'completed',
          claimedCount,
          enqueuedCount,
          skippedCount,
          failedCount,
        };
      } catch (error) {
        logger.error?.(`[VibeShield ScheduleDispatcher] Poll failed: ${formatSafeError(error)}`);
        return {
          outcome: 'error',
          claimedCount,
          enqueuedCount,
          skippedCount,
          failedCount,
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

    async pollOnce(): Promise<ScanSchedulePollSummary> {
      return await runPoll();
    },
  };
}
