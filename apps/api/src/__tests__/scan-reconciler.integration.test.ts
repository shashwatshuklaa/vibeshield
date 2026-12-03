import { randomBytes } from 'node:crypto';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  claimPendingScanDispatch,
  claimQueuedScanForAcquisition,
  connectDatabase,
  createQueuedScanWithOutbox,
  disconnectDatabase,
  markScanDispatchSucceeded,
  MAX_OUTBOX_ATTEMPTS,
  OrganizationModel,
  OutboxDispatchStateValue,
  ProjectModel,
  renewScanWorkerLease,
  requestScanCancellation,
  ScanDispatchOutboxModel,
  ScanModel,
  UserModel,
} from '@vibeshield/database';
import {
  ScanFailureCodeValue,
  ScanLifecycleStatusValue,
  ScanTriggerSourceValue,
} from '@vibeshield/types';
import { createScanReconciler } from '../modules/scans/scan-reconciler.js';

const REPLICA_URI = process.env.MONGODB_INTEGRATION_URI;

async function seedTenantContext() {
  const suffix = randomBytes(4).toString('hex');
  const user = await UserModel.create({
    email: `reconciler-${suffix}@vibeshield.test`,
    passwordHash: 'argon2id$dummyhash$1234567890abcdef',
    displayName: 'Reconciler Test User',
    status: 'ACTIVE',
  });
  const org = await OrganizationModel.create({
    name: `Reconciler Org ${suffix}`,
    slug: `reconciler-org-${suffix}`,
    createdBy: user._id,
  });
  const project = await ProjectModel.create({
    organizationId: org._id,
    name: `Reconciler Project ${suffix}`,
    slug: `reconciler-proj-${suffix}`,
    createdBy: user._id,
  });
  return {
    userId: user._id.toString(),
    orgId: org._id.toString(),
    projectId: project._id.toString(),
    repoConnId: randomBytes(12).toString('hex'),
  };
}

async function createTestScan(input: {
  orgId: string;
  projectId: string;
  repoConnId: string;
  userId: string;
  maxAttempts?: number;
  now: Date;
}) {
  return await createQueuedScanWithOutbox({
    organizationId: input.orgId,
    projectId: input.projectId,
    repositoryConnectionId: input.repoConnId,
    githubInstallationId: 1001,
    githubRepositoryId: 3001,
    requestedRef: 'main',
    triggerSource: ScanTriggerSourceValue.MANUAL,
    createdByUserId: input.userId,
    ...(input.maxAttempts !== undefined ? { maxAttempts: input.maxAttempts } : {}),
    now: input.now,
  });
}

describe.skipIf(!REPLICA_URI)('Scan Reconciler MongoDB Replica-Set Integration Tests', () => {
  beforeAll(async () => {
    await connectDatabase(REPLICA_URI!);
  });

  afterAll(async () => {
    await disconnectDatabase();
  });

  beforeEach(async () => {
    await Promise.all([
      ScanDispatchOutboxModel.deleteMany({}),
      ScanModel.deleteMany({}),
      ProjectModel.deleteMany({}),
      OrganizationModel.deleteMany({}),
      UserModel.deleteMany({}),
    ]);
  });

  it('recovers expired worker leases, enforces attempt limits, and prevents concurrent reconcilers from double-rearming', async () => {
    const { userId, orgId, projectId, repoConnId } = await seedTenantContext();
    const t0 = new Date('2026-12-03T10:00:00.000Z');

    // Scan 1: recoverable expired lease (attemptCount 1 < maxAttempts 3)
    const { scan: scan1 } = await createTestScan({
      orgId,
      projectId,
      repoConnId,
      userId,
      maxAttempts: 3,
      now: t0,
    });
    const claim1 = await claimPendingScanDispatch({
      scanId: scan1.id,
      dispatchGeneration: 1,
      now: t0,
    });
    expect(claim1.status).toBe('CLAIMED');
    if (claim1.status === 'CLAIMED') {
      await markScanDispatchSucceeded({
        scanId: scan1.id,
        dispatchGeneration: 1,
        claimToken: claim1.claimToken,
        now: t0,
      });
    }
    const acquired1 = await claimQueuedScanForAcquisition({
      scanId: scan1.id,
      organizationId: orgId,
      projectId,
      workerId: 'worker-crashed-1',
      leaseDurationMs: 10_000,
      now: t0,
    });
    expect(acquired1.status).toBe('CLAIMED');

    // Scan 2: exhausted expired lease (attemptCount 1 === maxAttempts 1)
    const { scan: scan2 } = await createTestScan({
      orgId,
      projectId,
      repoConnId,
      userId,
      maxAttempts: 1,
      now: t0,
    });
    const acquired2 = await claimQueuedScanForAcquisition({
      scanId: scan2.id,
      organizationId: orgId,
      projectId,
      workerId: 'worker-crashed-2',
      leaseDurationMs: 10_000,
      now: t0,
    });
    expect(acquired2.status).toBe('CLAIMED');

    const tExpired = new Date(t0.getTime() + 15_000);
    const reconcilerA = createScanReconciler({
      queue: { getJob: async () => ({ getState: async () => 'active' }) },
      config: { pollIntervalMs: 5_000, batchSize: 20, missingJobMinAgeMs: 15_000, jitterMaxMs: 0 },
      now: () => tExpired,
    });
    const reconcilerB = createScanReconciler({
      queue: { getJob: async () => ({ getState: async () => 'active' }) },
      config: { pollIntervalMs: 5_000, batchSize: 20, missingJobMinAgeMs: 15_000, jitterMaxMs: 0 },
      now: () => tExpired,
    });

    const [sumA, sumB] = await Promise.all([
      reconcilerA.reconcileOnce(),
      reconcilerB.reconcileOnce(),
    ]);

    expect(sumA.expiredLeasesRecovered + sumB.expiredLeasesRecovered).toBe(1);
    expect(sumA.expiredLeasesTerminated + sumB.expiredLeasesTerminated).toBe(1);

    const dbScan1 = await ScanModel.findById(scan1.id);
    const dbOutbox1 = await ScanDispatchOutboxModel.findOne({ scanId: scan1.id });
    expect(dbScan1?.status).toBe(ScanLifecycleStatusValue.QUEUED);
    expect(dbScan1?.lease).toBeNull();
    expect(dbOutbox1?.state).toBe(OutboxDispatchStateValue.PENDING);
    expect(dbOutbox1?.dispatchGeneration).toBe(2);

    const dbScan2 = await ScanModel.findById(scan2.id);
    const dbOutbox2 = await ScanDispatchOutboxModel.findOne({ scanId: scan2.id });
    expect(dbScan2?.status).toBe(ScanLifecycleStatusValue.FAILED);
    expect(dbScan2?.isActive).toBe(false);
    expect(dbOutbox2?.state).toBe(OutboxDispatchStateValue.SUPPRESSED);
  });

  it('finalizes expired max-attempt outbox records and transitions QUEUED scan to FAILED', async () => {
    const { userId, orgId, projectId, repoConnId } = await seedTenantContext();
    const t0 = new Date('2026-12-03T10:00:00.000Z');

    const { scan } = await createTestScan({
      orgId,
      projectId,
      repoConnId,
      userId,
      now: t0,
    });

    // Simulate a dispatcher that crashed during its final (25th) claim attempt
    await ScanDispatchOutboxModel.updateOne(
      { scanId: scan.id },
      {
        $set: {
          attempts: MAX_OUTBOX_ATTEMPTS,
          claimToken: 'a'.repeat(32),
          nextAttemptAt: new Date(t0.getTime() + 5_000),
          lastError: 'Redis connection timed out',
        },
      }
    );

    const reconciler = createScanReconciler({
      queue: { getJob: async () => null },
      config: { pollIntervalMs: 5_000, batchSize: 20, missingJobMinAgeMs: 15_000, jitterMaxMs: 0 },
      now: () => new Date(t0.getTime() + 10_000),
    });

    const summary = await reconciler.reconcileOnce();
    expect(summary.exhaustedOutboxesFinalized).toBe(1);
    expect(summary.exhaustedScansFinalized).toBe(1);

    const dbScan = await ScanModel.findById(scan.id);
    const dbOutbox = await ScanDispatchOutboxModel.findOne({ scanId: scan.id }).select(
      '+claimToken'
    );
    expect(dbScan?.status).toBe(ScanLifecycleStatusValue.FAILED);
    expect(dbScan?.isActive).toBe(false);
    expect(dbScan?.failureCode).toBe(ScanFailureCodeValue.BROKER_UNAVAILABLE);
    expect(dbOutbox?.state).toBe(OutboxDispatchStateValue.SUPPRESSED);
    expect(dbOutbox?.claimToken).toBeNull();
  });

  it('recovers expired claims and fences stale dispatcher tokens, and reconciles active leased scans with pending outbox', async () => {
    const { userId, orgId, projectId, repoConnId } = await seedTenantContext();
    const t0 = new Date('2026-12-03T10:00:00.000Z');

    // Scan A: expired claim on QUEUED scan
    const { scan: scanA } = await createTestScan({
      orgId,
      projectId,
      repoConnId,
      userId,
      now: t0,
    });
    const claimA = await claimPendingScanDispatch({
      scanId: scanA.id,
      dispatchGeneration: 1,
      claimWindowMs: 5_000,
      now: t0,
    });
    expect(claimA.status).toBe('CLAIMED');
    const staleToken = claimA.status === 'CLAIMED' ? claimA.claimToken : '';

    // Scan B: post-enqueue crash (outbox still PENDING/claimed, but worker already acquired lease)
    const { scan: scanB } = await createTestScan({
      orgId,
      projectId,
      repoConnId,
      userId,
      now: t0,
    });
    await claimPendingScanDispatch({
      scanId: scanB.id,
      dispatchGeneration: 1,
      claimWindowMs: 30_000,
      now: t0,
    });
    await claimQueuedScanForAcquisition({
      scanId: scanB.id,
      organizationId: orgId,
      projectId,
      workerId: 'worker-healthy',
      leaseDurationMs: 60_000,
      now: t0,
    });

    const t1 = new Date(t0.getTime() + 10_000);
    const reconciler = createScanReconciler({
      queue: { getJob: async () => null },
      config: { pollIntervalMs: 5_000, batchSize: 20, missingJobMinAgeMs: 15_000, jitterMaxMs: 0 },
      now: () => t1,
    });

    const summary = await reconciler.reconcileOnce();
    expect(summary.expiredClaimsRecovered).toBe(1);
    expect(summary.activeOutboxesReconciled).toBe(1);

    // Stale token on Scan A must be permanently fenced
    const staleResult = await markScanDispatchSucceeded({
      scanId: scanA.id,
      dispatchGeneration: 1,
      claimToken: staleToken,
      now: t1,
    });
    expect(staleResult.status).toBe('STALE_CLAIM');

    const dbOutboxB = await ScanDispatchOutboxModel.findOne({ scanId: scanB.id });
    expect(dbOutboxB?.state).toBe(OutboxDispatchStateValue.DISPATCHED);
  });

  it('never recovers a renewed worker lease and honors cancellation races', async () => {
    const { userId, orgId, projectId, repoConnId } = await seedTenantContext();
    const t0 = new Date('2026-12-03T10:00:00.000Z');

    const { scan: renewedScan } = await createTestScan({
      orgId,
      projectId,
      repoConnId,
      userId,
      now: t0,
    });
    const acquired = await claimQueuedScanForAcquisition({
      scanId: renewedScan.id,
      organizationId: orgId,
      projectId,
      workerId: 'worker-renew',
      leaseDurationMs: 10_000,
      now: t0,
    });
    expect(acquired.status).toBe('CLAIMED');
    const leaseToken = acquired.status === 'CLAIMED' ? acquired.leaseToken : '';

    // Worker renews lease before t0 + 15_000
    await renewScanWorkerLease({
      scanId: renewedScan.id,
      organizationId: orgId,
      projectId,
      workerId: 'worker-renew',
      leaseToken,
      leaseDurationMs: 60_000,
      now: new Date(t0.getTime() + 5_000),
    });

    // Cancelled scan with expired lease
    const { scan: cancelledScan } = await createTestScan({
      orgId,
      projectId,
      repoConnId,
      userId,
      now: t0,
    });
    await claimQueuedScanForAcquisition({
      scanId: cancelledScan.id,
      organizationId: orgId,
      projectId,
      workerId: 'worker-cancel',
      leaseDurationMs: 10_000,
      now: t0,
    });
    await requestScanCancellation({
      scanId: cancelledScan.id,
      organizationId: orgId,
      projectId,
      requestedByUserId: userId,
      reason: 'User cancelled',
      now: new Date(t0.getTime() + 2_000),
    });

    const reconciler = createScanReconciler({
      queue: { getJob: async () => null },
      config: { pollIntervalMs: 5_000, batchSize: 20, missingJobMinAgeMs: 15_000, jitterMaxMs: 0 },
      now: () => new Date(t0.getTime() + 15_000),
    });

    const summary = await reconciler.reconcileOnce();
    expect(summary.expiredLeasesRecovered).toBe(0);
    expect(summary.expiredLeasesTerminated).toBe(1);

    const dbRenewed = await ScanModel.findById(renewedScan.id);
    expect(dbRenewed?.status).toBe(ScanLifecycleStatusValue.ACQUIRING);

    const dbCancelled = await ScanModel.findById(cancelledScan.id);
    const dbCancelledOutbox = await ScanDispatchOutboxModel.findOne({ scanId: cancelledScan.id });
    expect(dbCancelled?.status).toBe(ScanLifecycleStatusValue.CANCELLED);
    expect(dbCancelled?.isActive).toBe(false);
    expect(dbCancelledOutbox?.state).toBe(OutboxDispatchStateValue.SUPPRESSED);
  });

  it('re-arms missing BullMQ jobs after missingJobMinAgeMs without burning scan attemptCount', async () => {
    const { userId, orgId, projectId, repoConnId } = await seedTenantContext();
    const t0 = new Date('2026-12-03T10:00:00.000Z');

    const { scan } = await createTestScan({
      orgId,
      projectId,
      repoConnId,
      userId,
      now: t0,
    });
    const claim = await claimPendingScanDispatch({
      scanId: scan.id,
      dispatchGeneration: 1,
      now: t0,
    });
    expect(claim.status).toBe('CLAIMED');
    if (claim.status === 'CLAIMED') {
      await markScanDispatchSucceeded({
        scanId: scan.id,
        dispatchGeneration: 1,
        claimToken: claim.claimToken,
        now: t0,
      });
    }

    const reconciler = createScanReconciler({
      queue: { getJob: async () => null },
      config: { pollIntervalMs: 5_000, batchSize: 20, missingJobMinAgeMs: 15_000, jitterMaxMs: 0 },
      now: () => new Date(t0.getTime() + 20_000),
    });

    const summary = await reconciler.reconcileOnce();
    expect(summary.missingJobsRearmed).toBe(1);

    const dbScan = await ScanModel.findById(scan.id);
    const dbOutbox = await ScanDispatchOutboxModel.findOne({ scanId: scan.id });
    expect(dbScan?.status).toBe(ScanLifecycleStatusValue.QUEUED);
    expect(dbScan?.attemptCount).toBe(0);
    expect(dbOutbox?.state).toBe(OutboxDispatchStateValue.PENDING);
    expect(dbOutbox?.dispatchGeneration).toBe(2);
    expect(dbOutbox?.attempts).toBe(0);
  });
});
