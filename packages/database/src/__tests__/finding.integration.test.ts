import { createHash } from 'node:crypto';
import mongoose from 'mongoose';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  FindingCategoryValue,
  FindingConfidenceValue,
  FindingStatusValue,
  MAX_FINDINGS_PER_SCAN,
  ScanFailureCodeValue,
  ScanLifecycleStatusValue,
  ScannerStageStatusValue,
  ScanTriggerSourceValue,
  Severity,
} from '@vibeshield/types';
import {
  cancelScanWithLease,
  claimQueuedScanForAcquisition,
  completeAcquisitionPreparedWithLease,
  completeScanWithLease,
  connectDatabase,
  createQueuedScan,
  disconnectDatabase,
  failScanWithLease,
  OrganizationModel,
  persistScanFindingsWithLease,
  reclaimExpiredScanLease,
  releaseScanLeaseForRetry,
  requestScanCancellation,
  ScanFindingOccurrenceModel,
  ScanModel,
  setScanResolvedCommitWithLease,
  transitionScanToInProgress,
  updateScanScannerStagesWithLease,
  VulnerabilityFindingModel,
} from '../index.js';

const REPLICA_URI = process.env.MONGODB_INTEGRATION_URI;

function makeFindingInput(overrides: Record<string, unknown> = {}) {
  return {
    fingerprint: '1'.repeat(64),
    scannerName: 'semgrep',
    scannerVersion: '1.99.0',
    ruleId: 'javascript.lang.security.audit.sqli',
    category: FindingCategoryValue.SAST,
    severity: Severity.HIGH,
    confidence: FindingConfidenceValue.HIGH,
    title: 'Potential SQL injection',
    description: 'Untrusted input reaches database query.',
    cweIds: ['CWE-89'],
    cveIds: [],
    references: ['https://cwe.mitre.org/data/definitions/89.html'],
    location: {
      filePath: 'src/db/query.ts',
      startLine: 15,
      endLine: 18,
      startColumn: 3,
      endColumn: 40,
    },
    evidence: {
      redactedExcerpt: 'db.query(`SELECT * FROM users WHERE id = ${userId}`)',
      digestSha256: '2'.repeat(64),
    },
    ...overrides,
  };
}

describe.skipIf(!REPLICA_URI)(
  'Scan Lifecycle IN_PROGRESS Retry & Normalized Finding Persistence Integration Tests',
  () => {
    let orgA: string;
    let orgB: string;
    let projectA1: string;
    let projectA2: string;
    let connA1: string;

    beforeAll(async () => {
      await connectDatabase(REPLICA_URI!, { serverSelectionTimeoutMS: 10_000 });
      await Promise.all([
        OrganizationModel.syncIndexes(),
        ScanModel.syncIndexes(),
        VulnerabilityFindingModel.syncIndexes(),
        ScanFindingOccurrenceModel.syncIndexes(),
      ]);
    });

    beforeEach(async () => {
      await Promise.all([
        OrganizationModel.deleteMany({}),
        ScanModel.deleteMany({}),
        VulnerabilityFindingModel.deleteMany({}),
        ScanFindingOccurrenceModel.deleteMany({}),
      ]);

      const creatorId = new mongoose.Types.ObjectId();
      const [createdOrgA, createdOrgB] = await OrganizationModel.create([
        { name: 'Finding Org A', slug: 'finding-org-a', createdBy: creatorId },
        { name: 'Finding Org B', slug: 'finding-org-b', createdBy: creatorId },
      ]);
      orgA = createdOrgA!._id.toString();
      orgB = createdOrgB!._id.toString();
      projectA1 = new mongoose.Types.ObjectId().toString();
      projectA2 = new mongoose.Types.ObjectId().toString();
      connA1 = new mongoose.Types.ObjectId().toString();
    });

    afterEach(() => {
      vi.restoreAllMocks();
    });

    afterAll(async () => {
      await disconnectDatabase();
    });

    async function createInProgressScan(
      t0: Date,
      options: {
        branch?: string;
        maxAttempts?: number;
        idempotencyKey?: string;
        leaseDurationMs?: number;
      } = {}
    ) {
      const leaseDurationMs = options.leaseDurationMs ?? 60_000;
      const scan = await createQueuedScan({
        organizationId: orgA,
        projectId: projectA1,
        repositoryConnectionId: connA1,
        githubInstallationId: 1001,
        githubRepositoryId: 2001,
        requestedRef: options.branch ?? 'main',
        triggerSource: ScanTriggerSourceValue.MANUAL,
        maxAttempts: options.maxAttempts ?? 3,
        idempotencyKey: options.idempotencyKey ?? null,
        now: t0,
      });

      const claimed = await claimQueuedScanForAcquisition({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        workerId: 'security-worker-1',
        leaseDurationMs,
        now: t0,
      });
      if (claimed.status !== 'CLAIMED') {
        throw new Error(`Expected CLAIMED, got ${claimed.status}`);
      }

      const sha = 'a'.repeat(40);
      await setScanResolvedCommitWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: claimed.leaseToken,
        resolvedCommitSha: sha,
        now: t0,
      });

      const progressed = await transitionScanToInProgress({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: claimed.leaseToken,
        acquisition: {
          resolvedCommitSha: sha,
          compressedArchiveBytes: 1024,
          extractedBytes: 4096,
          extractedFileCount: 12,
        },
        now: t0,
      });
      if (progressed.status !== 'UPDATED') {
        throw new Error(`Expected UPDATED, got ${progressed.status}`);
      }

      return { scan: progressed.scan, leaseToken: claimed.leaseToken };
    }

    it('creates unique compound indexes on VulnerabilityFindingModel and ScanFindingOccurrenceModel', async () => {
      const vfIndexes = await VulnerabilityFindingModel.collection.indexes();
      expect(vfIndexes).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            name: 'vuln_findings_org_project_branch_fp_unique',
            unique: true,
            key: { organizationId: 1, projectId: 1, branchKey: 1, fingerprint: 1 },
          }),
          expect.objectContaining({ name: 'vuln_findings_org_project_triage_idx' }),
          expect.objectContaining({ name: 'vuln_findings_org_latest_scan_idx' }),
        ])
      );

      const occIndexes = await ScanFindingOccurrenceModel.collection.indexes();
      expect(occIndexes).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            name: 'scan_occurrences_org_scan_fp_unique',
            unique: true,
            key: { organizationId: 1, scanId: 1, fingerprint: 1 },
          }),
          expect.objectContaining({ name: 'scan_occurrences_org_scan_sev_idx' }),
          expect.objectContaining({ name: 'scan_occurrences_org_finding_idx' }),
        ])
      );
    });

    it('supports releaseScanLeaseForRetry from IN_PROGRESS, rejects stale/cancelled/terminal scans, and preserves PREPARED', async () => {
      const t0 = new Date('2026-12-03T12:00:00.000Z');
      const { scan, leaseToken } = await createInProgressScan(t0, {
        maxAttempts: 3,
        idempotencyKey: 'in-progress-retry-key',
      });

      const stageUpdate = await updateScanScannerStagesWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken,
        expectedAttemptCount: 1,
        stages: [
          {
            scannerName: 'semgrep',
            category: FindingCategoryValue.SAST,
            status: ScannerStageStatusValue.RUNNING,
            scannerVersion: '1.99.0',
            startedAt: t0,
            finishedAt: null,
            findingCount: 0,
            failureCode: null,
          },
        ],
        now: new Date(t0.getTime() + 500),
      });
      expect(stageUpdate.status).toBe('UPDATED');

      // Wrong lease token cannot release IN_PROGRESS
      await expect(
        releaseScanLeaseForRetry({
          scanId: scan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken: 'wrong_lease_token_1234567890',
          now: new Date(t0.getTime() + 1_000),
        })
      ).resolves.toMatchObject({ status: 'STALE_OR_CONFLICT' });

      // Valid lease token releases IN_PROGRESS -> QUEUED and resets stage/acquisition fields
      const released = await releaseScanLeaseForRetry({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken,
        now: new Date(t0.getTime() + 1_500),
      });
      expect(released.status).toBe('RELEASED');
      if (released.status === 'RELEASED') {
        expect(released.scan.status).toBe(ScanLifecycleStatusValue.QUEUED);
        expect(released.scan.isActive).toBe(true);
        expect(released.scan.attemptCount).toBe(1);
        expect(released.scan.resolvedCommitSha).toBeNull();
        expect(released.scan.inProgressAt).toBeNull();
        expect(released.scan.scannerStages).toEqual([]);
        expect(released.scan.findingSummary).toBeNull();
        expect(released.scan.lease).toBeNull();
      }

      // Re-claim into IN_PROGRESS, request cancellation -> releaseScanLeaseForRetry returns CANCEL_REQUESTED
      const attempt2 = await claimQueuedScanForAcquisition({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        workerId: 'security-worker-1',
        leaseDurationMs: 60_000,
        now: new Date(t0.getTime() + 2_000),
      });
      expect(attempt2.status).toBe('CLAIMED');
      if (attempt2.status !== 'CLAIMED') return;

      await setScanResolvedCommitWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: attempt2.leaseToken,
        resolvedCommitSha: 'a'.repeat(40),
        now: new Date(t0.getTime() + 2_100),
      });
      await transitionScanToInProgress({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: attempt2.leaseToken,
        acquisition: {
          resolvedCommitSha: 'a'.repeat(40),
          compressedArchiveBytes: 100,
          extractedBytes: 200,
          extractedFileCount: 2,
        },
        now: new Date(t0.getTime() + 2_200),
      });
      await requestScanCancellation({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        reason: 'Stop scan',
        now: new Date(t0.getTime() + 2_300),
      });

      await expect(
        releaseScanLeaseForRetry({
          scanId: scan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken: attempt2.leaseToken,
          now: new Date(t0.getTime() + 2_400),
        })
      ).resolves.toMatchObject({ status: 'CANCEL_REQUESTED' });

      // PREPARED terminal compatibility preserved and cannot be released for retry
      const prepScan = await createQueuedScan({
        organizationId: orgA,
        projectId: projectA1,
        repositoryConnectionId: connA1,
        githubInstallationId: 1001,
        githubRepositoryId: 2001,
        requestedRef: 'main',
        triggerSource: ScanTriggerSourceValue.MANUAL,
        now: t0,
      });
      const prepClaim = await claimQueuedScanForAcquisition({
        scanId: prepScan.id,
        organizationId: orgA,
        projectId: projectA1,
        workerId: 'security-worker-1',
        leaseDurationMs: 60_000,
        now: t0,
      });
      if (prepClaim.status !== 'CLAIMED') return;
      await setScanResolvedCommitWithLease({
        scanId: prepScan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: prepClaim.leaseToken,
        resolvedCommitSha: 'b'.repeat(40),
        now: t0,
      });
      const prepared = await completeAcquisitionPreparedWithLease({
        scanId: prepScan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: prepClaim.leaseToken,
        acquisition: { compressedArchiveBytes: 10, extractedBytes: 20, extractedFileCount: 1 },
        now: t0,
      });
      expect(prepared.status).toBe('PREPARED');
      await expect(
        releaseScanLeaseForRetry({
          scanId: prepScan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken: prepClaim.leaseToken,
          now: t0,
        })
      ).resolves.toMatchObject({
        status: 'INVALID_TRANSITION',
        currentStatus: ScanLifecycleStatusValue.PREPARED,
      });
    });

    it('persists findings idempotently across duplicates, isolates branches, and reopens RESOLVED findings', async () => {
      const t0 = new Date('2026-12-03T12:10:00.000Z');
      const { scan: scan1, leaseToken: token1 } = await createInProgressScan(t0, {
        branch: 'main',
      });

      const f1 = makeFindingInput({ fingerprint: '1'.repeat(64), severity: Severity.HIGH });
      const f2 = makeFindingInput({
        fingerprint: '3'.repeat(64),
        scannerName: 'gitleaks',
        scannerVersion: null,
        ruleId: 'generic-secret',
        category: FindingCategoryValue.SECRET,
        severity: Severity.CRITICAL,
        confidence: null,
        title: 'Secret token pattern',
        location: { filePath: 'src/env.ts', startLine: 3, endLine: 3 },
        evidence: { redactedExcerpt: 'KEY="ghp_[REDACTED]"', digestSha256: '4'.repeat(64) },
      });

      const firstPersist = await persistScanFindingsWithLease({
        scanId: scan1.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: token1,
        expectedAttemptCount: 1,
        findings: [f1, f2] as never,
        now: t0,
      });
      expect(firstPersist.status).toBe('PERSISTED');
      if (firstPersist.status === 'PERSISTED') {
        expect(firstPersist.persistedCount).toBe(2);
        expect(firstPersist.findingSummary).toEqual({
          totalFindings: 2,
          criticalCount: 1,
          highCount: 1,
          mediumCount: 0,
          lowCount: 0,
          infoCount: 0,
        });
      }

      // Idempotent duplicate persistence call within the same scan
      const dupPersist = await persistScanFindingsWithLease({
        scanId: scan1.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: token1,
        expectedAttemptCount: 1,
        findings: [f1, f2] as never,
        now: new Date(t0.getTime() + 1_000),
      });
      expect(dupPersist.status).toBe('PERSISTED');
      expect(await VulnerabilityFindingModel.countDocuments({ organizationId: orgA })).toBe(2);
      expect(await ScanFindingOccurrenceModel.countDocuments({ organizationId: orgA })).toBe(2);

      await expect(
        ScanFindingOccurrenceModel.updateOne(
          { organizationId: orgA, scanId: scan1.id },
          { $set: { title: 'mutated' } }
        )
      ).rejects.toThrow(/immutable/i);

      await completeScanWithLease({
        scanId: scan1.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: token1,
        now: new Date(t0.getTime() + 2_000),
      });

      // Mark f1 RESOLVED and f2 DISMISSED on main
      await VulnerabilityFindingModel.updateOne(
        {
          organizationId: orgA,
          projectId: projectA1,
          branchKey: 'main',
          fingerprint: '1'.repeat(64),
        },
        {
          $set: { status: FindingStatusValue.RESOLVED, resolvedAt: new Date(t0.getTime() + 3_000) },
        }
      );
      await VulnerabilityFindingModel.updateOne(
        {
          organizationId: orgA,
          projectId: projectA1,
          branchKey: 'main',
          fingerprint: '3'.repeat(64),
        },
        { $set: { status: FindingStatusValue.DISMISSED } }
      );

      // Scan 2 on main re-detects f1 (reopens RESOLVED -> OPEN) and f2 (preserves DISMISSED)
      const t2 = new Date(t0.getTime() + 10_000);
      const { scan: scan2, leaseToken: token2 } = await createInProgressScan(t2, {
        branch: 'main',
      });
      const secondPersist = await persistScanFindingsWithLease({
        scanId: scan2.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: token2,
        findings: [f1, f2] as never,
        now: t2,
      });
      expect(secondPersist.status).toBe('PERSISTED');

      const mainF1 = await VulnerabilityFindingModel.findOne({
        organizationId: orgA,
        projectId: projectA1,
        branchKey: 'main',
        fingerprint: '1'.repeat(64),
      }).lean();
      const mainF2 = await VulnerabilityFindingModel.findOne({
        organizationId: orgA,
        projectId: projectA1,
        branchKey: 'main',
        fingerprint: '3'.repeat(64),
      }).lean();
      expect(mainF1?.status).toBe(FindingStatusValue.OPEN);
      expect(mainF1?.resolvedAt).toBeNull();
      expect(mainF1?.firstDetectedScanId?.toString()).toBe(scan1.id);
      expect(mainF1?.latestScanId?.toString()).toBe(scan2.id);
      expect(mainF2?.status).toBe(FindingStatusValue.DISMISSED);

      // Scan 3 on feature branch creates separate branch-scoped VulnerabilityFinding
      const t3 = new Date(t0.getTime() + 20_000);
      const { scan: scan3, leaseToken: token3 } = await createInProgressScan(t3, {
        branch: 'feature/auth',
      });
      await persistScanFindingsWithLease({
        scanId: scan3.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: token3,
        findings: [f1] as never,
        now: t3,
      });
      expect(await VulnerabilityFindingModel.countDocuments({ organizationId: orgA })).toBe(3);
      expect(await ScanFindingOccurrenceModel.countDocuments({ organizationId: orgA })).toBe(5);
    });

    it('blocks cross-organization, wrong-project, stale-attempt, expired-lease, and concurrent cancel writes', async () => {
      const t0 = new Date('2026-12-03T12:20:00.000Z');
      const { scan, leaseToken } = await createInProgressScan(t0);
      const finding = makeFindingInput();

      // Cross-org & wrong-project rejection
      await expect(
        persistScanFindingsWithLease({
          scanId: scan.id,
          organizationId: orgB,
          projectId: projectA1,
          leaseToken,
          findings: [finding] as never,
          now: t0,
        })
      ).resolves.toMatchObject({ status: 'NOT_FOUND' });

      await expect(
        persistScanFindingsWithLease({
          scanId: scan.id,
          organizationId: orgA,
          projectId: projectA2,
          leaseToken,
          findings: [finding] as never,
          now: t0,
        })
      ).resolves.toMatchObject({ status: 'NOT_FOUND' });

      // Stale attemptCount rejection
      await expect(
        persistScanFindingsWithLease({
          scanId: scan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken,
          expectedAttemptCount: 2,
          findings: [finding] as never,
          now: t0,
        })
      ).resolves.toMatchObject({ status: 'STALE_OR_CONFLICT' });

      // Expired lease before reclaim -> STALE_OR_CONFLICT
      await expect(
        persistScanFindingsWithLease({
          scanId: scan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken,
          findings: [finding] as never,
          now: new Date(t0.getTime() + 61_000),
        })
      ).resolves.toMatchObject({ status: 'STALE_OR_CONFLICT' });

      // Expired lease -> reclaimed by worker 2 -> worker 1 token permanently fenced across ACQUIRING & IN_PROGRESS
      const reclaimed = await reclaimExpiredScanLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        workerId: 'security-worker-2',
        leaseDurationMs: 60_000,
        now: new Date(t0.getTime() + 61_000),
      });
      expect(reclaimed.status).toBe('RECLAIMED');
      if (reclaimed.status !== 'RECLAIMED') return;

      await expect(
        persistScanFindingsWithLease({
          scanId: scan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken,
          findings: [finding] as never,
          now: new Date(t0.getTime() + 62_000),
        })
      ).resolves.toMatchObject({
        status: 'INVALID_SCAN_STATE',
        currentStatus: ScanLifecycleStatusValue.ACQUIRING,
      });

      const sha2 = 'd'.repeat(40);
      await setScanResolvedCommitWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: reclaimed.leaseToken,
        resolvedCommitSha: sha2,
        now: new Date(t0.getTime() + 62_000),
      });
      await transitionScanToInProgress({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: reclaimed.leaseToken,
        acquisition: {
          resolvedCommitSha: sha2,
          compressedArchiveBytes: 512,
          extractedBytes: 2048,
          extractedFileCount: 6,
        },
        now: new Date(t0.getTime() + 62_000),
      });

      await expect(
        persistScanFindingsWithLease({
          scanId: scan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken,
          findings: [finding] as never,
          now: new Date(t0.getTime() + 62_500),
        })
      ).resolves.toMatchObject({ status: 'STALE_OR_CONFLICT' });
      expect(await VulnerabilityFindingModel.countDocuments({ organizationId: orgA })).toBe(0);
      expect(await ScanFindingOccurrenceModel.countDocuments({ organizationId: orgA })).toBe(0);

      // Concurrent Promise.all race: persistScanFindingsWithLease vs requestScanCancellation
      const tRace = new Date(t0.getTime() + 70_000);
      const { scan: raceScan, leaseToken: raceToken } = await createInProgressScan(tRace);
      const [persistOutcome, cancelOutcome] = await Promise.all([
        persistScanFindingsWithLease({
          scanId: raceScan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken: raceToken,
          findings: [finding] as never,
          now: tRace,
        }),
        requestScanCancellation({
          scanId: raceScan.id,
          organizationId: orgA,
          projectId: projectA1,
          reason: 'Concurrent cancel',
          now: tRace,
        }),
      ]);

      expect(cancelOutcome.status).toBe('CANCELLATION_REQUESTED');
      expect(['PERSISTED', 'CANCEL_REQUESTED', 'STALE_OR_CONFLICT']).toContain(
        persistOutcome.status
      );
      if (persistOutcome.status !== 'PERSISTED') {
        expect(
          await ScanFindingOccurrenceModel.countDocuments({
            organizationId: orgA,
            scanId: raceScan.id,
          })
        ).toBe(0);
      }
    });

    it('FIND-PERSIST-001: cleans abandoned-attempt occurrences on retry/reclaim and aggregates summary across repeated calls', async () => {
      const t0 = new Date('2026-12-03T12:30:00.000Z');
      const { scan, leaseToken: token1 } = await createInProgressScan(t0, { maxAttempts: 3 });

      const f1 = makeFindingInput({ fingerprint: '1'.repeat(64), severity: Severity.HIGH });
      const f2 = makeFindingInput({
        fingerprint: '2'.repeat(64),
        severity: Severity.LOW,
        location: { filePath: 'src/low.ts', startLine: 5, endLine: 5 },
      });
      const f3 = makeFindingInput({
        fingerprint: '3'.repeat(64),
        scannerName: 'gitleaks',
        category: FindingCategoryValue.SECRET,
        severity: Severity.CRITICAL,
        location: { filePath: 'src/secret.ts', startLine: 2, endLine: 2 },
        evidence: { redactedExcerpt: 'KEY="ghp_[REDACTED]"', digestSha256: '4'.repeat(64) },
      });

      // Attempt 1 persists [f1, f2], then releases for retry
      const p1 = await persistScanFindingsWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: token1,
        expectedAttemptCount: 1,
        findings: [f1, f2] as never,
        now: t0,
      });
      expect(p1.status).toBe('PERSISTED');
      expect(await ScanFindingOccurrenceModel.countDocuments({ scanId: scan.id })).toBe(2);

      const released = await releaseScanLeaseForRetry({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: token1,
        now: new Date(t0.getTime() + 1_000),
      });
      expect(released.status).toBe('RELEASED');
      // Abandoned Attempt 1 occurrences must be cleaned atomically upon release
      expect(await ScanFindingOccurrenceModel.countDocuments({ scanId: scan.id })).toBe(0);

      // Attempt 2 claims and moves to IN_PROGRESS
      const claim2 = await claimQueuedScanForAcquisition({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        workerId: 'security-worker-2',
        leaseDurationMs: 60_000,
        now: new Date(t0.getTime() + 2_000),
      });
      expect(claim2.status).toBe('CLAIMED');
      if (claim2.status !== 'CLAIMED') return;

      const sha2 = 'e'.repeat(40);
      await setScanResolvedCommitWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: claim2.leaseToken,
        resolvedCommitSha: sha2,
        now: new Date(t0.getTime() + 2_100),
      });
      await transitionScanToInProgress({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: claim2.leaseToken,
        acquisition: {
          resolvedCommitSha: sha2,
          compressedArchiveBytes: 256,
          extractedBytes: 1024,
          extractedFileCount: 4,
        },
        now: new Date(t0.getTime() + 2_200),
      });

      // Stale Attempt 1 worker cannot persist or clean Attempt 2
      await expect(
        persistScanFindingsWithLease({
          scanId: scan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken: token1,
          expectedAttemptCount: 1,
          findings: [f1] as never,
          now: new Date(t0.getTime() + 2_300),
        })
      ).resolves.toMatchObject({ status: 'STALE_OR_CONFLICT' });

      // Attempt 2 persists incrementally: Stage 1 [f1] then Stage 2 [f1 (dup), f3]
      const inc1 = await persistScanFindingsWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: claim2.leaseToken,
        expectedAttemptCount: 2,
        findings: [f1] as never,
        now: new Date(t0.getTime() + 2_400),
      });
      expect(inc1.status).toBe('PERSISTED');
      if (inc1.status === 'PERSISTED') {
        expect(inc1.findingSummary).toEqual({
          totalFindings: 1,
          criticalCount: 0,
          highCount: 1,
          mediumCount: 0,
          lowCount: 0,
          infoCount: 0,
        });
      }

      const inc2 = await persistScanFindingsWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: claim2.leaseToken,
        expectedAttemptCount: 2,
        findings: [f1, f3] as never,
        now: new Date(t0.getTime() + 2_500),
      });
      expect(inc2.status).toBe('PERSISTED');
      if (inc2.status === 'PERSISTED') {
        expect(inc2.findingSummary).toEqual({
          totalFindings: 2,
          criticalCount: 1,
          highCount: 1,
          mediumCount: 0,
          lowCount: 0,
          infoCount: 0,
        });
      }

      const persistedOccs = await ScanFindingOccurrenceModel.find({
        organizationId: orgA,
        scanId: scan.id,
      }).lean();
      expect(persistedOccs).toHaveLength(2);
      expect(persistedOccs.every((o) => o.attemptCount === 2 && o.commitSha === sha2)).toBe(true);
      expect(persistedOccs.map((o) => o.fingerprint).sort()).toEqual([
        '1'.repeat(64),
        '3'.repeat(64),
      ]);

      // Concurrent reclaimExpiredScanLease vs persistScanFindingsWithLease race on expired scan
      const tExp = new Date(t0.getTime() + 70_000);
      const [stalePersist, reclaimAttempt3] = await Promise.all([
        persistScanFindingsWithLease({
          scanId: scan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken: claim2.leaseToken,
          expectedAttemptCount: 2,
          findings: [f2] as never,
          now: tExp,
        }),
        reclaimExpiredScanLease({
          scanId: scan.id,
          organizationId: orgA,
          projectId: projectA1,
          workerId: 'security-worker-3',
          leaseDurationMs: 60_000,
          now: tExp,
        }),
      ]);
      expect(stalePersist.status).toBe('STALE_OR_CONFLICT');
      expect(reclaimAttempt3.status).toBe('RECLAIMED');
      // Reclaim cleaned Attempt 2 occurrences so Attempt 3 starts clean
      expect(await ScanFindingOccurrenceModel.countDocuments({ scanId: scan.id })).toBe(0);
    });

    it('FIND-PERSIST-002: rejects save(), bulkWrite() update/replace, and query mutations on persisted occurrences', async () => {
      const t0 = new Date('2026-12-03T12:40:00.000Z');
      const { scan, leaseToken } = await createInProgressScan(t0);
      const f1 = makeFindingInput({
        fingerprint: '7'.repeat(64),
        title: 'Original Immutable Title',
      });

      const persisted = await persistScanFindingsWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken,
        findings: [f1] as never,
        now: t0,
      });
      expect(persisted.status).toBe('PERSISTED');

      const doc = await ScanFindingOccurrenceModel.findOne({
        organizationId: orgA,
        scanId: scan.id,
        fingerprint: '7'.repeat(64),
      });
      expect(doc).not.toBeNull();
      if (!doc) return;

      // 1. Document save() mutation must reject and leave DB unchanged
      doc.title = 'Mutated via save()';
      await expect(doc.save()).rejects.toThrow(/immutable/i);

      // 2. bulkWrite() updateOne ($set), updateMany, and replaceOne must reject
      await expect(
        ScanFindingOccurrenceModel.bulkWrite([
          {
            updateOne: {
              filter: { _id: doc._id },
              update: { $set: { title: 'Mutated via bulkWrite updateOne' } },
              upsert: false,
            },
          },
        ])
      ).rejects.toThrow(/immutable/i);

      await expect(
        ScanFindingOccurrenceModel.bulkWrite([
          {
            replaceOne: {
              filter: { _id: doc._id },
              replacement: { ...doc.toObject(), title: 'Mutated via replaceOne' } as never,
            },
          },
        ])
      ).rejects.toThrow(/immutable/i);

      // 3. Query mutations must reject
      await expect(
        ScanFindingOccurrenceModel.findOneAndUpdate(
          { _id: doc._id },
          { $set: { title: 'Mutated via findOneAndUpdate' } }
        )
      ).rejects.toThrow(/immutable/i);

      await expect(
        ScanFindingOccurrenceModel.replaceOne({ _id: doc._id }, {
          ...doc.toObject(),
          title: 'Mutated via query replaceOne',
        } as never)
      ).rejects.toThrow(/immutable/i);

      // Verify DB state remained completely intact
      const reloaded = await ScanFindingOccurrenceModel.findById(doc._id).lean();
      expect(reloaded?.title).toBe('Original Immutable Title');
    });

    it('REAUDIT-PERSIST-001: failScanWithLease and cancelScanWithLease atomically delete partial occurrences, reset findingSummary, preserve other scans/tenants, and roll back on tx failure', async () => {
      const t0 = new Date('2026-12-04T09:00:00.000Z');
      const { scan: completedScan, leaseToken: completedToken } = await createInProgressScan(t0);
      const completedFinding = makeFindingInput({
        fingerprint: '8'.repeat(64),
        title: 'Completed scan finding',
      });
      expect(
        (
          await persistScanFindingsWithLease({
            scanId: completedScan.id,
            organizationId: orgA,
            projectId: projectA1,
            leaseToken: completedToken,
            findings: [completedFinding] as never,
            now: t0,
          })
        ).status
      ).toBe('PERSISTED');
      expect(
        (
          await completeScanWithLease({
            scanId: completedScan.id,
            organizationId: orgA,
            projectId: projectA1,
            leaseToken: completedToken,
            now: new Date(t0.getTime() + 1000),
          })
        ).status
      ).toBe('UPDATED');

      // Other tenant scan with its own occurrence to verify tenant + scan isolation
      const projBOther = new mongoose.Types.ObjectId().toString();
      const connBOther = new mongoose.Types.ObjectId().toString();
      const otherTenantScan = await createQueuedScan({
        organizationId: orgB,
        projectId: projBOther,
        repositoryConnectionId: connBOther,
        githubInstallationId: 9001,
        githubRepositoryId: 9002,
        requestedRef: 'main',
        triggerSource: ScanTriggerSourceValue.MANUAL,
        idempotencyKey: 'other-tenant-scan-1',
        maxAttempts: 3,
        now: t0,
      });
      const otherClaim = await claimQueuedScanForAcquisition({
        organizationId: orgB,
        projectId: projBOther,
        scanId: otherTenantScan.id,
        workerId: 'worker-b',
        leaseDurationMs: 60_000,
        now: t0,
      });
      expect(otherClaim.status).toBe('CLAIMED');
      if (otherClaim.status !== 'CLAIMED') {
        throw new Error(`Expected CLAIMED, got ${otherClaim.status}`);
      }
      await setScanResolvedCommitWithLease({
        scanId: otherTenantScan.id,
        organizationId: orgB,
        projectId: projBOther,
        leaseToken: otherClaim.leaseToken,
        resolvedCommitSha: 'b'.repeat(40),
        now: t0,
      });
      await transitionScanToInProgress({
        scanId: otherTenantScan.id,
        organizationId: orgB,
        projectId: projBOther,
        leaseToken: otherClaim.leaseToken,
        acquisition: {
          resolvedCommitSha: 'b'.repeat(40),
          compressedArchiveBytes: 512,
          extractedBytes: 1024,
          extractedFileCount: 5,
        },
        now: t0,
      });
      await persistScanFindingsWithLease({
        scanId: otherTenantScan.id,
        organizationId: orgB,
        projectId: projBOther,
        leaseToken: otherClaim.leaseToken,
        findings: [makeFindingInput({ fingerprint: '9'.repeat(64) })] as never,
        now: t0,
      });

      // 1) Incremental persist -> failScanWithLease
      const { scan: failScan, leaseToken: failToken } = await createInProgressScan(
        new Date(t0.getTime() + 5_000)
      );
      expect(
        (
          await persistScanFindingsWithLease({
            scanId: failScan.id,
            organizationId: orgA,
            projectId: projectA1,
            leaseToken: failToken,
            findings: [
              makeFindingInput({ fingerprint: 'a'.repeat(64) }),
              makeFindingInput({ fingerprint: 'b'.repeat(64) }),
            ] as never,
            now: new Date(t0.getTime() + 6_000),
          })
        ).status
      ).toBe('PERSISTED');
      await ScanModel.updateOne(
        { _id: failScan.id },
        {
          $set: {
            findingSummary: {
              totalFindings: 2,
              criticalCount: 0,
              highCount: 2,
              mediumCount: 0,
              lowCount: 0,
              infoCount: 0,
            },
          },
        }
      );

      // Stale worker cannot clean up or fail active scan
      const staleFail = await failScanWithLease({
        scanId: failScan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: 'stale_wrong_token_1234567890',
        failureCode: ScanFailureCodeValue.SCANNER_EXECUTION_FAILED,
        failureMessage: 'Stale failure',
        now: new Date(t0.getTime() + 7_000),
      });
      expect(staleFail.status).toBe('STALE_OR_CONFLICT');
      expect(await ScanFindingOccurrenceModel.countDocuments({ scanId: failScan.id })).toBe(2);

      // Transaction failure rolls back BOTH cleanup and FAILED transition
      const deleteSpy = vi
        .spyOn(ScanFindingOccurrenceModel, 'deleteMany')
        .mockRejectedValueOnce(new Error('Simulated transient transaction abort'));
      await expect(
        failScanWithLease({
          scanId: failScan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken: failToken,
          failureCode: ScanFailureCodeValue.SCANNER_EXECUTION_FAILED,
          failureMessage: 'Transient tx abort',
          now: new Date(t0.getTime() + 7_500),
        })
      ).rejects.toThrow('Simulated transient transaction abort');
      deleteSpy.mockRestore();

      const scanAfterTxRollback = await ScanModel.findById(failScan.id).lean();
      expect(scanAfterTxRollback?.status).toBe(ScanLifecycleStatusValue.IN_PROGRESS);
      expect(scanAfterTxRollback?.isActive).toBe(true);
      expect(await ScanFindingOccurrenceModel.countDocuments({ scanId: failScan.id })).toBe(2);

      // Legitimate failScanWithLease cleans partial occurrences and resets findingSummary
      const failResult = await failScanWithLease({
        scanId: failScan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: failToken,
        failureCode: ScanFailureCodeValue.SCANNER_EXECUTION_FAILED,
        failureMessage: 'Required scanner failed',
        now: new Date(t0.getTime() + 8_000),
      });
      expect(failResult.status).toBe('UPDATED');
      if (failResult.status === 'UPDATED') {
        expect(failResult.scan.status).toBe(ScanLifecycleStatusValue.FAILED);
        expect(failResult.scan.findingSummary).toBeNull();
      }
      expect(await ScanFindingOccurrenceModel.countDocuments({ scanId: failScan.id })).toBe(0);

      // Stale worker cannot reintroduce occurrences after FAILED
      const postFailPersist = await persistScanFindingsWithLease({
        scanId: failScan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: failToken,
        findings: [makeFindingInput({ fingerprint: 'c'.repeat(64) })] as never,
        now: new Date(t0.getTime() + 9_000),
      });
      expect(postFailPersist.status).toBe('INVALID_SCAN_STATE');
      expect(await ScanFindingOccurrenceModel.countDocuments({ scanId: failScan.id })).toBe(0);

      // 2) Incremental persist -> cancelScanWithLease
      const { scan: cancelScan, leaseToken: cancelToken } = await createInProgressScan(
        new Date(t0.getTime() + 10_000)
      );
      await persistScanFindingsWithLease({
        scanId: cancelScan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: cancelToken,
        findings: [makeFindingInput({ fingerprint: 'd'.repeat(64) })] as never,
        now: new Date(t0.getTime() + 11_000),
      });
      await ScanModel.updateOne(
        { _id: cancelScan.id },
        {
          $set: {
            findingSummary: {
              totalFindings: 1,
              criticalCount: 0,
              highCount: 1,
              mediumCount: 0,
              lowCount: 0,
              infoCount: 0,
            },
          },
        }
      );

      await requestScanCancellation({
        scanId: cancelScan.id,
        organizationId: orgA,
        projectId: projectA1,
        requestedByUserId: null,
        reason: 'User cancelled',
        now: new Date(t0.getTime() + 12_000),
      });

      const cancelResult = await cancelScanWithLease({
        scanId: cancelScan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: cancelToken,
        now: new Date(t0.getTime() + 13_000),
      });
      expect(cancelResult.status).toBe('UPDATED');
      if (cancelResult.status === 'UPDATED') {
        expect(cancelResult.scan.status).toBe(ScanLifecycleStatusValue.CANCELLED);
        expect(cancelResult.scan.findingSummary).toBeNull();
      }
      expect(await ScanFindingOccurrenceModel.countDocuments({ scanId: cancelScan.id })).toBe(0);

      // Stale worker cannot reintroduce occurrences after CANCELLED
      const postCancelPersist = await persistScanFindingsWithLease({
        scanId: cancelScan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: cancelToken,
        findings: [makeFindingInput({ fingerprint: 'e'.repeat(64) })] as never,
        now: new Date(t0.getTime() + 14_000),
      });
      expect(postCancelPersist.status).toBe('INVALID_SCAN_STATE');
      expect(await ScanFindingOccurrenceModel.countDocuments({ scanId: cancelScan.id })).toBe(0);

      // Completed scan and other tenant's scan occurrences remain completely intact
      expect(await ScanFindingOccurrenceModel.countDocuments({ scanId: completedScan.id })).toBe(1);
      expect(
        await ScanFindingOccurrenceModel.countDocuments({
          organizationId: orgB,
          scanId: otherTenantScan.id,
        })
      ).toBe(1);
    });

    it('TERM-AUDIT-001 (1): concurrent persistScanFindingsWithLease vs failScanWithLease leaves FAILED scan with zero occurrences', async () => {
      const t0 = new Date('2026-12-05T10:00:00.000Z');
      const { scan: controlScan, leaseToken: controlToken } = await createInProgressScan(t0);
      await persistScanFindingsWithLease({
        scanId: controlScan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: controlToken,
        findings: [makeFindingInput({ fingerprint: '0'.repeat(64) })] as never,
        now: t0,
      });
      await completeScanWithLease({
        scanId: controlScan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: controlToken,
        now: new Date(t0.getTime() + 500),
      });

      const { scan, leaseToken } = await createInProgressScan(new Date(t0.getTime() + 1_000));
      // Pre-populate an earlier incremental occurrence so failScanWithLease must also clean prior state
      const initialPersist = await persistScanFindingsWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken,
        findings: [makeFindingInput({ fingerprint: '1'.repeat(64) })] as never,
        now: new Date(t0.getTime() + 1_100),
      });
      expect(initialPersist.status).toBe('PERSISTED');

      // Controlled barrier: pause persistScanFindingsWithLease mid-transaction at occurrence bulkWrite
      // while failScanWithLease commits FAILED, forcing WiredTiger WriteConflict rollback & retry.
      const originalBulkWrite = ScanFindingOccurrenceModel.bulkWrite.bind(
        ScanFindingOccurrenceModel
      );
      let resolveBulkWriteEntered!: () => void;
      const bulkWriteEntered = new Promise<void>((resolve) => {
        resolveBulkWriteEntered = resolve;
      });
      let resolveFailCommitted!: () => void;
      const failCommitted = new Promise<void>((resolve) => {
        resolveFailCommitted = resolve;
      });

      const bulkWriteSpy = vi
        .spyOn(ScanFindingOccurrenceModel, 'bulkWrite')
        .mockImplementationOnce(async (writes, options) => {
          resolveBulkWriteEntered();
          await failCommitted;
          return await originalBulkWrite(writes, options);
        });

      const persistPromise = persistScanFindingsWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken,
        findings: [makeFindingInput({ fingerprint: '2'.repeat(64) })] as never,
        now: new Date(t0.getTime() + 1_200),
      });

      await bulkWriteEntered;
      const failPromise = failScanWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken,
        failureCode: ScanFailureCodeValue.SCANNER_EXECUTION_FAILED,
        failureMessage: 'Concurrent scanner failure',
        now: new Date(t0.getTime() + 1_300),
      }).then((res) => {
        resolveFailCommitted();
        return res;
      });

      const [persistRes, failRes] = await Promise.all([persistPromise, failPromise]);
      bulkWriteSpy.mockRestore();

      expect(failRes.status).toBe('UPDATED');
      expect(persistRes.status).toBe('INVALID_SCAN_STATE');

      const finalScan = await ScanModel.findById(scan.id).lean();
      expect(finalScan?.status).toBe(ScanLifecycleStatusValue.FAILED);
      expect(finalScan?.isActive).toBe(false);
      expect(finalScan?.lease).toBeNull();
      expect(finalScan?.findingSummary).toBeNull();
      expect(
        await ScanFindingOccurrenceModel.countDocuments({ organizationId: orgA, scanId: scan.id })
      ).toBe(0);

      // Subsequent persistence after terminal failure must be rejected
      const postFailPersist = await persistScanFindingsWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken,
        findings: [makeFindingInput({ fingerprint: '3'.repeat(64) })] as never,
        now: new Date(t0.getTime() + 1_400),
      });
      expect(postFailPersist.status).toBe('INVALID_SCAN_STATE');
      expect(
        await ScanFindingOccurrenceModel.countDocuments({ organizationId: orgA, scanId: scan.id })
      ).toBe(0);

      // Unbarriered Promise.all race between persistScanFindingsWithLease and failScanWithLease
      const { scan: raceScan, leaseToken: raceToken } = await createInProgressScan(
        new Date(t0.getTime() + 2_000)
      );
      const [racePersist, raceFail] = await Promise.all([
        persistScanFindingsWithLease({
          scanId: raceScan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken: raceToken,
          findings: [makeFindingInput({ fingerprint: '4'.repeat(64) })] as never,
          now: new Date(t0.getTime() + 2_100),
        }),
        failScanWithLease({
          scanId: raceScan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken: raceToken,
          failureCode: ScanFailureCodeValue.SCANNER_EXECUTION_FAILED,
          failureMessage: 'Parallel fail race',
          now: new Date(t0.getTime() + 2_100),
        }),
      ]);
      expect(raceFail.status).toBe('UPDATED');
      expect(['PERSISTED', 'INVALID_SCAN_STATE', 'STALE_OR_CONFLICT']).toContain(
        racePersist.status
      );
      const raceScanDoc = await ScanModel.findById(raceScan.id).lean();
      expect(raceScanDoc?.status).toBe(ScanLifecycleStatusValue.FAILED);
      expect(raceScanDoc?.findingSummary).toBeNull();
      expect(
        await ScanFindingOccurrenceModel.countDocuments({
          organizationId: orgA,
          scanId: raceScan.id,
        })
      ).toBe(0);

      // Control scan occurrences remain untouched
      expect(
        await ScanFindingOccurrenceModel.countDocuments({
          organizationId: orgA,
          scanId: controlScan.id,
        })
      ).toBe(1);
    });

    it('TERM-AUDIT-001 (2): concurrent persistScanFindingsWithLease vs cancelScanWithLease leaves CANCELLED scan with zero occurrences', async () => {
      const t0 = new Date('2026-12-05T10:10:00.000Z');
      const { scan, leaseToken } = await createInProgressScan(t0);
      await persistScanFindingsWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken,
        findings: [makeFindingInput({ fingerprint: '1'.repeat(64) })] as never,
        now: new Date(t0.getTime() + 100),
      });

      const originalBulkWrite = ScanFindingOccurrenceModel.bulkWrite.bind(
        ScanFindingOccurrenceModel
      );
      let resolveBulkWriteEntered!: () => void;
      const bulkWriteEntered = new Promise<void>((resolve) => {
        resolveBulkWriteEntered = resolve;
      });
      let resolveCancelCommitted!: () => void;
      const cancelCommitted = new Promise<void>((resolve) => {
        resolveCancelCommitted = resolve;
      });

      const bulkWriteSpy = vi
        .spyOn(ScanFindingOccurrenceModel, 'bulkWrite')
        .mockImplementationOnce(async (writes, options) => {
          resolveBulkWriteEntered();
          await cancelCommitted;
          return await originalBulkWrite(writes, options);
        });

      const persistPromise = persistScanFindingsWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken,
        findings: [makeFindingInput({ fingerprint: '2'.repeat(64) })] as never,
        now: new Date(t0.getTime() + 200),
      });

      await bulkWriteEntered;
      const cancelPromise = cancelScanWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken,
        now: new Date(t0.getTime() + 300),
      }).then((res) => {
        resolveCancelCommitted();
        return res;
      });

      const [persistRes, cancelRes] = await Promise.all([persistPromise, cancelPromise]);
      bulkWriteSpy.mockRestore();

      expect(cancelRes.status).toBe('UPDATED');
      expect(persistRes.status).toBe('INVALID_SCAN_STATE');

      const finalScan = await ScanModel.findById(scan.id).lean();
      expect(finalScan?.status).toBe(ScanLifecycleStatusValue.CANCELLED);
      expect(finalScan?.isActive).toBe(false);
      expect(finalScan?.lease).toBeNull();
      expect(finalScan?.findingSummary).toBeNull();
      expect(
        await ScanFindingOccurrenceModel.countDocuments({ organizationId: orgA, scanId: scan.id })
      ).toBe(0);

      // Unbarriered Promise.all race between persistScanFindingsWithLease and cancelScanWithLease
      const { scan: raceScan, leaseToken: raceToken } = await createInProgressScan(
        new Date(t0.getTime() + 1_000)
      );
      const [racePersist, raceCancel] = await Promise.all([
        persistScanFindingsWithLease({
          scanId: raceScan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken: raceToken,
          findings: [makeFindingInput({ fingerprint: '5'.repeat(64) })] as never,
          now: new Date(t0.getTime() + 1_100),
        }),
        cancelScanWithLease({
          scanId: raceScan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken: raceToken,
          now: new Date(t0.getTime() + 1_100),
        }),
      ]);
      expect(raceCancel.status).toBe('UPDATED');
      expect([
        'PERSISTED',
        'INVALID_SCAN_STATE',
        'CANCEL_REQUESTED',
        'STALE_OR_CONFLICT',
      ]).toContain(racePersist.status);
      const raceScanDoc = await ScanModel.findById(raceScan.id).lean();
      expect(raceScanDoc?.status).toBe(ScanLifecycleStatusValue.CANCELLED);
      expect(raceScanDoc?.findingSummary).toBeNull();
      expect(
        await ScanFindingOccurrenceModel.countDocuments({
          organizationId: orgA,
          scanId: raceScan.id,
        })
      ).toBe(0);
    });

    it('TERM-AUDIT-001 (3): concurrent terminal transitions (fail vs cancel, and complete vs fail) resolve deterministically', async () => {
      const t0 = new Date('2026-12-05T10:20:00.000Z');
      // A) failScanWithLease vs cancelScanWithLease on IN_PROGRESS scan with persisted findings
      const { scan: fcScan, leaseToken: fcToken } = await createInProgressScan(t0);
      await persistScanFindingsWithLease({
        scanId: fcScan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: fcToken,
        findings: [
          makeFindingInput({ fingerprint: '1'.repeat(64) }),
          makeFindingInput({ fingerprint: '2'.repeat(64) }),
        ] as never,
        now: new Date(t0.getTime() + 100),
      });

      const [failOutcome, cancelOutcome] = await Promise.all([
        failScanWithLease({
          scanId: fcScan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken: fcToken,
          failureCode: ScanFailureCodeValue.SCANNER_EXECUTION_FAILED,
          failureMessage: 'Terminal fail race',
          now: new Date(t0.getTime() + 200),
        }),
        cancelScanWithLease({
          scanId: fcScan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken: fcToken,
          now: new Date(t0.getTime() + 200),
        }),
      ]);

      const outcomes = [failOutcome.status, cancelOutcome.status].sort();
      expect(outcomes).toEqual(['STALE_OR_CONFLICT', 'UPDATED']);

      const fcDoc = await ScanModel.findById(fcScan.id).lean();
      expect(fcDoc?.isActive).toBe(false);
      expect(fcDoc?.lease).toBeNull();
      expect(fcDoc?.findingSummary).toBeNull();
      if (failOutcome.status === 'UPDATED') {
        expect(fcDoc?.status).toBe(ScanLifecycleStatusValue.FAILED);
        expect(cancelOutcome.scan?.status).toBe(ScanLifecycleStatusValue.FAILED);
      } else {
        expect(fcDoc?.status).toBe(ScanLifecycleStatusValue.CANCELLED);
        expect(failOutcome.scan?.status).toBe(ScanLifecycleStatusValue.CANCELLED);
      }
      expect(
        await ScanFindingOccurrenceModel.countDocuments({ organizationId: orgA, scanId: fcScan.id })
      ).toBe(0);

      // B) completeScanWithLease vs failScanWithLease on IN_PROGRESS scan with persisted findings:
      // if complete wins, losing failScanWithLease must NOT delete occurrences or clear findingSummary
      const { scan: cfScan, leaseToken: cfToken } = await createInProgressScan(
        new Date(t0.getTime() + 1_000)
      );
      await persistScanFindingsWithLease({
        scanId: cfScan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: cfToken,
        findings: [makeFindingInput({ fingerprint: '3'.repeat(64) })] as never,
        now: new Date(t0.getTime() + 1_100),
      });

      const [completeOutcome, failAfterCompleteOutcome] = await Promise.all([
        completeScanWithLease({
          scanId: cfScan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken: cfToken,
          now: new Date(t0.getTime() + 1_200),
        }),
        failScanWithLease({
          scanId: cfScan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken: cfToken,
          failureCode: ScanFailureCodeValue.SCANNER_EXECUTION_FAILED,
          failureMessage: 'Competing fail',
          now: new Date(t0.getTime() + 1_200),
        }),
      ]);

      expect([completeOutcome.status, failAfterCompleteOutcome.status].sort()).toEqual([
        'STALE_OR_CONFLICT',
        'UPDATED',
      ]);

      const cfDoc = await ScanModel.findById(cfScan.id).lean();
      expect(cfDoc?.isActive).toBe(false);
      if (completeOutcome.status === 'UPDATED') {
        expect(cfDoc?.status).toBe(ScanLifecycleStatusValue.COMPLETED);
        expect(cfDoc?.findingSummary?.totalFindings).toBe(1);
        expect(
          await ScanFindingOccurrenceModel.countDocuments({
            organizationId: orgA,
            scanId: cfScan.id,
          })
        ).toBe(1);
      } else {
        expect(cfDoc?.status).toBe(ScanLifecycleStatusValue.FAILED);
        expect(cfDoc?.findingSummary).toBeNull();
        expect(
          await ScanFindingOccurrenceModel.countDocuments({
            organizationId: orgA,
            scanId: cfScan.id,
          })
        ).toBe(0);
      }
    });

    it('TERM-AUDIT-001 (4): cancelScanWithLease rolls back transaction completely if occurrence deleteMany fails', async () => {
      const t0 = new Date('2026-12-05T10:30:00.000Z');
      const { scan, leaseToken } = await createInProgressScan(t0);
      const persisted = await persistScanFindingsWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken,
        findings: [
          makeFindingInput({ fingerprint: '1'.repeat(64) }),
          makeFindingInput({ fingerprint: '2'.repeat(64), severity: Severity.CRITICAL }),
        ] as never,
        now: new Date(t0.getTime() + 100),
      });
      expect(persisted.status).toBe('PERSISTED');

      const deleteSpy = vi
        .spyOn(ScanFindingOccurrenceModel, 'deleteMany')
        .mockRejectedValueOnce(new Error('Simulated cancel deleteMany failure'));

      await expect(
        cancelScanWithLease({
          scanId: scan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken,
          now: new Date(t0.getTime() + 200),
        })
      ).rejects.toThrow('Simulated cancel deleteMany failure');
      deleteSpy.mockRestore();

      const scanAfterRollback = await ScanModel.findById(scan.id).lean();
      expect(scanAfterRollback?.status).toBe(ScanLifecycleStatusValue.IN_PROGRESS);
      expect(scanAfterRollback?.isActive).toBe(true);
      expect(scanAfterRollback?.cancelledAt).toBeNull();
      expect(scanAfterRollback?.findingSummary?.totalFindings).toBe(2);
      expect(
        await ScanFindingOccurrenceModel.countDocuments({ organizationId: orgA, scanId: scan.id })
      ).toBe(2);

      // Subsequent legitimate cancelScanWithLease succeeds and cleans up
      const cancelOk = await cancelScanWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken,
        now: new Date(t0.getTime() + 300),
      });
      expect(cancelOk.status).toBe('UPDATED');
      expect(cancelOk.scan?.status).toBe(ScanLifecycleStatusValue.CANCELLED);
      expect(cancelOk.scan?.findingSummary).toBeNull();
      expect(
        await ScanFindingOccurrenceModel.countDocuments({ organizationId: orgA, scanId: scan.id })
      ).toBe(0);
    });

    it('TERM-AUDIT-001 (5): stale Attempt 1 fail/cancel after lease reclamation cannot delete Attempt 2 findings or alter scan state', async () => {
      const t0 = new Date('2026-12-05T10:40:00.000Z');
      const { scan, leaseToken: token1 } = await createInProgressScan(t0, { maxAttempts: 3 });

      const f1 = makeFindingInput({ fingerprint: '1'.repeat(64), severity: Severity.MEDIUM });
      const f2 = makeFindingInput({ fingerprint: '2'.repeat(64), severity: Severity.HIGH });
      const f3 = makeFindingInput({ fingerprint: '3'.repeat(64), severity: Severity.CRITICAL });

      const p1 = await persistScanFindingsWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: token1,
        expectedAttemptCount: 1,
        findings: [f1] as never,
        now: new Date(t0.getTime() + 1_000),
      });
      expect(p1.status).toBe('PERSISTED');
      expect(
        await ScanFindingOccurrenceModel.countDocuments({ organizationId: orgA, scanId: scan.id })
      ).toBe(1);

      // Lease expires -> reclaimed for Attempt 2
      const tReclaim = new Date(t0.getTime() + 61_000);
      const reclaimed = await reclaimExpiredScanLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        workerId: 'security-worker-2',
        leaseDurationMs: 60_000,
        now: tReclaim,
      });
      expect(reclaimed.status).toBe('RECLAIMED');
      if (reclaimed.status !== 'RECLAIMED') return;
      expect(
        await ScanFindingOccurrenceModel.countDocuments({ organizationId: orgA, scanId: scan.id })
      ).toBe(0);

      const sha2 = 'f'.repeat(40);
      await setScanResolvedCommitWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: reclaimed.leaseToken,
        resolvedCommitSha: sha2,
        now: new Date(tReclaim.getTime() + 100),
      });
      await transitionScanToInProgress({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: reclaimed.leaseToken,
        acquisition: {
          resolvedCommitSha: sha2,
          compressedArchiveBytes: 512,
          extractedBytes: 2048,
          extractedFileCount: 8,
        },
        now: new Date(tReclaim.getTime() + 200),
      });

      const p2 = await persistScanFindingsWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: reclaimed.leaseToken,
        expectedAttemptCount: 2,
        findings: [f2, f3] as never,
        now: new Date(tReclaim.getTime() + 300),
      });
      expect(p2.status).toBe('PERSISTED');

      // Stale Attempt 1 worker attempts failScanWithLease and cancelScanWithLease concurrently
      // (including with a skewed clock earlier than Attempt 1's original lease expiry)
      const [staleFail, staleCancel] = await Promise.all([
        failScanWithLease({
          scanId: scan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken: token1,
          failureCode: ScanFailureCodeValue.SCANNER_EXECUTION_FAILED,
          failureMessage: 'Stale Attempt 1 fail',
          now: new Date(t0.getTime() + 10_000),
        }),
        cancelScanWithLease({
          scanId: scan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken: token1,
          now: new Date(tReclaim.getTime() + 400),
        }),
      ]);

      expect(staleFail.status).toBe('STALE_OR_CONFLICT');
      expect(staleCancel.status).toBe('STALE_OR_CONFLICT');

      // Attempt 2 scan state and occurrences remain completely intact
      const activeScan = await ScanModel.findById(scan.id).lean();
      expect(activeScan?.status).toBe(ScanLifecycleStatusValue.IN_PROGRESS);
      expect(activeScan?.isActive).toBe(true);
      expect(activeScan?.attemptCount).toBe(2);
      expect(activeScan?.findingSummary).toEqual({
        totalFindings: 2,
        criticalCount: 1,
        highCount: 1,
        mediumCount: 0,
        lowCount: 0,
        infoCount: 0,
      });

      const attempt2Occs = await ScanFindingOccurrenceModel.find({
        organizationId: orgA,
        scanId: scan.id,
      }).lean();
      expect(attempt2Occs).toHaveLength(2);
      expect(attempt2Occs.every((occ) => occ.attemptCount === 2 && occ.commitSha === sha2)).toBe(
        true
      );
      expect(attempt2Occs.map((occ) => occ.fingerprint).sort()).toEqual([
        '2'.repeat(64),
        '3'.repeat(64),
      ]);
    });

    it('enforces BRANCH-CONSIST-001: out-of-order older scan cannot overwrite newer snapshot, regress lastSeenAt, or reopen post-observation resolved findings', async () => {
      const tOlder = new Date('2026-04-10T10:00:00.000Z');
      const tNewer = new Date('2026-04-10T10:01:00.000Z');
      const tNewerPersist = new Date('2026-04-10T10:02:00.000Z');
      const tResolved = new Date('2026-04-10T10:02:30.000Z');
      const tOlderPersist = new Date('2026-04-10T10:03:00.000Z');
      const tFutureScan = new Date('2026-04-10T10:05:00.000Z');
      const fp = '7'.repeat(64);
      const fpDismissed = '8'.repeat(64);
      const fpFalsePositive = '9'.repeat(64);

      const { scan: olderScan, leaseToken: olderToken } = await createInProgressScan(tOlder, {
        leaseDurationMs: 600_000,
      });
      const { scan: newerScan, leaseToken: newerToken } = await createInProgressScan(tNewer, {
        leaseDurationMs: 600_000,
      });

      // Newer scan persists first
      const newerRes = await persistScanFindingsWithLease({
        scanId: newerScan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: newerToken,
        expectedAttemptCount: 1,
        findings: [
          makeFindingInput({
            fingerprint: fp,
            severity: Severity.CRITICAL,
            title: 'Newer commit SQLi',
            location: { filePath: 'src/new.ts', startLine: 42, endLine: 45 },
            evidence: { redactedExcerpt: 'newer-excerpt', digestSha256: 'b'.repeat(64) },
          }),
          makeFindingInput({ fingerprint: fpDismissed, severity: Severity.MEDIUM }),
          makeFindingInput({ fingerprint: fpFalsePositive, severity: Severity.LOW }),
        ] as never,
        now: tNewerPersist,
      });
      expect(newerRes.status).toBe('PERSISTED');

      // Mark fp RESOLVED at tResolved (after tOlder and tNewer), and triage the others
      await VulnerabilityFindingModel.updateOne(
        { organizationId: orgA, projectId: projectA1, branchKey: 'main', fingerprint: fp },
        { $set: { status: FindingStatusValue.RESOLVED, resolvedAt: tResolved } }
      );
      await VulnerabilityFindingModel.updateOne(
        {
          organizationId: orgA,
          projectId: projectA1,
          branchKey: 'main',
          fingerprint: fpDismissed,
        },
        { $set: { status: FindingStatusValue.DISMISSED, resolvedAt: null } }
      );
      await VulnerabilityFindingModel.updateOne(
        {
          organizationId: orgA,
          projectId: projectA1,
          branchKey: 'main',
          fingerprint: fpFalsePositive,
        },
        { $set: { status: FindingStatusValue.FALSE_POSITIVE, resolvedAt: null } }
      );

      // Older scan persists AFTER newer scan (and after resolution)
      const olderRes = await persistScanFindingsWithLease({
        scanId: olderScan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: olderToken,
        expectedAttemptCount: 1,
        findings: [
          makeFindingInput({
            fingerprint: fp,
            severity: Severity.LOW,
            title: 'Older commit SQLi',
            location: { filePath: 'src/old.ts', startLine: 10, endLine: 10 },
            evidence: { redactedExcerpt: 'older-excerpt', digestSha256: 'c'.repeat(64) },
          }),
          makeFindingInput({ fingerprint: fpDismissed, severity: Severity.HIGH }),
          makeFindingInput({ fingerprint: fpFalsePositive, severity: Severity.HIGH }),
        ] as never,
        now: tOlderPersist,
      });
      expect(olderRes.status).toBe('PERSISTED');

      const vf = await VulnerabilityFindingModel.findOne({
        organizationId: orgA,
        projectId: projectA1,
        branchKey: 'main',
        fingerprint: fp,
      }).lean();
      expect(vf?.latestScanId?.toString()).toBe(newerScan.id);
      expect(vf?.latestSnapshotAt?.toISOString()).toBe(tNewer.toISOString());
      expect(vf?.severity).toBe(Severity.CRITICAL);
      expect(vf?.title).toBe('Newer commit SQLi');
      expect(vf?.location.filePath).toBe('src/new.ts');
      expect(vf?.location.startLine).toBe(42);
      expect(vf?.evidence?.redactedExcerpt).toBe('newer-excerpt');
      expect(vf?.lastSeenAt.toISOString()).toBe(tOlderPersist.toISOString());
      expect(vf?.status).toBe(FindingStatusValue.RESOLVED);
      expect(vf?.resolvedAt?.toISOString()).toBe(tResolved.toISOString());

      // Even if an older scan passes a smaller `now`, lastSeenAt never regresses
      const { scan: evenOlderScan, leaseToken: evenOlderToken } = await createInProgressScan(
        new Date('2026-04-10T09:59:00.000Z')
      );
      await persistScanFindingsWithLease({
        scanId: evenOlderScan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: evenOlderToken,
        findings: [makeFindingInput({ fingerprint: fp, severity: Severity.INFO })] as never,
        now: new Date('2026-04-10T09:59:30.000Z'),
      });
      const vfAfterPastNow = await VulnerabilityFindingModel.findOne({
        organizationId: orgA,
        projectId: projectA1,
        branchKey: 'main',
        fingerprint: fp,
      }).lean();
      expect(vfAfterPastNow?.lastSeenAt.toISOString()).toBe(tOlderPersist.toISOString());

      // DISMISSED and FALSE_POSITIVE remain preserved
      const vfDismissed = await VulnerabilityFindingModel.findOne({
        organizationId: orgA,
        projectId: projectA1,
        branchKey: 'main',
        fingerprint: fpDismissed,
      }).lean();
      const vfFalsePos = await VulnerabilityFindingModel.findOne({
        organizationId: orgA,
        projectId: projectA1,
        branchKey: 'main',
        fingerprint: fpFalsePositive,
      }).lean();
      expect(vfDismissed?.status).toBe(FindingStatusValue.DISMISSED);
      expect(vfFalsePos?.status).toBe(FindingStatusValue.FALSE_POSITIVE);

      // A genuinely newer scan observed AFTER tResolved reopens RESOLVED -> OPEN,
      // while still preserving DISMISSED and FALSE_POSITIVE
      const { scan: futureScan, leaseToken: futureToken } = await createInProgressScan(tFutureScan);
      await persistScanFindingsWithLease({
        scanId: futureScan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: futureToken,
        findings: [
          makeFindingInput({ fingerprint: fp, severity: Severity.HIGH }),
          makeFindingInput({ fingerprint: fpDismissed, severity: Severity.CRITICAL }),
          makeFindingInput({ fingerprint: fpFalsePositive, severity: Severity.CRITICAL }),
        ] as never,
        now: new Date(tFutureScan.getTime() + 1_000),
      });

      const vfReopened = await VulnerabilityFindingModel.findOne({
        organizationId: orgA,
        projectId: projectA1,
        branchKey: 'main',
        fingerprint: fp,
      }).lean();
      expect(vfReopened?.status).toBe(FindingStatusValue.OPEN);
      expect(vfReopened?.resolvedAt).toBeNull();
      expect(vfReopened?.latestScanId?.toString()).toBe(futureScan.id);

      const vfDismissedAfterFuture = await VulnerabilityFindingModel.findOne({
        organizationId: orgA,
        projectId: projectA1,
        branchKey: 'main',
        fingerprint: fpDismissed,
      }).lean();
      const vfFalsePosAfterFuture = await VulnerabilityFindingModel.findOne({
        organizationId: orgA,
        projectId: projectA1,
        branchKey: 'main',
        fingerprint: fpFalsePositive,
      }).lean();
      expect(vfDismissedAfterFuture?.status).toBe(FindingStatusValue.DISMISSED);
      expect(vfFalsePosAfterFuture?.status).toBe(FindingStatusValue.FALSE_POSITIVE);
    });

    it('enforces BRANCH-CONSIST-001 under concurrent Promise.all persistence on the same branch', async () => {
      const tOlder = new Date('2026-04-10T11:00:00.000Z');
      const tNewer = new Date('2026-04-10T11:05:00.000Z');
      const fp = 'a'.repeat(64);

      const { scan: olderScan, leaseToken: olderToken } = await createInProgressScan(tOlder, {
        leaseDurationMs: 600_000,
      });
      const { scan: newerScan, leaseToken: newerToken } = await createInProgressScan(tNewer, {
        leaseDurationMs: 600_000,
      });

      const [resA, resB] = await Promise.all([
        persistScanFindingsWithLease({
          scanId: olderScan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken: olderToken,
          findings: [
            makeFindingInput({
              fingerprint: fp,
              severity: Severity.LOW,
              location: { filePath: 'src/concurrent-old.ts', startLine: 5, endLine: 5 },
            }),
          ] as never,
          now: new Date(tNewer.getTime() + 5_000),
        }),
        persistScanFindingsWithLease({
          scanId: newerScan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken: newerToken,
          findings: [
            makeFindingInput({
              fingerprint: fp,
              severity: Severity.CRITICAL,
              location: { filePath: 'src/concurrent-new.ts', startLine: 99, endLine: 100 },
            }),
          ] as never,
          now: new Date(tNewer.getTime() + 1_000),
        }),
      ]);

      expect(resA.status).toBe('PERSISTED');
      expect(resB.status).toBe('PERSISTED');

      const vf = await VulnerabilityFindingModel.findOne({
        organizationId: orgA,
        projectId: projectA1,
        branchKey: 'main',
        fingerprint: fp,
      }).lean();
      expect(vf?.latestScanId?.toString()).toBe(newerScan.id);
      expect(vf?.severity).toBe(Severity.CRITICAL);
      expect(vf?.location.filePath).toBe('src/concurrent-new.ts');
      expect(vf?.lastSeenAt.toISOString()).toBe(new Date(tNewer.getTime() + 5_000).toISOString());
    });

    it('enforces BRANCH-CONSIST-002: deterministic duplicate fingerprint merging invariant to input order and incremental calls', async () => {
      const t0 = new Date('2026-04-10T12:00:00.000Z');
      const fp1 = 'b'.repeat(64);
      const fp2 = 'c'.repeat(64);
      const fp3 = 'd'.repeat(64);

      const lowEntry = makeFindingInput({
        fingerprint: fp1,
        scannerName: 'semgrep',
        ruleId: 'rule-low',
        severity: Severity.LOW,
        confidence: FindingConfidenceValue.HIGH,
        title: 'Low variant',
        cweIds: ['CWE-200'],
        cveIds: ['CVE-2024-0002'],
        references: ['https://example.com/b'],
        location: { filePath: 'src/low.ts', startLine: 1, endLine: 1 },
        evidence: { redactedExcerpt: 'low-excerpt', digestSha256: '1'.repeat(64) },
      });

      const criticalEntry = makeFindingInput({
        fingerprint: fp1,
        scannerName: 'trivy',
        ruleId: 'rule-crit',
        severity: Severity.CRITICAL,
        confidence: FindingConfidenceValue.LOW,
        title: 'Critical variant',
        cweIds: ['CWE-89'],
        cveIds: ['CVE-2024-0001'],
        references: ['https://example.com/a'],
        location: { filePath: 'src/crit.ts', startLine: 50, endLine: null },
        evidence: { redactedExcerpt: 'crit-excerpt', digestSha256: '2'.repeat(64) },
      });

      // Equal severity & confidence tie-breaking: location specificity wins
      const sparseTie = makeFindingInput({
        fingerprint: fp2,
        severity: Severity.MEDIUM,
        confidence: FindingConfidenceValue.MEDIUM,
        location: { filePath: 'src/tie-a.ts', startLine: null, endLine: null },
        evidence: { redactedExcerpt: 'sparse-excerpt', digestSha256: '3'.repeat(64) },
      });
      const specificTie = makeFindingInput({
        fingerprint: fp2,
        severity: Severity.MEDIUM,
        confidence: FindingConfidenceValue.MEDIUM,
        location: {
          filePath: 'src/tie-b.ts',
          startLine: 10,
          endLine: 12,
          startColumn: 2,
          endColumn: 20,
        },
        evidence: { redactedExcerpt: 'specific-excerpt', digestSha256: '4'.repeat(64) },
      });

      // Run 1: [lowEntry, criticalEntry, sparseTie, specificTie]
      const { scan: scan1, leaseToken: token1 } = await createInProgressScan(t0);
      const res1 = await persistScanFindingsWithLease({
        scanId: scan1.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: token1,
        findings: [lowEntry, criticalEntry, sparseTie, specificTie] as never,
        now: t0,
      });
      expect(res1.status).toBe('PERSISTED');

      // Run 2 on separate branch with reversed order: [specificTie, sparseTie, criticalEntry, lowEntry]
      const { scan: scan2, leaseToken: token2 } = await createInProgressScan(t0, {
        branch: 'feature/reversed',
      });
      const res2 = await persistScanFindingsWithLease({
        scanId: scan2.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: token2,
        findings: [specificTie, sparseTie, criticalEntry, lowEntry] as never,
        now: t0,
      });
      expect(res2.status).toBe('PERSISTED');

      if (res1.status === 'PERSISTED' && res2.status === 'PERSISTED') {
        expect(res1.findingSummary).toEqual({
          totalFindings: 2,
          criticalCount: 1,
          highCount: 0,
          mediumCount: 1,
          lowCount: 0,
          infoCount: 0,
        });
        expect(res2.findingSummary).toEqual(res1.findingSummary);
      }

      const [vf1, vf2] = await Promise.all([
        VulnerabilityFindingModel.findOne({
          organizationId: orgA,
          projectId: projectA1,
          branchKey: 'main',
          fingerprint: fp1,
        }).lean(),
        VulnerabilityFindingModel.findOne({
          organizationId: orgA,
          projectId: projectA1,
          branchKey: 'feature/reversed',
          fingerprint: fp1,
        }).lean(),
      ]);

      expect(vf1?.severity).toBe(Severity.CRITICAL);
      expect(vf1?.location.filePath).toBe('src/crit.ts');
      expect(vf1?.evidence?.redactedExcerpt).toBe('crit-excerpt');
      expect(vf1?.cweIds).toEqual(['CWE-200', 'CWE-89']);
      expect(vf1?.cveIds).toEqual(['CVE-2024-0001', 'CVE-2024-0002']);
      expect(vf1?.references).toEqual(['https://example.com/a', 'https://example.com/b']);

      expect(vf2?.severity).toBe(vf1?.severity);
      expect(vf2?.location).toEqual(vf1?.location);
      expect(vf2?.evidence).toEqual(vf1?.evidence);
      expect(vf2?.cweIds).toEqual(vf1?.cweIds);
      expect(vf2?.cveIds).toEqual(vf1?.cveIds);
      expect(vf2?.references).toEqual(vf1?.references);

      const vfTie1 = await VulnerabilityFindingModel.findOne({
        organizationId: orgA,
        projectId: projectA1,
        branchKey: 'main',
        fingerprint: fp2,
      }).lean();
      expect(vfTie1?.location.filePath).toBe('src/tie-b.ts');
      expect(vfTie1?.evidence?.redactedExcerpt).toBe('specific-excerpt');

      // Incremental call on scan1 with colliding fp1 (different severity/location) and new fp3:
      // fp1 must NOT diverge between ScanFindingOccurrence and VulnerabilityFinding, while fp3 is added.
      const incrementalRes = await persistScanFindingsWithLease({
        scanId: scan1.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: token1,
        findings: [
          makeFindingInput({
            fingerprint: fp1,
            severity: Severity.INFO,
            location: { filePath: 'src/should-not-overwrite.ts', startLine: 1, endLine: 1 },
          }),
          makeFindingInput({ fingerprint: fp3, severity: Severity.HIGH }),
        ] as never,
        now: new Date(t0.getTime() + 1_000),
      });
      expect(incrementalRes.status).toBe('PERSISTED');
      if (incrementalRes.status === 'PERSISTED') {
        expect(incrementalRes.persistedCount).toBe(1);
        expect(incrementalRes.findingSummary).toEqual({
          totalFindings: 3,
          criticalCount: 1,
          highCount: 1,
          mediumCount: 1,
          lowCount: 0,
          infoCount: 0,
        });
      }

      const vf1AfterInc = await VulnerabilityFindingModel.findOne({
        organizationId: orgA,
        projectId: projectA1,
        branchKey: 'main',
        fingerprint: fp1,
      }).lean();
      const occ1AfterInc = await ScanFindingOccurrenceModel.findOne({
        organizationId: orgA,
        scanId: scan1.id,
        fingerprint: fp1,
      }).lean();
      expect(vf1AfterInc?.severity).toBe(Severity.CRITICAL);
      expect(vf1AfterInc?.location.filePath).toBe('src/crit.ts');
      expect(occ1AfterInc?.severity).toBe(Severity.CRITICAL);
      expect(occ1AfterInc?.location.filePath).toBe('src/crit.ts');
    });

    it('enforces MAX_FINDINGS_PER_SCAN (5,000) across incremental persistence calls', async () => {
      const t0 = new Date('2026-04-10T12:30:00.000Z');
      const { scan, leaseToken } = await createInProgressScan(t0);

      // Seed 5,000 existing occurrences for this scan attempt directly
      const docs = Array.from({ length: MAX_FINDINGS_PER_SCAN }, (_, i) => ({
        organizationId: new mongoose.Types.ObjectId(orgA),
        projectId: new mongoose.Types.ObjectId(projectA1),
        scanId: new mongoose.Types.ObjectId(scan.id),
        findingId: new mongoose.Types.ObjectId(),
        attemptCount: 1,
        commitSha: 'a'.repeat(40),
        fingerprint: i.toString(16).padStart(64, '0'),
        scanner: { scannerName: 'semgrep', scannerVersion: null },
        ruleId: 'bulk-rule',
        category: FindingCategoryValue.SAST,
        severity: Severity.LOW,
        confidence: null,
        title: `Bulk finding ${i}`,
        location: { filePath: 'src/bulk.ts', startLine: 1, endLine: 1 },
        evidence: { redactedExcerpt: null, digestSha256: null },
        cweIds: [],
        cveIds: [],
        detectedAt: t0,
      }));
      await ScanFindingOccurrenceModel.insertMany(docs);

      await expect(
        persistScanFindingsWithLease({
          scanId: scan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken,
          findings: [makeFindingInput({ fingerprint: 'f'.repeat(64) })] as never,
          now: t0,
        })
      ).rejects.toThrow(/exceed maximum of 5000/i);
    });

    it('enforces BRANCH-CONSIST-003: normalizes refs/heads/* consistently while isolating tags, pull refs, case, and distinct branches', async () => {
      const t0 = new Date('2026-04-10T13:00:00.000Z');
      const fp = 'e'.repeat(64);

      const { scan: mainScan, leaseToken: mainToken } = await createInProgressScan(t0, {
        branch: 'main',
      });
      await persistScanFindingsWithLease({
        scanId: mainScan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: mainToken,
        findings: [makeFindingInput({ fingerprint: fp, severity: Severity.MEDIUM })] as never,
        now: t0,
      });

      // Dismiss on 'main'
      await VulnerabilityFindingModel.updateOne(
        { organizationId: orgA, projectId: projectA1, branchKey: 'main', fingerprint: fp },
        { $set: { status: FindingStatusValue.DISMISSED } }
      );

      // Scan with 'refs/heads/main' maps to the SAME VulnerabilityFinding ('main') and preserves DISMISSED
      const t1 = new Date(t0.getTime() + 1_000);
      const { scan: refsMainScan, leaseToken: refsMainToken } = await createInProgressScan(t1, {
        branch: 'refs/heads/main',
      });
      await persistScanFindingsWithLease({
        scanId: refsMainScan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: refsMainToken,
        findings: [makeFindingInput({ fingerprint: fp, severity: Severity.HIGH })] as never,
        now: t1,
      });

      const mainFindings = await VulnerabilityFindingModel.find({
        organizationId: orgA,
        projectId: projectA1,
        fingerprint: fp,
      }).lean();
      expect(mainFindings).toHaveLength(1);
      expect(mainFindings[0]?.branchKey).toBe('main');
      expect(mainFindings[0]?.status).toBe(FindingStatusValue.DISMISSED);
      expect(mainFindings[0]?.severity).toBe(Severity.HIGH);

      // feature/example and refs/heads/feature/example share one branchKey
      const { scan: featScan, leaseToken: featToken } = await createInProgressScan(t0, {
        branch: 'feature/example',
      });
      await persistScanFindingsWithLease({
        scanId: featScan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: featToken,
        findings: [makeFindingInput({ fingerprint: fp })] as never,
        now: t0,
      });
      const { scan: refsFeatScan, leaseToken: refsFeatToken } = await createInProgressScan(t1, {
        branch: 'refs/heads/feature/example',
      });
      await persistScanFindingsWithLease({
        scanId: refsFeatScan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: refsFeatToken,
        findings: [makeFindingInput({ fingerprint: fp })] as never,
        now: t1,
      });

      // Distinct refs: refs/tags/v1.0, refs/pull/123/head, Main (case-sensitive)
      for (const distinctRef of ['refs/tags/v1.0', 'refs/pull/123/head', 'Main']) {
        const { scan: s, leaseToken: tok } = await createInProgressScan(t0, {
          branch: distinctRef,
        });
        await persistScanFindingsWithLease({
          scanId: s.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken: tok,
          findings: [makeFindingInput({ fingerprint: fp })] as never,
          now: t0,
        });
      }

      const allBranchKeys = (
        await VulnerabilityFindingModel.find({
          organizationId: orgA,
          projectId: projectA1,
          fingerprint: fp,
        })
          .select('branchKey')
          .lean<{ branchKey: string }[]>()
      )
        .map((r) => r.branchKey)
        .sort();

      expect(allBranchKeys).toEqual([
        'Main',
        'feature/example',
        'main',
        'refs/pull/123/head',
        'refs/tags/v1.0',
      ]);
    });

    it('enforces FIND-PERSIST-004: actively redacts mixed secrets and ANSI/bidi controls in excerpt, computes post-redaction digestSha256, and prevents raw secret persistence in both models', async () => {
      const t0 = new Date('2026-04-10T14:00:00.000Z');
      const { scan, leaseToken } = await createInProgressScan(t0);
      const fp = 'f'.repeat(64);
      const rawJwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.syntheticJwtSignature999';
      const rawWhsec = 'whsec_syntheticIntegrationSecret888';
      const rawPostgres = 'postgres://app:synthIntPgPass777@db.internal:5432/prod';
      const rawZeroWidthGh = 'ghp_\u200BsynthIntZwGh666555';
      const rawExcerpt = `\x1b[31mjwt=${rawJwt} whsec=${rawWhsec}\u202E ${rawPostgres} ${rawZeroWidthGh}\x1b[0m`;
      const callerRawDigest = createHash('sha256').update(rawExcerpt, 'utf8').digest('hex');

      const res = await persistScanFindingsWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken,
        findings: [
          makeFindingInput({
            fingerprint: fp,
            title: 'Hardcoded credential exposure <script>alert(1)</script>',
            description: 'Sensitive credential material detected in source.',
            references: ['https://cwe.mitre.org/data/definitions/798.html'],
            evidence: {
              redactedExcerpt: rawExcerpt,
              digestSha256: callerRawDigest,
            },
          }),
        ] as never,
        now: t0,
      });

      expect(res.status).toBe('PERSISTED');

      const [vf, occ] = await Promise.all([
        VulnerabilityFindingModel.findOne({
          organizationId: orgA,
          projectId: projectA1,
          branchKey: 'main',
          fingerprint: fp,
        }).lean(),
        ScanFindingOccurrenceModel.findOne({
          organizationId: orgA,
          scanId: scan.id,
          fingerprint: fp,
        }).lean(),
      ]);

      expect(vf).not.toBeNull();
      expect(occ).not.toBeNull();
      expect(vf?.evidence?.redactedExcerpt).toBe(occ?.evidence?.redactedExcerpt);
      expect(vf?.evidence?.digestSha256).toBe(occ?.evidence?.digestSha256);

      const expectedPostRedactionDigest = createHash('sha256')
        .update(vf!.evidence!.redactedExcerpt!, 'utf8')
        .digest('hex');
      expect(vf?.evidence?.digestSha256).toBe(expectedPostRedactionDigest);
      expect(vf?.evidence?.digestSha256).not.toBe(callerRawDigest);

      const vfJson = JSON.stringify(vf);
      const occJson = JSON.stringify(occ);
      for (const secretFragment of [
        rawJwt,
        'syntheticJwtSignature999',
        rawWhsec,
        'synthIntPgPass777',
        'synthIntZwGh666555',
        '\x1b',
        '\u202E',
        '\u200B',
      ]) {
        expect(vfJson).not.toContain(secretFragment);
        expect(occJson).not.toContain(secretFragment);
      }

      // Rejects unsafe references, bidi filePath, and unredacted secret in title without mutating DB
      await expect(
        persistScanFindingsWithLease({
          scanId: scan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken,
          findings: [
            makeFindingInput({
              fingerprint: '1'.repeat(64),
              references: ['https://example.com/cb?api_key=synthQuerySecret123'],
            }),
          ] as never,
          now: t0,
        })
      ).rejects.toThrow(/HTTPS references/i);

      await expect(
        persistScanFindingsWithLease({
          scanId: scan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken,
          findings: [
            makeFindingInput({
              fingerprint: '1'.repeat(64),
              location: { filePath: 'src/\u202Eapp.ts', startLine: 1 },
            }),
          ] as never,
          now: t0,
        })
      ).rejects.toThrow(/filePath/i);

      // Re-audit regression checks: fragment #?%74oken, encoded ghp%5F, JSON multi-word secrets,
      // username-only HTTPS tokens, and DB URIs with parentheses in password
      for (const unsafeRef of [
        'https://example.com/cb#?%74oken=synthFragSecret',
        'https://example.com/cb#/a?%74oken=synthSpaSecret',
        'https://example.com/ghp%5FsynthEncodedPathToken1234',
        'https://example.com/cb?foo=ghp%5FsynthEncodedQueryToken1234',
        'https://synthUserOnly@github.com/org/repo.git',
      ]) {
        await expect(
          persistScanFindingsWithLease({
            scanId: scan.id,
            organizationId: orgA,
            projectId: projectA1,
            leaseToken,
            findings: [
              makeFindingInput({
                fingerprint: '1'.repeat(64),
                references: [unsafeRef],
              }),
            ] as never,
            now: t0,
          })
        ).rejects.toThrow(/HTTPS references/i);
      }

      const reauditFp = 'e'.repeat(64);
      const reauditExcerpt =
        '{"Authorization": "Bearer synthReauditBearer1", "password": "my multi word pass"} https://synthUserOnlyTok9@github.com/org/repo postgres://user:p(ss)@db.internal:5432/app';
      const reauditRes = await persistScanFindingsWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken,
        findings: [
          makeFindingInput({
            fingerprint: reauditFp,
            references: ['https://example.com/docs/100%25#section-1'],
            evidence: {
              redactedExcerpt: reauditExcerpt,
              digestSha256: 'a'.repeat(64),
            },
          }),
        ] as never,
        now: t0,
      });
      expect(reauditRes.status).toBe('PERSISTED');

      const [vfReaudit, occReaudit] = await Promise.all([
        VulnerabilityFindingModel.findOne({
          organizationId: orgA,
          projectId: projectA1,
          branchKey: 'main',
          fingerprint: reauditFp,
        }).lean(),
        ScanFindingOccurrenceModel.findOne({
          organizationId: orgA,
          scanId: scan.id,
          fingerprint: reauditFp,
        }).lean(),
      ]);
      expect(vfReaudit?.evidence?.redactedExcerpt).toBe(occReaudit?.evidence?.redactedExcerpt);
      expect(vfReaudit?.evidence?.digestSha256).toBe(occReaudit?.evidence?.digestSha256);
      const vfReauditJson = JSON.stringify(vfReaudit);
      const occReauditJson = JSON.stringify(occReaudit);
      for (const secretFragment of [
        'synthReauditBearer1',
        'my multi word pass',
        'synthUserOnlyTok9',
        'p(ss)',
      ]) {
        expect(vfReauditJson).not.toContain(secretFragment);
        expect(occReauditJson).not.toContain(secretFragment);
      }
      expect(vfReaudit?.evidence?.redactedExcerpt).toContain(
        'postgres://[REDACTED_CREDENTIALS]@db.internal:5432/app'
      );
      expect(vfReaudit?.references).toEqual(['https://example.com/docs/100%25#section-1']);

      // FIND-REAUDIT3-001 & FIND-REAUDIT3-002 persistence-boundary check:
      // quoted/Digest/1-char auth headers and appended/lowercase placeholder bypasses must be actively
      // redacted consistently across VulnerabilityFinding and ScanFindingOccurrence, and fail closed in title/model validation.
      const reaudit3Fp = 'd'.repeat(64);
      const reaudit3Excerpt = [
        'Authorization: Bearer "mysecret123"',
        'Authorization: Digest username="Mufasa", realm="app", nonce="12345", response="6629fae"',
        'Authorization: Basic a',
        'X-Api-Key: [REDACTED]actualsecret99',
        'api_key=[REDACTED_my_real_key_123]',
      ].join('\n');
      const reaudit3CallerDigest = createHash('sha256')
        .update(reaudit3Excerpt, 'utf8')
        .digest('hex');

      const reaudit3Res = await persistScanFindingsWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken,
        findings: [
          makeFindingInput({
            fingerprint: reaudit3Fp,
            evidence: {
              redactedExcerpt: reaudit3Excerpt,
              digestSha256: reaudit3CallerDigest,
            },
          }),
        ] as never,
        now: t0,
      });
      expect(reaudit3Res.status).toBe('PERSISTED');

      const [vf3, occ3] = await Promise.all([
        VulnerabilityFindingModel.findOne({
          organizationId: orgA,
          projectId: projectA1,
          branchKey: 'main',
          fingerprint: reaudit3Fp,
        }).lean(),
        ScanFindingOccurrenceModel.findOne({
          organizationId: orgA,
          scanId: scan.id,
          fingerprint: reaudit3Fp,
        }).lean(),
      ]);

      expect(vf3).not.toBeNull();
      expect(occ3).not.toBeNull();
      expect(vf3?.evidence?.redactedExcerpt).toBe(occ3?.evidence?.redactedExcerpt);
      expect(vf3?.evidence?.digestSha256).toBe(occ3?.evidence?.digestSha256);
      expect(vf3?.evidence?.digestSha256).not.toBe(reaudit3CallerDigest);
      expect(vf3?.evidence?.digestSha256).toBe(
        createHash('sha256').update(vf3!.evidence!.redactedExcerpt!, 'utf8').digest('hex')
      );

      for (const secretFragment of [
        'mysecret123',
        'Mufasa',
        '6629fae',
        'actualsecret99',
        'my_real_key_123',
      ]) {
        expect(vf3?.evidence?.redactedExcerpt).not.toContain(secretFragment);
        expect(occ3?.evidence?.redactedExcerpt).not.toContain(secretFragment);
      }
      expect(vf3?.evidence?.redactedExcerpt).toContain('Authorization: Bearer [REDACTED]');
      expect(vf3?.evidence?.redactedExcerpt).toContain('Authorization: Digest [REDACTED]');
      expect(vf3?.evidence?.redactedExcerpt).toContain('Authorization: Basic [REDACTED]');
      expect(vf3?.evidence?.redactedExcerpt).toContain('X-Api-Key: [REDACTED]');
      expect(vf3?.evidence?.redactedExcerpt).toContain('api_key=[REDACTED_SECRET]');

      // Fail-closed validation in non-excerpt text fields (title) for quoted/bypass secret patterns
      await expect(
        persistScanFindingsWithLease({
          scanId: scan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken,
          findings: [
            makeFindingInput({
              fingerprint: '2'.repeat(64),
              title: 'Exposed Authorization: Bearer "mysecret123"',
            }),
          ] as never,
          now: t0,
        })
      ).rejects.toThrow();

      await expect(
        persistScanFindingsWithLease({
          scanId: scan.id,
          organizationId: orgA,
          projectId: projectA1,
          leaseToken,
          findings: [
            makeFindingInput({
              fingerprint: '3'.repeat(64),
              title: 'Bypass X-Api-Key: [REDACTED]actualsecret99',
            }),
          ] as never,
          now: t0,
        })
      ).rejects.toThrow();

      // FIND-REAUDIT4-001, 002, 003 persistence-boundary verification:
      // AWS SigV4 with `;`-delimited SignedHeaders, JSON-escaped quotes, Digest OWS around `=`, and
      // NBSP U+00A0 must redact identically in both collections with recomputed digestSha256 and
      // fail closed if left unredacted in non-excerpt text fields like title.
      const reaudit4Fp = '9'.repeat(64);
      const reaudit4Excerpt = [
        'Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=abcdef1234567890',
        '{"msg": "Authorization: Bearer \\"mysecret123\\"", "ok": true}',
        'Authorization: Digest username = "Mufasa", response = "6629fae"',
        'Authorization: Bearer\u00a0secret123',
      ].join('\n');
      const reaudit4CallerDigest = createHash('sha256')
        .update(reaudit4Excerpt, 'utf8')
        .digest('hex');

      const reaudit4Res = await persistScanFindingsWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken,
        findings: [
          makeFindingInput({
            fingerprint: reaudit4Fp,
            evidence: {
              redactedExcerpt: reaudit4Excerpt,
              digestSha256: reaudit4CallerDigest,
            },
          }),
        ] as never,
        now: t0,
      });
      expect(reaudit4Res.status).toBe('PERSISTED');

      const [vf4, occ4] = await Promise.all([
        VulnerabilityFindingModel.findOne({
          organizationId: orgA,
          projectId: projectA1,
          branchKey: 'main',
          fingerprint: reaudit4Fp,
        }).lean(),
        ScanFindingOccurrenceModel.findOne({
          organizationId: orgA,
          scanId: scan.id,
          fingerprint: reaudit4Fp,
        }).lean(),
      ]);

      expect(vf4).not.toBeNull();
      expect(occ4).not.toBeNull();
      expect(vf4?.evidence?.redactedExcerpt).toBe(occ4?.evidence?.redactedExcerpt);
      expect(vf4?.evidence?.digestSha256).toBe(occ4?.evidence?.digestSha256);
      expect(vf4?.evidence?.digestSha256).not.toBe(reaudit4CallerDigest);
      expect(vf4?.evidence?.digestSha256).toBe(
        createHash('sha256').update(vf4!.evidence!.redactedExcerpt!, 'utf8').digest('hex')
      );

      for (const secretFragment of [
        'AKIAIOSFODNN7EXAMPLE',
        'x-amz-date',
        'abcdef1234567890',
        'mysecret123',
        'Mufasa',
        '6629fae',
        'secret123',
      ]) {
        expect(vf4?.evidence?.redactedExcerpt).not.toContain(secretFragment);
        expect(occ4?.evidence?.redactedExcerpt).not.toContain(secretFragment);
      }
      expect(vf4?.evidence?.redactedExcerpt).toContain(
        'Authorization: AWS4-HMAC-SHA256 [REDACTED]'
      );
      expect(vf4?.evidence?.redactedExcerpt).toContain(
        '{"msg": "Authorization: Bearer [REDACTED]", "ok": true}'
      );
      expect(vf4?.evidence?.redactedExcerpt).toContain('Authorization: Digest [REDACTED]');
      expect(vf4?.evidence?.redactedExcerpt).toContain('Authorization: Bearer [REDACTED]');

      for (const unsafeTitle of [
        'Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=abcdef1234567890',
        '{"msg": "Authorization: Bearer \\"mysecret123\\""}',
        'Authorization: Digest username = "Mufasa", response = "6629fae"',
        'Authorization: Bearer\u00a0secret123',
      ]) {
        await expect(
          persistScanFindingsWithLease({
            scanId: scan.id,
            organizationId: orgA,
            projectId: projectA1,
            leaseToken,
            findings: [
              makeFindingInput({
                fingerprint: '4'.repeat(64),
                title: unsafeTitle,
              }),
            ] as never,
            now: t0,
          })
        ).rejects.toThrow();
      }

      // FIND-REAUDIT5-001 through FIND-REAUDIT5-004 persistence-boundary verification:
      const reaudit5Fp = '7'.repeat(64);
      const reaudit5Excerpt = [
        'Authorization: Digest\tusername="Mufasa"; response="6629fae"',
        'Authorization: Bearer tok1\u2028Proxy-Authorization: Digest tok2',
        '{"msg": "Authorization: Bearer \\"a\\\\\\"b\\"", "ok": true}',
        'Authorization: AWS4-HMAC-SHA256\tCredential=AKIAIOSFODNN7EXAMPLE/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=sig999',
      ].join('\n');
      const reaudit5CallerDigest = createHash('sha256')
        .update(reaudit5Excerpt, 'utf8')
        .digest('hex');

      const reaudit5Res = await persistScanFindingsWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken,
        findings: [
          makeFindingInput({
            fingerprint: reaudit5Fp,
            evidence: {
              redactedExcerpt: reaudit5Excerpt,
              digestSha256: reaudit5CallerDigest,
            },
          }),
        ] as never,
        now: t0,
      });
      expect(reaudit5Res.status).toBe('PERSISTED');

      const [vf5, occ5] = await Promise.all([
        VulnerabilityFindingModel.findOne({
          organizationId: orgA,
          projectId: projectA1,
          branchKey: 'main',
          fingerprint: reaudit5Fp,
        }).lean(),
        ScanFindingOccurrenceModel.findOne({
          organizationId: orgA,
          scanId: scan.id,
          fingerprint: reaudit5Fp,
        }).lean(),
      ]);

      expect(vf5).not.toBeNull();
      expect(occ5).not.toBeNull();
      expect(vf5?.evidence?.redactedExcerpt).toBe(occ5?.evidence?.redactedExcerpt);
      expect(vf5?.evidence?.digestSha256).toBe(occ5?.evidence?.digestSha256);
      expect(vf5?.evidence?.digestSha256).not.toBe(reaudit5CallerDigest);
      expect(vf5?.evidence?.digestSha256).toBe(
        createHash('sha256').update(vf5!.evidence!.redactedExcerpt!, 'utf8').digest('hex')
      );

      for (const secretFragment of [
        'Mufasa',
        '6629fae',
        'tok1',
        'tok2',
        'AKIAIOSFODNN7EXAMPLE',
        'sig999',
      ]) {
        expect(vf5?.evidence?.redactedExcerpt).not.toContain(secretFragment);
        expect(occ5?.evidence?.redactedExcerpt).not.toContain(secretFragment);
      }
      expect(vf5?.evidence?.redactedExcerpt).toContain('Authorization: Digest\t[REDACTED]');
      expect(vf5?.evidence?.redactedExcerpt).toContain(
        'Authorization: Bearer [REDACTED]\nProxy-Authorization: Digest [REDACTED]'
      );
      expect(vf5?.evidence?.redactedExcerpt).toContain(
        '{"msg": "Authorization: Bearer [REDACTED]", "ok": true}'
      );
      expect(vf5?.evidence?.redactedExcerpt).toContain(
        'Authorization: AWS4-HMAC-SHA256\t[REDACTED]'
      );

      // FIND-REAUDIT6-001 through FIND-REAUDIT6-003 persistence-boundary verification:
      const reaudit6Fp = '8'.repeat(64);
      const reaudit6Excerpt = [
        '{"outer": "{\\"msg\\": \\"Authorization: Bearer \\\\\\"mysecret123\\\\\\"\\"}", "ok": true}',
        'Authorization: Digest\x0cusername="Mufasa", response="6629fae"',
        'Authorization: Bearer\x0bsecret1\u0085Proxy-Authorization: Digest tok2',
        'Authorization: Digest username="Mufasa"; mac="deadbeef1234"; response="6629fae"',
      ].join('\n');
      const reaudit6CallerDigest = createHash('sha256')
        .update(reaudit6Excerpt, 'utf8')
        .digest('hex');

      const reaudit6Res = await persistScanFindingsWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken,
        findings: [
          makeFindingInput({
            fingerprint: reaudit6Fp,
            evidence: {
              redactedExcerpt: reaudit6Excerpt,
              digestSha256: reaudit6CallerDigest,
            },
          }),
        ] as never,
        now: t0,
      });
      expect(reaudit6Res.status).toBe('PERSISTED');

      const [vf6, occ6] = await Promise.all([
        VulnerabilityFindingModel.findOne({
          organizationId: orgA,
          projectId: projectA1,
          branchKey: 'main',
          fingerprint: reaudit6Fp,
        }).lean(),
        ScanFindingOccurrenceModel.findOne({
          organizationId: orgA,
          scanId: scan.id,
          fingerprint: reaudit6Fp,
        }).lean(),
      ]);

      expect(vf6).not.toBeNull();
      expect(occ6).not.toBeNull();
      expect(vf6?.evidence?.redactedExcerpt).toBe(occ6?.evidence?.redactedExcerpt);
      expect(vf6?.evidence?.digestSha256).toBe(occ6?.evidence?.digestSha256);
      expect(vf6?.evidence?.digestSha256).not.toBe(reaudit6CallerDigest);
      expect(vf6?.evidence?.digestSha256).toBe(
        createHash('sha256').update(vf6!.evidence!.redactedExcerpt!, 'utf8').digest('hex')
      );

      for (const secretFragment of [
        'mysecret123',
        'Mufasa',
        '6629fae',
        'secret1',
        'tok2',
        'deadbeef1234',
      ]) {
        expect(vf6?.evidence?.redactedExcerpt).not.toContain(secretFragment);
        expect(occ6?.evidence?.redactedExcerpt).not.toContain(secretFragment);
      }
      expect(vf6?.evidence?.redactedExcerpt).toContain('Authorization: Digest [REDACTED]');
      expect(vf6?.evidence?.redactedExcerpt).toContain('Authorization: Bearer [REDACTED]');
      expect(vf6?.evidence?.redactedExcerpt).toContain('Proxy-Authorization: Digest [REDACTED]');

      // FIND-REAUDIT7-001 through FIND-REAUDIT7-003 persistence-boundary verification:
      const reaudit7Fp = '6'.repeat(64);
      const reaudit7Excerpt = [
        'Authorization: Bearer\x01secret1',
        'Authorization: Digest\x08username="Mufasa", response="6629fae"',
        'Authorization: Digest username*=UTF-8\'\'Mufasa, response="6629fae"',
        '{"msg": "Authorization: Bearer \\"a\\\\\\";b\\"", "ok": true}',
        'Authorization: Digest username="Mufasa"; proof="secret999"',
      ].join('\n');
      const reaudit7CallerDigest = createHash('sha256')
        .update(reaudit7Excerpt, 'utf8')
        .digest('hex');

      const reaudit7Res = await persistScanFindingsWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken,
        findings: [
          makeFindingInput({
            fingerprint: reaudit7Fp,
            evidence: {
              redactedExcerpt: reaudit7Excerpt,
              digestSha256: reaudit7CallerDigest,
            },
          }),
        ] as never,
        now: t0,
      });
      expect(reaudit7Res.status).toBe('PERSISTED');

      const [vf7, occ7] = await Promise.all([
        VulnerabilityFindingModel.findOne({
          organizationId: orgA,
          projectId: projectA1,
          branchKey: 'main',
          fingerprint: reaudit7Fp,
        }).lean(),
        ScanFindingOccurrenceModel.findOne({
          organizationId: orgA,
          scanId: scan.id,
          fingerprint: reaudit7Fp,
        }).lean(),
      ]);

      expect(vf7).not.toBeNull();
      expect(occ7).not.toBeNull();
      expect(vf7?.evidence?.redactedExcerpt).toBe(occ7?.evidence?.redactedExcerpt);
      expect(vf7?.evidence?.digestSha256).toBe(occ7?.evidence?.digestSha256);
      expect(vf7?.evidence?.digestSha256).not.toBe(reaudit7CallerDigest);
      expect(vf7?.evidence?.digestSha256).toBe(
        createHash('sha256').update(vf7!.evidence!.redactedExcerpt!, 'utf8').digest('hex')
      );

      for (const secretFragment of ['secret1', 'Mufasa', '6629fae', ';b"', 'secret999']) {
        expect(vf7?.evidence?.redactedExcerpt).not.toContain(secretFragment);
        expect(occ7?.evidence?.redactedExcerpt).not.toContain(secretFragment);
      }
      expect(vf7?.evidence?.redactedExcerpt).toContain('Authorization: Bearer [REDACTED]');
      expect(vf7?.evidence?.redactedExcerpt).toContain('Authorization: Digest [REDACTED]');
      expect(vf7?.evidence?.redactedExcerpt).toContain('"ok": true');

      // FIND-REAUDIT8-001 through FIND-REAUDIT8-005 persistence-boundary verification:
      const reaudit8Fp = '5'.repeat(64);
      const reaudit8Excerpt = [
        'Authorization: Digest\x9busername="Mufasa", response="6629fae"',
        'Authorization: Digest\x1b[31musername="Mufasa", response="6629fae"',
        'password=\\"hunter2\\"',
        'Authorization: Digest username=\\"a\\\\\\", response=\\"6629fae\\"',
        'Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20260101/us-east-1/s3/aws4_request; SignedHeaders=host;x-amz-date; Signature=abcdef1234567890',
        '{"h":"Authorization: \\\\\\"Bearer secret_123456\\\\\\""}',
      ].join('\n');
      const reaudit8CallerDigest = createHash('sha256')
        .update(reaudit8Excerpt, 'utf8')
        .digest('hex');

      const reaudit8Res = await persistScanFindingsWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken,
        findings: [
          makeFindingInput({
            fingerprint: reaudit8Fp,
            evidence: {
              redactedExcerpt: reaudit8Excerpt,
              digestSha256: reaudit8CallerDigest,
            },
          }),
        ] as never,
        now: t0,
      });
      expect(reaudit8Res.status).toBe('PERSISTED');

      const [vf8, occ8] = await Promise.all([
        VulnerabilityFindingModel.findOne({
          organizationId: orgA,
          projectId: projectA1,
          branchKey: 'main',
          fingerprint: reaudit8Fp,
        }).lean(),
        ScanFindingOccurrenceModel.findOne({
          organizationId: orgA,
          scanId: scan.id,
          fingerprint: reaudit8Fp,
        }).lean(),
      ]);

      expect(vf8).not.toBeNull();
      expect(occ8).not.toBeNull();
      expect(vf8?.evidence?.redactedExcerpt).toBe(occ8?.evidence?.redactedExcerpt);
      expect(vf8?.evidence?.digestSha256).toBe(occ8?.evidence?.digestSha256);
      expect(vf8?.evidence?.digestSha256).not.toBe(reaudit8CallerDigest);
      expect(vf8?.evidence?.digestSha256).toBe(
        createHash('sha256').update(vf8!.evidence!.redactedExcerpt!, 'utf8').digest('hex')
      );

      for (const secretFragment of [
        'Mufasa',
        '6629fae',
        'hunter2',
        'AKIAIOSFODNN7EXAMPLE',
        'abcdef1234567890',
        'secret_123456',
      ]) {
        expect(vf8?.evidence?.redactedExcerpt).not.toContain(secretFragment);
        expect(occ8?.evidence?.redactedExcerpt).not.toContain(secretFragment);
      }
      expect(vf8?.evidence?.redactedExcerpt).toContain('password=\\"[REDACTED_SECRET]\\"');
      expect(vf8?.evidence?.redactedExcerpt).toContain(
        'Authorization: AWS4-HMAC-SHA256 [REDACTED]'
      );
      expect(vf8?.evidence?.redactedExcerpt).toContain(
        '{"h":"Authorization: \\\\\\"Bearer [REDACTED]\\\\\\""}'
      );

      // FIND-REAUDIT9-001 through FIND-REAUDIT9-006 persistence-boundary verification:
      const reaudit9Fp = '0'.repeat(64);
      const reaudit9Excerpt = [
        'val\x1b[31mghp_1234567890abcdef',
        'log\u200bpostgres://admin:s3cr3t@db.internal:5432/prod',
        'ghp_\x1b[38:2:255:0:0m\u{E0001}1234567890abcdef',
        'password=\\"abcd\\\\\\", token=\\"secret123\\"',
        'Authorization: Digest username="unclosed, response="6629fae"',
        'Authorization: AWS4-HMAC-SHA256 Credential=AKIA123/aws4_request, Signature=sig1; safe=ok; X-Custom: foo; Signature=sig2',
      ].join('\n');
      const reaudit9CallerDigest = createHash('sha256')
        .update(reaudit9Excerpt, 'utf8')
        .digest('hex');

      const reaudit9Res = await persistScanFindingsWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken,
        findings: [
          makeFindingInput({
            fingerprint: reaudit9Fp,
            evidence: {
              redactedExcerpt: reaudit9Excerpt,
              digestSha256: reaudit9CallerDigest,
            },
          }),
        ] as never,
        now: t0,
      });
      expect(reaudit9Res.status).toBe('PERSISTED');

      const [vf9, occ9] = await Promise.all([
        VulnerabilityFindingModel.findOne({
          organizationId: orgA,
          projectId: projectA1,
          branchKey: 'main',
          fingerprint: reaudit9Fp,
        }).lean(),
        ScanFindingOccurrenceModel.findOne({
          organizationId: orgA,
          scanId: scan.id,
          fingerprint: reaudit9Fp,
        }).lean(),
      ]);

      expect(vf9).not.toBeNull();
      expect(occ9).not.toBeNull();
      expect(vf9?.evidence?.redactedExcerpt).toBe(occ9?.evidence?.redactedExcerpt);
      expect(vf9?.evidence?.digestSha256).toBe(occ9?.evidence?.digestSha256);
      expect(vf9?.evidence?.digestSha256).not.toBe(reaudit9CallerDigest);
      expect(vf9?.evidence?.digestSha256).toBe(
        createHash('sha256').update(vf9!.evidence!.redactedExcerpt!, 'utf8').digest('hex')
      );

      for (const secretFragment of [
        '1234567890abcdef',
        's3cr3t',
        'secret123',
        '6629fae',
        'AKIA123',
        'sig1',
        'sig2',
      ]) {
        expect(vf9?.evidence?.redactedExcerpt).not.toContain(secretFragment);
        expect(occ9?.evidence?.redactedExcerpt).not.toContain(secretFragment);
      }
      expect(vf9?.evidence?.redactedExcerpt).toContain('val [REDACTED_GITHUB_TOKEN]');
      expect(vf9?.evidence?.redactedExcerpt).toContain(
        'log postgres://[REDACTED_CREDENTIALS]@db.internal:5432/prod'
      );
      expect(vf9?.evidence?.redactedExcerpt).toContain(
        'password=\\"[REDACTED_SECRET]\\", token=\\"[REDACTED_SECRET]\\"'
      );
      expect(vf9?.evidence?.redactedExcerpt).toContain(
        'X-Custom: foo; Signature=[REDACTED_SECRET]'
      );

      // Task 1.7.3.7.6.4.21 persistence-boundary verification (allowlist-free boundaries & obs-fold):
      const hardeningFp = 'a'.repeat(32) + 'b'.repeat(32);
      const hardeningExcerpt = [
        'customlabel\x1b[31mghp_1234567890abcdef',
        'mytag\u{E0001}postgres://admin:s3cr3t@db.internal:5432/prod',
        'Authorization: Digest username="Mufasa",\r\n\tresponse="6629fae"',
        'X-Api-Key:\r\n apikey_secret_123',
        'Host: safe.example.com',
      ].join('\n');
      const hardeningCallerDigest = createHash('sha256')
        .update(hardeningExcerpt, 'utf8')
        .digest('hex');

      const hardeningRes = await persistScanFindingsWithLease({
        scanId: scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken,
        findings: [
          makeFindingInput({
            fingerprint: hardeningFp,
            evidence: {
              redactedExcerpt: hardeningExcerpt,
              digestSha256: hardeningCallerDigest,
            },
          }),
        ] as never,
        now: t0,
      });
      expect(hardeningRes.status).toBe('PERSISTED');

      const [vfHardening, occHardening] = await Promise.all([
        VulnerabilityFindingModel.findOne({
          organizationId: orgA,
          projectId: projectA1,
          branchKey: 'main',
          fingerprint: hardeningFp,
        }).lean(),
        ScanFindingOccurrenceModel.findOne({
          organizationId: orgA,
          scanId: scan.id,
          fingerprint: hardeningFp,
        }).lean(),
      ]);

      expect(vfHardening).not.toBeNull();
      expect(occHardening).not.toBeNull();
      expect(vfHardening?.evidence?.redactedExcerpt).toBe(occHardening?.evidence?.redactedExcerpt);
      expect(vfHardening?.evidence?.digestSha256).toBe(occHardening?.evidence?.digestSha256);
      expect(vfHardening?.evidence?.digestSha256).not.toBe(hardeningCallerDigest);
      expect(vfHardening?.evidence?.digestSha256).toBe(
        createHash('sha256').update(vfHardening!.evidence!.redactedExcerpt!, 'utf8').digest('hex')
      );

      for (const secretFragment of [
        '1234567890abcdef',
        's3cr3t',
        'Mufasa',
        '6629fae',
        'apikey_secret_123',
      ]) {
        expect(vfHardening?.evidence?.redactedExcerpt).not.toContain(secretFragment);
        expect(occHardening?.evidence?.redactedExcerpt).not.toContain(secretFragment);
      }
      expect(vfHardening?.evidence?.redactedExcerpt).toContain(
        'customlabel [REDACTED_GITHUB_TOKEN]'
      );
      expect(vfHardening?.evidence?.redactedExcerpt).toContain('Authorization: Digest [REDACTED]');
      expect(vfHardening?.evidence?.redactedExcerpt).toContain('X-Api-Key: [REDACTED]');
      expect(vfHardening?.evidence?.redactedExcerpt).toContain('Host: safe.example.com');

      // Task 1.7.3.7.6.4.23: FIND-AUDIT10-001..004 real persistence, lifecycle sink, & externalSession rollback checks
      const { scan: audit10Scan, leaseToken: audit10LeaseToken } = await createInProgressScan(t0, {
        idempotencyKey: 'audit10-seed',
      });

      const audit10Fp = 'f'.repeat(64);
      const audit10Excerpt = [
        'lbl\x9b31mAcco\x1b[38:2:1:2:3muntKey=fuzzAzureSecret1234',
        'lbl\x1b[31mpassw\u{E0001}ord="fuzzPass99"',
        'X-Api-Key: \r\n  apikey_secret_123',
        '{"h":"Authorization: Digest username=\\"Mufasa\\",\\r\\n response=\\"6629fae\\""}',
        'Host: safe.example.com',
      ].join('\n');
      const audit10CallerDigest = createHash('sha256').update(audit10Excerpt, 'utf8').digest('hex');

      const audit10Res = await persistScanFindingsWithLease({
        scanId: audit10Scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: audit10LeaseToken,
        findings: [
          makeFindingInput({
            fingerprint: audit10Fp,
            evidence: {
              redactedExcerpt: audit10Excerpt,
              digestSha256: audit10CallerDigest,
            },
          }),
        ] as never,
        now: t0,
      });
      expect(audit10Res.status).toBe('PERSISTED');

      const [vfAudit10, occAudit10] = await Promise.all([
        VulnerabilityFindingModel.findOne({
          organizationId: orgA,
          projectId: projectA1,
          branchKey: 'main',
          fingerprint: audit10Fp,
        }).lean(),
        ScanFindingOccurrenceModel.findOne({
          organizationId: orgA,
          scanId: audit10Scan.id,
          fingerprint: audit10Fp,
        }).lean(),
      ]);

      expect(vfAudit10?.evidence?.redactedExcerpt).toBe(occAudit10?.evidence?.redactedExcerpt);
      expect(vfAudit10?.evidence?.digestSha256).toBe(occAudit10?.evidence?.digestSha256);
      expect(vfAudit10?.evidence?.digestSha256).toBe(
        createHash('sha256').update(vfAudit10!.evidence!.redactedExcerpt!, 'utf8').digest('hex')
      );
      for (const frag of [
        'fuzzAzureSecret1234',
        'fuzzPass99',
        'apikey_secret_123',
        'Mufasa',
        '6629fae',
      ]) {
        expect(vfAudit10?.evidence?.redactedExcerpt).not.toContain(frag);
      }

      // externalSession transaction contract: rejects non-transactional session and leaves zero partial writes on conflict
      const extSessionFp = 'a1'.repeat(32);
      const nonTxSession = await mongoose.startSession();
      try {
        await expect(
          persistScanFindingsWithLease(
            {
              scanId: audit10Scan.id,
              organizationId: orgA,
              projectId: projectA1,
              leaseToken: audit10LeaseToken,
              findings: [
                makeFindingInput({
                  fingerprint: extSessionFp,
                  evidence: { redactedExcerpt: 'Host: safe.example.com', digestSha256: null },
                }),
              ] as never,
              now: t0,
            },
            nonTxSession
          )
        ).rejects.toMatchObject({ code: 'TRANSACTION_REQUIRED' });
      } finally {
        await nonTxSession.endSession();
      }

      const extSession = await mongoose.startSession();
      try {
        extSession.startTransaction();
        const conflictRes = await persistScanFindingsWithLease(
          {
            scanId: audit10Scan.id,
            organizationId: orgA,
            projectId: projectA1,
            leaseToken: 'wrong-lease-token-for-external-session-test',
            findings: [
              makeFindingInput({
                fingerprint: extSessionFp,
                evidence: { redactedExcerpt: 'Host: safe.example.com', digestSha256: null },
              }),
            ] as never,
            now: t0,
          },
          extSession
        );
        expect(conflictRes.status).toBe('STALE_OR_CONFLICT');
        if (extSession.inTransaction()) {
          await extSession.abortTransaction();
        }
        expect(
          await VulnerabilityFindingModel.findOne({
            organizationId: orgA,
            projectId: projectA1,
            branchKey: 'main',
            fingerprint: extSessionFp,
          }).lean()
        ).toBeNull();
      } finally {
        await extSession.endSession();
      }

      // failScanWithLease raw-first sanitization check (FIND-AUDIT10-002)
      const failRes = await failScanWithLease({
        scanId: audit10Scan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: audit10LeaseToken,
        failureCode: 'SCANNER_EXECUTION_FAILED',
        failureMessage: 'customlabel\x1b[31mghp_1234567890abcdef',
        now: t0,
      });
      expect(failRes.status).toBe('UPDATED');
      expect(failRes.scan?.failureMessage).toBe('customlabel [REDACTED_GITHUB_TOKEN]');
      expect(failRes.scan?.failureMessage).not.toContain('1234567890abcdef');

      // Task 1.7.3.7.6.4.25: Multiline YAML/config secrets persist safely within 500-char excerpt bound
      const { scan: yamlScan, leaseToken: yamlLeaseToken } = await createInProgressScan(t0, {
        idempotencyKey: 'yaml-cap-seed',
      });
      const yamlCapFp = 'b2'.repeat(32);
      const yamlCapExcerpt = [
        'password:\n  hunter2',
        'api_key:\n    secret_value_123',
        'client_secret:\n\tsecret_value_123',
        'lbl\x9b31mAcco\x1b[38:2:1:2:3muntKey=fuzzAzureSecret1234',
        'host: safe.example.com',
      ].join('\n');
      const yamlRes = await persistScanFindingsWithLease({
        scanId: yamlScan.id,
        organizationId: orgA,
        projectId: projectA1,
        leaseToken: yamlLeaseToken,
        findings: [
          makeFindingInput({
            fingerprint: yamlCapFp,
            evidence: {
              redactedExcerpt: yamlCapExcerpt,
              digestSha256: createHash('sha256').update(yamlCapExcerpt, 'utf8').digest('hex'),
            },
          }),
        ] as never,
        now: t0,
      });
      expect(yamlRes.status).toBe('PERSISTED');

      const [vfYaml, occYaml] = await Promise.all([
        VulnerabilityFindingModel.findOne({
          organizationId: orgA,
          projectId: projectA1,
          branchKey: 'main',
          fingerprint: yamlCapFp,
        }).lean(),
        ScanFindingOccurrenceModel.findOne({
          organizationId: orgA,
          scanId: yamlScan.id,
          fingerprint: yamlCapFp,
        }).lean(),
      ]);
      expect(vfYaml?.evidence?.redactedExcerpt).toBe(occYaml?.evidence?.redactedExcerpt);
      expect(vfYaml?.evidence?.digestSha256).toBe(occYaml?.evidence?.digestSha256);
      for (const frag of ['hunter2', 'secret_value_123', 'fuzzAzureSecret1234']) {
        expect(vfYaml?.evidence?.redactedExcerpt).not.toContain(frag);
      }
      expect(vfYaml?.evidence?.redactedExcerpt).toContain('host: safe.example.com');
    });
  }
);
