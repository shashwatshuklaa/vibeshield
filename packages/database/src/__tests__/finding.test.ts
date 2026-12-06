import mongoose from 'mongoose';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  FindingCategoryValue,
  FindingConfidenceValue,
  FindingStatusValue,
  MAX_EVIDENCE_EXCERPT_LENGTH,
  MAX_FINDINGS_PER_SCAN,
  ScanFailureCodeValue,
  ScanLifecycleStatusValue,
  ScannerStageStatusValue,
  ScanTriggerSourceValue,
  Severity,
} from '@vibeshield/types';
import {
  cancelScanWithLease,
  failScanWithLease,
  isValidBranchKey,
  isValidScanLifecycleTransition,
  normalizeBranchKey,
  persistScanFindingsWithLease,
  releaseScanLeaseForRetry,
  ScanDispatchOutboxModel,
  ScanFindingOccurrenceModel,
  ScanLifecycleError,
  ScanModel,
  toPublicScanRecord,
  updateScanScannerStagesWithLease,
  VulnerabilityFindingModel,
} from '../index.js';

function makeValidFindingDoc(overrides: Record<string, unknown> = {}) {
  const now = new Date();
  return {
    organizationId: new mongoose.Types.ObjectId(),
    projectId: new mongoose.Types.ObjectId(),
    branchKey: 'main',
    fingerprint: 'a'.repeat(64),
    scanner: { scannerName: 'semgrep', scannerVersion: '1.99.0' },
    ruleId: 'javascript.express.security.sql-injection',
    category: FindingCategoryValue.SAST,
    severity: Severity.HIGH,
    confidence: FindingConfidenceValue.HIGH,
    title: 'Potential SQL injection in query builder',
    description: 'Unsanitized input reaches SQL query.',
    cweIds: ['CWE-89'],
    cveIds: [],
    references: ['https://cwe.mitre.org/data/definitions/89.html'],
    location: {
      filePath: 'src/db/query.ts',
      startLine: 12,
      endLine: 14,
      startColumn: 5,
      endColumn: 42,
    },
    evidence: {
      redactedExcerpt: 'db.query(`SELECT * FROM users WHERE id = ${id}`)',
      digestSha256: 'b'.repeat(64),
    },
    firstDetectedScanId: new mongoose.Types.ObjectId(),
    latestScanId: new mongoose.Types.ObjectId(),
    firstSeenAt: now,
    lastSeenAt: now,
    status: FindingStatusValue.OPEN,
    resolvedAt: null,
    ...overrides,
  };
}

function makeValidOccurrenceDoc(overrides: Record<string, unknown> = {}) {
  const now = new Date();
  return {
    organizationId: new mongoose.Types.ObjectId(),
    projectId: new mongoose.Types.ObjectId(),
    scanId: new mongoose.Types.ObjectId(),
    findingId: new mongoose.Types.ObjectId(),
    attemptCount: 1,
    commitSha: 'c'.repeat(40),
    fingerprint: 'd'.repeat(64),
    scanner: { scannerName: 'gitleaks', scannerVersion: null },
    ruleId: 'generic-api-key',
    category: FindingCategoryValue.SECRET,
    severity: Severity.CRITICAL,
    confidence: null,
    title: 'Hardcoded API token detected',
    location: {
      filePath: 'src/config.ts',
      startLine: 8,
      endLine: 8,
    },
    evidence: {
      redactedExcerpt: 'TOKEN = "ghp_[REDACTED]"',
      digestSha256: 'e'.repeat(64),
    },
    cweIds: ['CWE-798'],
    cveIds: [],
    detectedAt: now,
    ...overrides,
  };
}

function makeValidPersistenceInput(overrides: Record<string, unknown> = {}) {
  return {
    fingerprint: 'a'.repeat(64),
    scannerName: 'semgrep',
    scannerVersion: '1.99.0',
    ruleId: 'js.sqli',
    category: FindingCategoryValue.SAST,
    severity: Severity.HIGH,
    confidence: FindingConfidenceValue.MEDIUM,
    title: 'Potential SQL injection',
    description: 'User input concatenated into SQL query.',
    cweIds: ['CWE-89'],
    cveIds: [],
    references: ['https://cwe.mitre.org/data/definitions/89.html'],
    location: {
      filePath: 'src/app.ts',
      startLine: 10,
      endLine: 12,
    },
    evidence: {
      redactedExcerpt: 'SELECT * FROM items WHERE id = ?',
      digestSha256: 'b'.repeat(64),
    },
    ...overrides,
  };
}

describe('Normalized Finding Models, Persistence Validation & IN_PROGRESS Retry Unit Tests', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('validates VulnerabilityFindingModel and ScanFindingOccurrenceModel schemas and enforces strictness', () => {
    const vf = new VulnerabilityFindingModel(makeValidFindingDoc());
    expect(vf.validateSync()).toBeUndefined();

    const occ = new ScanFindingOccurrenceModel(makeValidOccurrenceDoc());
    expect(occ.validateSync()).toBeUndefined();

    expect(
      () => new VulnerabilityFindingModel(makeValidFindingDoc({ rawOutput: { x: 1 } }))
    ).toThrow(/not in schema/i);
    expect(
      () => new ScanFindingOccurrenceModel(makeValidOccurrenceDoc({ rawSarif: { runs: [] } }))
    ).toThrow(/not in schema/i);
  });

  it('rejects traversal paths, oversized excerpts, plaintext secrets, and invalid line bounds in schemas', async () => {
    const badPath = new VulnerabilityFindingModel(
      makeValidFindingDoc({ location: { filePath: '../../etc/passwd', startLine: 1 } })
    );
    expect(badPath.validateSync()?.errors['location.filePath']).toBeDefined();

    const badAbsPath = new ScanFindingOccurrenceModel(
      makeValidOccurrenceDoc({ location: { filePath: '/etc/passwd' } })
    );
    expect(badAbsPath.validateSync()?.errors['location.filePath']).toBeDefined();

    const longExcerpt = new VulnerabilityFindingModel(
      makeValidFindingDoc({
        evidence: {
          redactedExcerpt: 'x'.repeat(MAX_EVIDENCE_EXCERPT_LENGTH + 1),
          digestSha256: 'b'.repeat(64),
        },
      })
    );
    expect(longExcerpt.validateSync()?.errors['evidence.redactedExcerpt']).toBeDefined();

    const plaintextSecret = new ScanFindingOccurrenceModel(
      makeValidOccurrenceDoc({
        evidence: {
          redactedExcerpt: 'token = "ghp_1234567890abcdef123456"',
          digestSha256: 'e'.repeat(64),
        },
      })
    );
    expect(plaintextSecret.validateSync()?.errors['evidence.redactedExcerpt']).toBeDefined();

    const badLines = new VulnerabilityFindingModel(
      makeValidFindingDoc({
        location: { filePath: 'src/index.ts', startLine: 20, endLine: 10 },
      })
    );
    await expect(badLines.validate()).rejects.toThrow(/endLine/i);
  });

  it('enforces ScanFindingOccurrenceModel immutability middleware while allowing $setOnInsert-only upserts', async () => {
    await expect(
      ScanFindingOccurrenceModel.updateOne({}, { $set: { title: 'tampered' } }).exec()
    ).rejects.toThrow(/immutable/i);

    await expect(
      ScanFindingOccurrenceModel.findOneAndUpdate({}, { $set: { title: 'tampered' } }).exec()
    ).rejects.toThrow(/immutable/i);

    await expect(
      ScanFindingOccurrenceModel.updateMany({}, { $set: { title: 'tampered' } }).exec()
    ).rejects.toThrow(/immutable/i);

    await expect(
      ScanFindingOccurrenceModel.replaceOne({}, { title: 'tampered' }).exec()
    ).rejects.toThrow(/immutable/i);

    await expect(
      ScanFindingOccurrenceModel.findOneAndReplace({}, { title: 'tampered' }).exec()
    ).rejects.toThrow(/immutable/i);

    await expect(
      ScanFindingOccurrenceModel.bulkWrite([
        {
          updateOne: {
            filter: {},
            update: { $set: { title: 'tampered' } },
            upsert: true,
          },
        },
      ])
    ).rejects.toThrow(/immutable/i);

    await expect(
      ScanFindingOccurrenceModel.bulkWrite([
        {
          replaceOne: {
            filter: {},
            replacement: makeValidOccurrenceDoc() as never,
          },
        },
      ])
    ).rejects.toThrow(/immutable/i);

    await expect(
      ScanFindingOccurrenceModel.bulkWrite([
        {
          updateMany: {
            filter: {},
            update: { $set: { title: 'tampered' } },
          },
        },
      ])
    ).rejects.toThrow(/immutable/i);

    const existingDoc = new ScanFindingOccurrenceModel(makeValidOccurrenceDoc());
    existingDoc.isNew = false;
    existingDoc.title = 'mutated via save';
    await expect(existingDoc.save()).rejects.toThrow(/immutable/i);
  });

  it('rejects adversarial inputs in persistScanFindingsWithLease before opening DB transactions', async () => {
    const orgId = new mongoose.Types.ObjectId().toString();
    const projectId = new mongoose.Types.ObjectId().toString();
    const scanId = new mongoose.Types.ObjectId().toString();
    const leaseToken = 'valid_lease_token_1234567890';
    const sessionSpy = vi.spyOn(mongoose, 'startSession');

    await expect(
      persistScanFindingsWithLease({
        scanId: 'bad-id',
        organizationId: orgId,
        projectId,
        leaseToken,
        findings: [],
      })
    ).rejects.toBeInstanceOf(ScanLifecycleError);

    await expect(
      persistScanFindingsWithLease({
        scanId,
        organizationId: orgId,
        projectId,
        leaseToken,
        findings: [
          makeValidPersistenceInput({
            location: { filePath: '../outside.js' },
          }) as never,
        ],
      })
    ).rejects.toThrow(/unsafe or non-relative filePath/i);

    await expect(
      persistScanFindingsWithLease({
        scanId,
        organizationId: orgId,
        projectId,
        leaseToken,
        findings: [
          makeValidPersistenceInput({
            evidence: {
              redactedExcerpt: 'x'.repeat(MAX_EVIDENCE_EXCERPT_LENGTH + 1),
              digestSha256: 'a'.repeat(64),
            },
          }) as never,
        ],
      })
    ).rejects.toThrow(/exceeds 500 chars/i);

    await expect(
      persistScanFindingsWithLease({
        scanId,
        organizationId: orgId,
        projectId,
        leaseToken,
        findings: [
          makeValidPersistenceInput({
            evidence: {
              redactedExcerpt: 'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE',
              digestSha256: 'a'.repeat(64),
            },
          }) as never,
        ],
      })
    ).rejects.toThrow(/unredacted secret/i);

    const oversizedBatch = Array.from({ length: MAX_FINDINGS_PER_SCAN + 1 }, () =>
      makeValidPersistenceInput()
    );
    await expect(
      persistScanFindingsWithLease({
        scanId,
        organizationId: orgId,
        projectId,
        leaseToken,
        findings: oversizedBatch as never,
      })
    ).rejects.toThrow(/exceeds maximum/i);

    expect(sessionSpy).not.toHaveBeenCalled();
  });

  it('supports IN_PROGRESS -> QUEUED transition and fences terminal scans in releaseScanLeaseForRetry', async () => {
    expect(
      isValidScanLifecycleTransition(
        ScanLifecycleStatusValue.IN_PROGRESS,
        ScanLifecycleStatusValue.QUEUED
      )
    ).toBe(true);

    const orgId = new mongoose.Types.ObjectId().toString();
    const projectId = new mongoose.Types.ObjectId().toString();
    const scanId = new mongoose.Types.ObjectId().toString();
    const leaseToken = 'valid_lease_token_1234567890';
    const now = new Date();

    const releasedDoc = new ScanModel({
      _id: scanId,
      organizationId: orgId,
      projectId,
      repositoryConnectionId: new mongoose.Types.ObjectId(),
      githubInstallationId: 1001,
      githubRepositoryId: 2002,
      requestedRef: 'main',
      triggerSource: ScanTriggerSourceValue.MANUAL,
      status: ScanLifecycleStatusValue.QUEUED,
      isActive: true,
      attemptCount: 1,
      maxAttempts: 3,
      scannerStages: [],
      findingSummary: null,
    });

    const session = {
      withTransaction: async (fn: () => Promise<unknown>) => await fn(),
      endSession: async () => undefined,
    };
    vi.spyOn(mongoose, 'startSession').mockResolvedValue(session as never);
    const deleteSpy = vi
      .spyOn(ScanFindingOccurrenceModel, 'deleteMany')
      .mockResolvedValue({ deletedCount: 0 } as never);

    const updateSpy = vi
      .spyOn(ScanModel, 'findOneAndUpdate')
      .mockResolvedValue(releasedDoc as never);

    const res = await releaseScanLeaseForRetry({
      scanId,
      organizationId: orgId,
      projectId,
      leaseToken,
      now,
    });
    expect(res.status).toBe('RELEASED');
    expect(deleteSpy).toHaveBeenCalledWith(
      { organizationId: orgId, scanId, attemptCount: { $lte: 1 } },
      { session }
    );
    expect(updateSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        status: {
          $in: [ScanLifecycleStatusValue.ACQUIRING, ScanLifecycleStatusValue.IN_PROGRESS],
        },
      }),
      expect.objectContaining({
        $set: expect.objectContaining({
          status: ScanLifecycleStatusValue.QUEUED,
          inProgressAt: null,
          scannerStages: [],
          findingSummary: null,
        }),
      }),
      expect.anything()
    );

    // Terminal COMPLETED scan must return INVALID_TRANSITION, never QUEUED
    updateSpy.mockResolvedValueOnce(null as never);
    vi.spyOn(ScanModel, 'findOne').mockReturnValueOnce({
      select: vi.fn(() => ({
        session: vi.fn(
          async () =>
            new ScanModel({
              _id: scanId,
              organizationId: orgId,
              projectId,
              repositoryConnectionId: new mongoose.Types.ObjectId(),
              githubInstallationId: 1001,
              githubRepositoryId: 2002,
              requestedRef: 'main',
              triggerSource: ScanTriggerSourceValue.MANUAL,
              status: ScanLifecycleStatusValue.COMPLETED,
              isActive: false,
              attemptCount: 1,
              maxAttempts: 3,
            })
        ),
      })),
    } as never);

    const terminalRes = await releaseScanLeaseForRetry({
      scanId,
      organizationId: orgId,
      projectId,
      leaseToken,
      now,
    });
    expect(terminalRes).toMatchObject({
      status: 'INVALID_TRANSITION',
      currentStatus: ScanLifecycleStatusValue.COMPLETED,
    });
  });

  it('projects scannerStages and findingSummary on ScanModel via toPublicScanRecord and rejects invalid stages', async () => {
    const scanDoc = new ScanModel({
      organizationId: new mongoose.Types.ObjectId(),
      projectId: new mongoose.Types.ObjectId(),
      repositoryConnectionId: new mongoose.Types.ObjectId(),
      githubInstallationId: 1001,
      githubRepositoryId: 2002,
      requestedRef: 'main',
      triggerSource: ScanTriggerSourceValue.MANUAL,
      status: ScanLifecycleStatusValue.IN_PROGRESS,
      isActive: true,
      scannerStages: [
        {
          scannerName: 'semgrep',
          category: FindingCategoryValue.SAST,
          status: ScannerStageStatusValue.COMPLETED,
          scannerVersion: '1.99.0',
          startedAt: new Date('2026-12-03T10:00:00.000Z'),
          finishedAt: new Date('2026-12-03T10:00:10.000Z'),
          findingCount: 2,
          failureCode: null,
        },
      ],
      findingSummary: {
        totalFindings: 2,
        criticalCount: 0,
        highCount: 1,
        mediumCount: 1,
        lowCount: 0,
        infoCount: 0,
      },
    });
    expect(scanDoc.validateSync()).toBeUndefined();
    const pub = toPublicScanRecord(scanDoc);
    expect(pub.scannerStages).toHaveLength(1);
    expect(pub.findingSummary?.totalFindings).toBe(2);

    await expect(
      updateScanScannerStagesWithLease({
        scanId: new mongoose.Types.ObjectId().toString(),
        organizationId: new mongoose.Types.ObjectId().toString(),
        projectId: new mongoose.Types.ObjectId().toString(),
        leaseToken: 'valid_lease_token_1234567890',
        stages: [
          {
            scannerName: 'semgrep',
            category: FindingCategoryValue.SAST,
            status: ScannerStageStatusValue.FAILED,
            scannerVersion: null,
            startedAt: null,
            finishedAt: null,
            findingCount: 0,
            failureCode: 'sensitive error with spaces',
          },
        ],
      })
    ).rejects.toThrow(/invalid failureCode/i);
  });

  it('REAUDIT-PERSIST-001: failScanWithLease and cancelScanWithLease delete partial occurrences and reset findingSummary in transaction', async () => {
    const orgId = new mongoose.Types.ObjectId().toString();
    const projectId = new mongoose.Types.ObjectId().toString();
    const scanId = new mongoose.Types.ObjectId().toString();
    const leaseToken = 'valid_lease_token_1234567890';
    const now = new Date();

    const session = {
      withTransaction: async (fn: () => Promise<unknown>) => await fn(),
      endSession: async () => undefined,
    };
    vi.spyOn(mongoose, 'startSession').mockResolvedValue(session as never);
    vi.spyOn(ScanDispatchOutboxModel, 'findOneAndUpdate').mockResolvedValue(null as never);
    vi.spyOn(ScanDispatchOutboxModel, 'findOne').mockReturnValue({
      session: vi.fn(async () => null),
    } as never);
    const deleteSpy = vi
      .spyOn(ScanFindingOccurrenceModel, 'deleteMany')
      .mockResolvedValue({ deletedCount: 2 } as never);

    const failedDoc = new ScanModel({
      _id: scanId,
      organizationId: orgId,
      projectId,
      repositoryConnectionId: new mongoose.Types.ObjectId(),
      githubInstallationId: 1001,
      githubRepositoryId: 2002,
      requestedRef: 'main',
      triggerSource: ScanTriggerSourceValue.MANUAL,
      status: ScanLifecycleStatusValue.FAILED,
      isActive: false,
      failedAt: now,
      failureCode: ScanFailureCodeValue.SCANNER_EXECUTION_FAILED,
      failureMessage: 'Scanner crashed',
      attemptCount: 1,
      maxAttempts: 3,
      findingSummary: null,
    });
    const updateSpy = vi
      .spyOn(ScanModel, 'findOneAndUpdate')
      .mockResolvedValueOnce(failedDoc as never);

    const failRes = await failScanWithLease({
      scanId,
      organizationId: orgId,
      projectId,
      leaseToken,
      failureCode: ScanFailureCodeValue.SCANNER_EXECUTION_FAILED,
      failureMessage: 'Scanner crashed',
      now,
    });
    expect(failRes.status).toBe('UPDATED');
    expect(updateSpy).toHaveBeenCalledWith(
      expect.anything(),
      expect.objectContaining({
        $set: expect.objectContaining({
          status: ScanLifecycleStatusValue.FAILED,
          findingSummary: null,
        }),
      }),
      expect.objectContaining({ session })
    );
    expect(deleteSpy).toHaveBeenCalledWith({ organizationId: orgId, scanId }, { session });

    deleteSpy.mockClear();
    const cancelledDoc = new ScanModel({
      _id: scanId,
      organizationId: orgId,
      projectId,
      repositoryConnectionId: new mongoose.Types.ObjectId(),
      githubInstallationId: 1001,
      githubRepositoryId: 2002,
      requestedRef: 'main',
      triggerSource: ScanTriggerSourceValue.MANUAL,
      status: ScanLifecycleStatusValue.CANCELLED,
      isActive: false,
      cancelledAt: now,
      attemptCount: 1,
      maxAttempts: 3,
      findingSummary: null,
    });
    updateSpy.mockResolvedValueOnce(cancelledDoc as never);

    const cancelRes = await cancelScanWithLease({
      scanId,
      organizationId: orgId,
      projectId,
      leaseToken,
      now,
    });
    expect(cancelRes.status).toBe('UPDATED');
    expect(updateSpy).toHaveBeenLastCalledWith(
      expect.anything(),
      expect.objectContaining({
        $set: expect.objectContaining({
          status: ScanLifecycleStatusValue.CANCELLED,
          findingSummary: null,
        }),
      }),
      expect.objectContaining({ session })
    );
    expect(deleteSpy).toHaveBeenCalledWith({ organizationId: orgId, scanId }, { session });

    // Stale lease miss must not delete occurrences
    deleteSpy.mockClear();
    updateSpy.mockResolvedValueOnce(null as never);
    vi.spyOn(ScanModel, 'findOne').mockReturnValueOnce({
      session: vi.fn(async () => null),
    } as never);
    const staleRes = await cancelScanWithLease({
      scanId,
      organizationId: orgId,
      projectId,
      leaseToken: 'stale_lease_token_0000000000',
      now,
    });
    expect(staleRes.status).toBe('STALE_OR_CONFLICT');
    expect(deleteSpy).not.toHaveBeenCalled();

    // Transaction error during deleteMany propagates for rollback
    updateSpy.mockResolvedValueOnce(failedDoc as never);
    deleteSpy.mockRejectedValueOnce(new Error('Simulated deleteMany failure'));
    await expect(
      failScanWithLease({
        scanId,
        organizationId: orgId,
        projectId,
        leaseToken,
        failureCode: ScanFailureCodeValue.SCANNER_EXECUTION_FAILED,
        failureMessage: 'Scanner crashed',
        now,
      })
    ).rejects.toThrow('Simulated deleteMany failure');
  });

  describe('normalizeBranchKey and branchKey schema normalization', () => {
    it('normalizes refs/heads/ branches to canonical branch keys while preserving distinct ref types and case', () => {
      expect(normalizeBranchKey('main')).toBe('main');
      expect(normalizeBranchKey('refs/heads/main')).toBe('main');
      expect(normalizeBranchKey('  refs/heads/main  ')).toBe('main');
      expect(normalizeBranchKey('feature/example')).toBe('feature/example');
      expect(normalizeBranchKey('refs/heads/feature/example')).toBe('feature/example');

      // Case-sensitive preservation
      expect(normalizeBranchKey('Main')).toBe('Main');
      expect(normalizeBranchKey('REFS/HEADS/main')).toBe('REFS/HEADS/main');

      // Tags, pull refs, and commit SHAs must remain distinct
      expect(normalizeBranchKey('refs/tags/v1.0')).toBe('refs/tags/v1.0');
      expect(normalizeBranchKey('refs/pull/123/head')).toBe('refs/pull/123/head');
      const sha = 'a'.repeat(40);
      expect(normalizeBranchKey(sha)).toBe(sha);
    });

    it('rejects empty, whitespace-only, missing, or unsafe branch references', () => {
      expect(() => normalizeBranchKey('')).toThrow();
      expect(() => normalizeBranchKey('   ')).toThrow();
      expect(() => normalizeBranchKey('refs/heads/')).toThrow();
      expect(() => normalizeBranchKey('refs/heads/   ')).toThrow();
      expect(() => normalizeBranchKey('refs/heads/../evil')).toThrow();
      expect(() => normalizeBranchKey('refs/heads/main branch')).toThrow();
      expect(() => normalizeBranchKey(null as unknown as string)).toThrow();
      expect(isValidBranchKey('')).toBe(false);
      expect(isValidBranchKey('main')).toBe(true);
    });

    it('normalizes refs/heads/ on VulnerabilityFindingModel and rejects empty refs/heads/', () => {
      const vf = new VulnerabilityFindingModel(
        makeValidFindingDoc({ branchKey: 'refs/heads/main' })
      );
      expect(vf.branchKey).toBe('main');
      expect(vf.validateSync()).toBeUndefined();

      const badVf = new VulnerabilityFindingModel(
        makeValidFindingDoc({ branchKey: 'refs/heads/' })
      );
      expect(badVf.validateSync()?.errors.branchKey).toBeDefined();
    });
  });
});
