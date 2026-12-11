import { createHash } from 'node:crypto';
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
  containsPlaintextSecretPattern,
  containsSensitiveSecretPattern,
  failScanWithLease,
  formatSafeError,
  isValidBranchKey,
  isValidScanLifecycleTransition,
  normalizeBranchKey,
  normalizeSafeHttpsReferenceUrl,
  persistScanFindingsWithLease,
  redactAndBoundText,
  redactGitHubSecrets,
  releaseScanLeaseForRetry,
  sanitizeEvidenceExcerpt,
  sanitizeSingleLineSafeText,
  ScanDispatchOutboxModel,
  ScanFindingOccurrenceModel,
  ScanLifecycleError,
  ScanModel,
  stripAnsiAndUnsafeControls,
  toPublicScanRecord,
  updateScanScannerStagesWithLease,
  VulnerabilityFindingModel,
  WebhookDeliveryModel,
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
            title: 'Leaked AWS key AKIAIOSFODNN7EXAMPLE in code',
          }) as never,
        ],
      })
    ).rejects.toThrow(/secret/i);

    await expect(
      persistScanFindingsWithLease({
        scanId,
        organizationId: orgId,
        projectId,
        leaseToken,
        findings: [
          makeValidPersistenceInput({
            references: ['https://example.com/hook?token=synthTokenValue123'],
          }) as never,
        ],
      })
    ).rejects.toThrow(/HTTPS references/i);

    await expect(
      persistScanFindingsWithLease({
        scanId,
        organizationId: orgId,
        projectId,
        leaseToken,
        findings: [
          makeValidPersistenceInput({
            evidence: {
              redactedExcerpt: 'bad\uD800unicode',
              digestSha256: 'a'.repeat(64),
            },
          }) as never,
        ],
      })
    ).rejects.toThrow(/malformed/i);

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

  describe('FIND-PERSIST-004 secret redaction, Unicode sanitization, and URL validation', () => {
    it('redacts all required synthetic secret formats deterministically and idempotently', () => {
      const syntheticJwt =
        'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzeW50aF91c2VyIn0.syntheticSignature12345';
      const syntheticWhsec = 'whsec_syntheticWebhookSigningSecret987654';
      const syntheticGh = 'ghp_syntheticGitHubPat1234567890';
      const syntheticZeroWidthGh = 'ghp_\u200BsynthZeroWidthToken987654';
      const syntheticPrefixGh = 'MY_ghp_syntheticPrefixedToken12345';
      const syntheticAwsKey = 'AKIAIOSFODNN7EXAMPLE';
      const syntheticAwsSecret = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY';
      const syntheticPostgres = 'postgres://dbuser:synthPgPass99@db.internal:5432/prod';
      const syntheticMysql = 'mysql://admin:synthMysqlPass88@mysql.internal:3306/app';
      const syntheticMongo = 'mongodb+srv://app:synthMongoPass77@cluster.example.net/db';
      const syntheticRedis = 'rediss://:synthRedisPass66@redis.internal:6379/0';
      const syntheticXAccess = 'https://x-access-token:synthXToken55@github.com/org/repo.git';
      const syntheticHttpAuth = 'https://svcuser:synthHttpPass44@registry.example.com/pkg';
      const syntheticQueryUrl =
        'https://hooks.example.com/cb?api_key=synthApiKey33&password=synthQueryPassword22';
      const syntheticTruncatedPem =
        '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsyntheticTruncatedMaterialWithoutEnd';
      const syntheticGenericAssign =
        '{"api_key":"synthJsonApiKey11","password":"synthJsonPassword00","secret":"synthJsonSecret99"}';

      const samples = [
        `jwt=${syntheticJwt}`,
        `whsec=${syntheticWhsec}`,
        `gh=${syntheticGh}`,
        `zw=${syntheticZeroWidthGh}`,
        `pref=${syntheticPrefixGh}`,
        `AWS_ACCESS_KEY_ID=${syntheticAwsKey}`,
        `AWS_SECRET_ACCESS_KEY=${syntheticAwsSecret}`,
        `pg=${syntheticPostgres}`,
        `mysql=${syntheticMysql}`,
        `mongo=${syntheticMongo}`,
        `redis=${syntheticRedis}`,
        `xacc=${syntheticXAccess}`,
        `httpauth=${syntheticHttpAuth}`,
        `qurl=${syntheticQueryUrl}`,
        `auth=Authorization: Token synthBearerToken12345`,
        `proxy=Proxy-Authorization: Basic dXNlcjpzeW50aFBhc3M=`,
        `xapi=X-Api-Key: synthHeaderApiKey123`,
        `curl -u svc:synthCurlPass123 https://api.example.com`,
        `json=${syntheticGenericAssign}`,
        `pem=${syntheticTruncatedPem}`,
      ];

      for (const sample of samples) {
        const once = redactGitHubSecrets(sample);
        const twice = redactGitHubSecrets(once);
        expect(twice).toBe(once);
        expect(containsSensitiveSecretPattern(once)).toBe(false);
      }

      const combined = redactGitHubSecrets(samples.join(' | '));
      for (const secretFragment of [
        syntheticJwt,
        'syntheticSignature12345',
        syntheticWhsec,
        syntheticGh,
        'synthZeroWidthToken987654',
        'syntheticPrefixedToken12345',
        syntheticAwsKey,
        syntheticAwsSecret,
        'synthPgPass99',
        'synthMysqlPass88',
        'synthMongoPass77',
        'synthRedisPass66',
        'synthXToken55',
        'synthHttpPass44',
        'synthApiKey33',
        'synthQueryPassword22',
        'synthBearerToken12345',
        'dXNlcjpzeW50aFBhc3M=',
        'synthHeaderApiKey123',
        'synthCurlPass123',
        'synthJsonApiKey11',
        'synthJsonPassword00',
        'synthJsonSecret99',
        'MIIEowIBAAKCAQEAsyntheticTruncatedMaterialWithoutEnd',
      ]) {
        expect(combined).not.toContain(secretFragment);
      }
    });

    it('sanitizes ANSI/OSC escapes, C0/C1 controls, bidi overrides, and zero-width chars while preserving international text', () => {
      const dirty =
        '\x1b[31mError:\x1b[0m \x1b]8;;https://evil.test\x07click\x1b]8;;\x07\x9b2J \u202Eevil\u2066 \u200Bcafé 日本語 Привет 🔒\r\n\tline2';
      const cleaned = sanitizeEvidenceExcerpt(dirty, MAX_EVIDENCE_EXCERPT_LENGTH);
      expect(cleaned).toBe('Error: click evil café 日本語 Привет 🔒\n\tline2');
      expect(cleaned).not.toContain('\x1b');
      expect(cleaned).not.toContain('\x9b');
      expect(cleaned).not.toContain('\u202E');
      expect(cleaned).not.toContain('\u2066');
      expect(cleaned).not.toContain('\u200B');

      const singleLine = stripAnsiAndUnsafeControls('Line1\nLine2\x1b[31m!\x1b[0m', {
        allowNewlinesAndTabs: false,
      });
      expect(singleLine).toBe('Line1 Line2!');
    });

    it('redacts secrets spanning truncation boundaries without leaving partial secret fragments or split surrogates', () => {
      const prefix = 'A'.repeat(492);
      const spanningSecret = 'whsec_spanningBoundarySecretValue123456';
      const bounded = redactAndBoundText(`${prefix}${spanningSecret}`, 500);
      expect(bounded.length).toBeLessThanOrEqual(500);
      expect(bounded).not.toContain('whsec_');
      expect(bounded).not.toContain('spanningBoundarySecretValue123456');

      // Surrogate pair right at boundary 500 must not leave a lone high surrogate
      const emojiBoundary = `${'a'.repeat(499)}🔒tail`;
      const sliced = redactAndBoundText(emojiBoundary, 500);
      expect(sliced).toBe('a'.repeat(499));
    });

    it('rejects unsafe HTTPS reference URLs (credentials, sensitive query/fragment params, controls, whitespace, backslashes)', () => {
      expect(normalizeSafeHttpsReferenceUrl('https://cwe.mitre.org/data/definitions/89.html')).toBe(
        'https://cwe.mitre.org/data/definitions/89.html'
      );
      expect(normalizeSafeHttpsReferenceUrl('http://example.com/advisory')).toBeNull();
      expect(normalizeSafeHttpsReferenceUrl('https://user:pass@example.com/advisory')).toBeNull();
      expect(normalizeSafeHttpsReferenceUrl('https://user@example.com/advisory')).toBeNull();
      expect(
        normalizeSafeHttpsReferenceUrl('https://example.com/advisory?token=abc123')
      ).toBeNull();
      expect(
        normalizeSafeHttpsReferenceUrl('https://example.com/advisory?X-Amz-Signature=deadbeef')
      ).toBeNull();
      expect(
        normalizeSafeHttpsReferenceUrl('https://example.com/advisory#access_token=abc123')
      ).toBeNull();
      expect(
        normalizeSafeHttpsReferenceUrl('https://example.com/ghp_syntheticGitHubPat1234567890')
      ).toBeNull();
      expect(normalizeSafeHttpsReferenceUrl('https://example.com/a\nb')).toBeNull();
      expect(normalizeSafeHttpsReferenceUrl('https://example.com/a\tb')).toBeNull();
      expect(normalizeSafeHttpsReferenceUrl('\x01https://example.com/a')).toBeNull();
      expect(normalizeSafeHttpsReferenceUrl('https://evil.com\\@trusted.com')).toBeNull();
      expect(normalizeSafeHttpsReferenceUrl('https://example.com/\u202Eabc')).toBeNull();
    });

    it('computes digestSha256 strictly over post-redaction content and prevents raw secret persistence in both models', async () => {
      const orgId = new mongoose.Types.ObjectId().toString();
      const projectId = new mongoose.Types.ObjectId().toString();
      const scanId = new mongoose.Types.ObjectId().toString();
      const leaseToken = 'valid_lease_token_1234567890';
      const now = new Date();
      const rawSecret = 'ghp_syntheticPersistedSecret123456';
      const rawExcerpt = `\x1b[31mconst tok = "${rawSecret}";\x1b[0m`;
      const expectedSanitized = 'const tok = "[REDACTED_GITHUB_TOKEN]";';
      const expectedDigest = createHash('sha256').update(expectedSanitized, 'utf8').digest('hex');

      const session = {
        inTransaction: () => true,
      } as unknown as mongoose.ClientSession;
      vi.spyOn(mongoose, 'startSession').mockResolvedValueOnce({
        withTransaction: async (fn: () => Promise<unknown>) => await fn(),
        endSession: async () => undefined,
        inTransaction: () => true,
      } as never);

      const scanDoc = new ScanModel({
        _id: new mongoose.Types.ObjectId(scanId),
        organizationId: new mongoose.Types.ObjectId(orgId),
        projectId: new mongoose.Types.ObjectId(projectId),
        repositoryConnectionId: new mongoose.Types.ObjectId(),
        githubInstallationId: 1001,
        githubRepositoryId: 2002,
        requestedRef: 'main',
        resolvedCommitSha: 'a'.repeat(40),
        triggerSource: ScanTriggerSourceValue.MANUAL,
        status: ScanLifecycleStatusValue.IN_PROGRESS,
        isActive: true,
        attemptCount: 1,
        maxAttempts: 3,
        cancellation: { requestedAt: null },
        lease: {
          workerId: 'worker-1',
          token: leaseToken,
          acquiredAt: now,
          heartbeatAt: now,
          expiresAt: new Date(now.getTime() + 60_000),
        },
        acquisition: {
          resolvedCommitSha: 'a'.repeat(40),
          compressedArchiveBytes: 100,
          extractedBytes: 200,
          extractedFileCount: 2,
          acquisitionCompletedAt: now,
        },
        inProgressAt: now,
        startedAt: now,
      });

      vi.spyOn(ScanModel, 'findOne').mockReturnValueOnce({
        select: () => ({ session: async () => scanDoc }),
      } as never);
      vi.spyOn(ScanFindingOccurrenceModel, 'deleteMany').mockResolvedValueOnce({
        deletedCount: 0,
      } as never);
      vi.spyOn(ScanFindingOccurrenceModel, 'find').mockReturnValueOnce({
        select: () => ({ session: () => ({ lean: async () => [] }) }),
      } as never);
      const vfBulkSpy = vi
        .spyOn(VulnerabilityFindingModel, 'bulkWrite')
        .mockResolvedValueOnce({} as never);
      vi.spyOn(VulnerabilityFindingModel, 'find').mockReturnValueOnce({
        select: () => ({
          session: () => ({
            lean: async () => [{ _id: new mongoose.Types.ObjectId(), fingerprint: 'a'.repeat(64) }],
          }),
        }),
      } as never);
      const occBulkSpy = vi
        .spyOn(ScanFindingOccurrenceModel, 'bulkWrite')
        .mockResolvedValueOnce({} as never);
      vi.spyOn(ScanFindingOccurrenceModel, 'aggregate').mockReturnValueOnce({
        session: async () => [{ _id: Severity.HIGH, count: 1 }],
      } as never);
      vi.spyOn(ScanModel, 'findOneAndUpdate').mockResolvedValueOnce(scanDoc as never);

      // Even if caller supplies a digest of the raw secret, it MUST be replaced with post-redaction digest
      const rawDigest = createHash('sha256').update(rawExcerpt, 'utf8').digest('hex');
      const res = await persistScanFindingsWithLease(
        {
          scanId,
          organizationId: orgId,
          projectId,
          leaseToken,
          findings: [
            makeValidPersistenceInput({
              evidence: {
                redactedExcerpt: rawExcerpt,
                digestSha256: rawDigest,
              },
            }) as never,
          ],
          now,
        },
        session
      );

      expect(res.status).toBe('PERSISTED');
      const vfSerialized = JSON.stringify(vfBulkSpy.mock.calls[0]?.[0]);
      const occSerialized = JSON.stringify(occBulkSpy.mock.calls[0]?.[0]);
      expect(vfSerialized).not.toContain(rawSecret);
      expect(occSerialized).not.toContain(rawSecret);
      expect(vfSerialized).not.toContain(rawDigest);
      expect(occSerialized).not.toContain(rawDigest);
      expect(vfSerialized).toContain(expectedSanitized.replace(/"/g, '\\"'));
      expect(occSerialized).toContain(expectedSanitized.replace(/"/g, '\\"'));
      expect(vfSerialized).toContain(expectedDigest);
      expect(occSerialized).toContain(expectedDigest);
    });

    it('remediates FIND-REAUDIT-001..004: URL fragments/encodings, HTTPS/DB credentials, JSON/quoted secrets, and ANSI-split tokens in logs/errors', () => {
      // FIND-REAUDIT-001: Fragment ?-delimited keys, SPA routes, percent-encoded names/tokens, nested/malformed encoding
      expect(
        normalizeSafeHttpsReferenceUrl('https://example.com/cb#?%74oken=synthFragSecret1')
      ).toBeNull();
      expect(
        normalizeSafeHttpsReferenceUrl('https://example.com/cb#/a?%74oken=synthFragSecret2')
      ).toBeNull();
      expect(
        normalizeSafeHttpsReferenceUrl('https://example.com/cb#?%54oken=synthMixedCase3')
      ).toBeNull();
      expect(
        normalizeSafeHttpsReferenceUrl('https://example.com/ghp%5FsynthPathPat1234567890')
      ).toBeNull();
      expect(
        normalizeSafeHttpsReferenceUrl('https://example.com/cb?foo=ghp%5FsynthQueryPat1234567890')
      ).toBeNull();
      expect(
        normalizeSafeHttpsReferenceUrl('https://example.com/cb?%2574oken=synthDoubleEnc')
      ).toBeNull();
      expect(
        normalizeSafeHttpsReferenceUrl('https://example.com/cb?%2525252574oken=synthDeepEnc')
      ).toBeNull();
      expect(normalizeSafeHttpsReferenceUrl('https://example.com/%ZZ')).toBeNull();
      expect(normalizeSafeHttpsReferenceUrl('https://example.com/%E0%A4%A')).toBeNull();
      expect(normalizeSafeHttpsReferenceUrl('https://example.com/docs/100%25#section-1')).toBe(
        'https://example.com/docs/100%25#section-1'
      );

      // FIND-REAUDIT-002: Username-only HTTPS tokens, encoded authority, empty passwords, DB passwords with parens
      const urlCredSamples = [
        'https://synthUserOnlyToken123@github.com/org/repo.git',
        'https://user%40evil.com@good.com/path',
        'https://user:@registry.example.com/pkg',
        'postgres://user:p(ss)@db.internal:5432/app',
        '(postgres://user:p(ss)@db.internal:5432/app)',
        'postgres://user:p@ss@db.internal:5432/app',
        'mysql://svc:s(ec)ret!1@mysql.internal:3306/db',
      ];
      for (const sample of urlCredSamples) {
        const redacted = redactGitHubSecrets(sample);
        expect(redactGitHubSecrets(redacted)).toBe(redacted);
        expect(containsSensitiveSecretPattern(sample)).toBe(true);
        expect(containsSensitiveSecretPattern(redacted)).toBe(false);
        expect(redacted).not.toContain('synthUserOnlyToken123');
        expect(redacted).not.toContain('p(ss)');
        expect(redacted).not.toContain('p@ss');
        expect(redacted).not.toContain('s(ec)ret!1');
      }
      expect(redactGitHubSecrets('postgres://user:p(ss)@db.internal:5432/app')).toBe(
        'postgres://[REDACTED_CREDENTIALS]@db.internal:5432/app'
      );
      expect(redactGitHubSecrets('https://example.com/@user/repo')).toBe(
        'https://example.com/@user/repo'
      );
      expect(redactGitHubSecrets('https://example.com/search?q=a@b.com')).toBe(
        'https://example.com/search?q=a@b.com'
      );

      // FIND-REAUDIT-003: JSON/YAML/quoted secrets, multi-word values, escaped quotes, case-insensitive keys
      const structuredSamples = [
        '{"Authorization": "Bearer synthJsonBearer123", "safe": "ok"}',
        '{"Authorization": "synthJsonAuth123", "safe": "ok"}',
        '{"Proxy-Authorization": "Token synthProxyToken123"}',
        '{"password": "my pass word", "next": 1}',
        '{"api_key": "synthetic multi word value", "keep": true}',
        "'password': 'my single quoted secret'",
        '{"secret": "val \\"with\\" escaped quotes", "tail": "preserved"}',
        'Authorization: "synthQuotedHeader123"',
        'yaml_password:\n  password: synthYamlSecretValue',
      ];
      for (const sample of structuredSamples) {
        const once = redactGitHubSecrets(sample);
        expect(redactGitHubSecrets(once)).toBe(once);
        expect(containsSensitiveSecretPattern(sample)).toBe(true);
        expect(containsSensitiveSecretPattern(once)).toBe(false);
      }
      expect(redactGitHubSecrets('{"password": "my pass word", "safe": "ok"}')).toBe(
        '{"password": "[REDACTED_SECRET]", "safe": "ok"}'
      );
      expect(
        redactGitHubSecrets('{"secret": "val \\"with\\" escaped quotes", "tail": "preserved"}')
      ).toBe('{"secret": "[REDACTED_SECRET]", "tail": "preserved"}');

      // FIND-REAUDIT-004: ANSI CSI & OSC sequences inside GitHub tokens across error & log sinks
      const csiSplit = 'ghp_\x1b[31msynthAnsiCsiToken123456';
      const oscSplit = 'ghp_\x1b]8;;https://evil.test\x07\x1b]8;;\x07synthAnsiOscToken123456';
      expect(redactGitHubSecrets(csiSplit)).toBe('[REDACTED_GITHUB_TOKEN]');
      expect(redactGitHubSecrets(oscSplit)).toBe('[REDACTED_GITHUB_TOKEN]');
      expect(containsSensitiveSecretPattern(csiSplit)).toBe(true);
      expect(containsSensitiveSecretPattern(oscSplit)).toBe(true);

      const lifecycleErr = new ScanLifecycleError(`Failed\n${csiSplit} ${oscSplit}`);
      expect(lifecycleErr.message).not.toContain('\n');
      expect(lifecycleErr.message).not.toContain('\x1b');
      expect(lifecycleErr.message).not.toContain('synthAnsiCsiToken123456');
      expect(lifecycleErr.message).not.toContain('synthAnsiOscToken123456');

      const safeErr = formatSafeError(new Error(`Boom\n${csiSplit} ${oscSplit}`));
      expect(safeErr).not.toContain('\n');
      expect(safeErr).not.toContain('\x1b');
      expect(safeErr).not.toContain('synthAnsiCsiToken123456');
      expect(safeErr).not.toContain('synthAnsiOscToken123456');

      const webhookDoc = new WebhookDeliveryModel({
        deliveryId: 'deliv-1',
        event: 'push',
        payloadSha256: 'a'.repeat(64),
        outcome: 'FAILED',
        errorMessage: `Err\n${csiSplit} mongodb://u:synthMongoPass@host/db`,
        receivedAt: new Date(),
        expiresAt: new Date(Date.now() + 60_000),
      });
      expect(webhookDoc.errorMessage).not.toContain('\n');
      expect(webhookDoc.errorMessage).not.toContain('\x1b');
      expect(webhookDoc.errorMessage).not.toContain('synthAnsiCsiToken123456');
      expect(webhookDoc.errorMessage).not.toContain('synthMongoPass');

      const outboxDoc = new ScanDispatchOutboxModel({
        scanId: new mongoose.Types.ObjectId(),
        organizationId: new mongoose.Types.ObjectId(),
        projectId: new mongoose.Types.ObjectId(),
        state: 'PENDING',
        nextAttemptAt: new Date(),
        lastError: `Err\n${oscSplit} postgres://u:p(ss)@db:5432/app`,
      });
      expect(outboxDoc.lastError).not.toContain('\n');
      expect(outboxDoc.lastError).not.toContain('\x1b');
      expect(outboxDoc.lastError).not.toContain('synthAnsiOscToken123456');
      expect(outboxDoc.lastError).not.toContain('p(ss)');

      const scanDocWithErr = new ScanModel({
        organizationId: new mongoose.Types.ObjectId(),
        projectId: new mongoose.Types.ObjectId(),
        repositoryConnectionId: new mongoose.Types.ObjectId(),
        githubInstallationId: 1,
        githubRepositoryId: 2,
        requestedRef: 'main',
        triggerSource: ScanTriggerSourceValue.MANUAL,
        status: ScanLifecycleStatusValue.FAILED,
        isActive: false,
        attemptCount: 1,
        maxAttempts: 3,
        failureMessage: `Err\n${csiSplit}`,
      });
      expect(scanDocWithErr.failureMessage).not.toContain('\n');
      expect(scanDocWithErr.failureMessage).not.toContain('\x1b');
      expect(scanDocWithErr.failureMessage).not.toContain('synthAnsiCsiToken123456');
    });

    it('remediates FIND-REAUDIT2-001 and FIND-REAUDIT2-002: short Auth/API-key headers and multi-pass placeholder idempotency', () => {
      // FIND-REAUDIT2-001: short unquoted Authorization / Proxy-Authorization credentials (<6 chars)
      // must redact the credential while preserving the scheme keyword (and handle longer credentials)
      const shortAuthCases: Array<[string, string, string]> = [
        ['Authorization: Bearer abcd', 'Authorization: Bearer [REDACTED]', 'abcd'],
        ['Authorization: Basic 1234', 'Authorization: Basic [REDACTED]', '1234'],
        ['Proxy-Authorization: Digest 12345', 'Proxy-Authorization: Digest [REDACTED]', '12345'],
        ['Authorization: Token 1234', 'Authorization: Token [REDACTED]', '1234'],
        ['Authorization: ApiKey ab12', 'Authorization: ApiKey [REDACTED]', 'ab12'],
        [
          'Authorization: Bearer longerSyntheticSecret123',
          'Authorization: Bearer [REDACTED]',
          'longerSyntheticSecret123',
        ],
      ];

      for (const [raw, expected, secretFragment] of shortAuthCases) {
        const r1 = redactGitHubSecrets(raw);
        const r2 = redactGitHubSecrets(r1);
        const r3 = redactGitHubSecrets(r2);
        expect(r1).toBe(expected);
        expect(r2).toBe(r1);
        expect(r3).toBe(r1);
        expect(r1).not.toContain(secretFragment);
        expect(containsSensitiveSecretPattern(raw)).toBe(true);
        expect(containsSensitiveSecretPattern(r1)).toBe(false);
        expect(sanitizeEvidenceExcerpt(raw, MAX_EVIDENCE_EXCERPT_LENGTH)).toBe(expected);
      }

      // FIND-REAUDIT2-002: short 4-5 char API-key headers & placeholder variant 3-pass idempotency
      const shortApiKeyCases = [
        ['X-Api-Key: 12345', '12345'],
        ['X-Auth-Token: 12345', '12345'],
        ['Private-Token: 12345', '12345'],
      ] as const;

      for (const [raw, fragment] of shortApiKeyCases) {
        const s1 = sanitizeEvidenceExcerpt(raw, MAX_EVIDENCE_EXCERPT_LENGTH);
        const s2 = redactGitHubSecrets(s1);
        const s3 = redactGitHubSecrets(s2);
        expect(s1).not.toContain(fragment);
        expect(s2).toBe(s1);
        expect(s3).toBe(s1);
        expect(containsSensitiveSecretPattern(raw)).toBe(true);
        expect(containsSensitiveSecretPattern(s1)).toBe(false);
      }

      const alreadyRedactedVariants = [
        'Authorization: Bearer [REDACTED]',
        'Authorization: Bearer [REDACTED_SECRET]',
        'Proxy-Authorization: Digest [REDACTED_CREDENTIALS]',
        'X-Api-Key: [REDACTED]',
        'X-Api-Key: [REDACTED_SECRET]',
        'X-Auth-Token: [REDACTED_SECRET]',
        'Private-Token: [REDACTED_CREDENTIALS]',
        'https://x-access-token:[REDACTED_SECRET]@github.com/org/repo.git',
        'https://example.com/cb?token=[REDACTED_SECRET]',
        'AccountKey=[REDACTED_SECRET]',
        'curl -u [REDACTED_CREDENTIALS] https://api.example.com',
      ];

      for (const redactedInput of alreadyRedactedVariants) {
        const p1 = redactGitHubSecrets(redactedInput);
        const p2 = redactGitHubSecrets(p1);
        const p3 = redactGitHubSecrets(p2);
        expect(p1).toBe(redactedInput);
        expect(p2).toBe(redactedInput);
        expect(p3).toBe(redactedInput);
        expect(containsSensitiveSecretPattern(redactedInput)).toBe(false);
      }
    });

    it('remediates FIND-REAUDIT3-001 and FIND-REAUDIT3-002: quoted/Digest/1-char auth headers and placeholder boundary/case bypasses', () => {
      // FIND-REAUDIT3-001: quoted creds (short/long), 1-char scheme creds, Digest params, adjacent/multiline headers
      const reaudit3AuthCases: Array<{
        raw: string;
        expected: string;
        leakedFragments: string[];
      }> = [
        {
          raw: 'Authorization: Bearer "abcd"',
          expected: 'Authorization: Bearer [REDACTED]',
          leakedFragments: ['abcd'],
        },
        {
          raw: 'Authorization: Bearer "mysecret123"',
          expected: 'Authorization: Bearer [REDACTED]',
          leakedFragments: ['mysecret123'],
        },
        {
          raw: "Authorization: Bearer 'mysecret123'",
          expected: 'Authorization: Bearer [REDACTED]',
          leakedFragments: ['mysecret123'],
        },
        {
          raw: 'Proxy-Authorization: Basic "dXNlcjpwYXNzd29yZA=="',
          expected: 'Proxy-Authorization: Basic [REDACTED]',
          leakedFragments: ['dXNlcjpwYXNzd29yZA=='],
        },
        {
          raw: 'Authorization: Digest username="Mufasa", realm="app", nonce="12345", response="6629fae"',
          expected: 'Authorization: Digest [REDACTED]',
          leakedFragments: ['Mufasa', '12345', '6629fae'],
        },
        {
          raw: 'Authorization: Basic a',
          expected: 'Authorization: Basic [REDACTED]',
          leakedFragments: ['[REDACTED]c'],
        },
        {
          raw: 'Authorization: Bearer a',
          expected: 'Authorization: Bearer [REDACTED]',
          leakedFragments: ['[REDACTED]r'],
        },
        {
          raw: 'Authorization: Basic "a"',
          expected: 'Authorization: Basic [REDACTED]',
          leakedFragments: ['"a"'],
        },
        {
          raw: 'Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=abcdef123456',
          expected: 'Authorization: AWS4-HMAC-SHA256 [REDACTED]',
          leakedFragments: ['AKIAIOSFODNN7EXAMPLE', 'abcdef123456'],
        },
        {
          raw: 'Authorization: Bearer abcd Proxy-Authorization: Digest 12345',
          expected: 'Authorization: Bearer [REDACTED] Proxy-Authorization: Digest [REDACTED]',
          leakedFragments: ['abcd', '12345'],
        },
        {
          raw: 'Authorization: Digest username="Mufasa", realm="app", nonce="12345", response="6629fae"\nProxy-Authorization: Digest 12345',
          expected: 'Authorization: Digest [REDACTED]\nProxy-Authorization: Digest [REDACTED]',
          leakedFragments: ['Mufasa', '12345', '6629fae'],
        },
        {
          raw: '{"err": "Failed with Authorization: Bearer mysecret123", "ok": true}',
          expected: '{"err": "Failed with Authorization: Bearer [REDACTED]", "ok": true}',
          leakedFragments: ['mysecret123'],
        },
      ];

      for (const { raw, expected, leakedFragments } of reaudit3AuthCases) {
        expect(containsSensitiveSecretPattern(raw)).toBe(true);
        let current = raw;
        for (let pass = 0; pass < 5; pass += 1) {
          current = redactGitHubSecrets(current);
          expect(current).toBe(expected);
          expect(containsSensitiveSecretPattern(current)).toBe(false);
        }
        for (const fragment of leakedFragments) {
          expect(current).not.toContain(fragment);
        }
        expect(sanitizeEvidenceExcerpt(raw, MAX_EVIDENCE_EXCERPT_LENGTH)).toBe(expected);
      }

      // FIND-REAUDIT3-002: placeholder suffix bypasses and lowercase placeholder-like strings
      const placeholderBypassCases: Array<{
        raw: string;
        expected: string;
        secretFragments: string[];
      }> = [
        {
          raw: 'Authorization: Bearer [REDACTED]actualsecret99',
          expected: 'Authorization: Bearer [REDACTED]',
          secretFragments: ['actualsecret99'],
        },
        {
          raw: 'X-Api-Key: [REDACTED]actualsecret99',
          expected: 'X-Api-Key: [REDACTED]',
          secretFragments: ['actualsecret99'],
        },
        {
          raw: 'https://example.com/cb?token=[REDACTED]actualsecret99',
          expected: 'https://example.com/cb?token=[REDACTED]',
          secretFragments: ['actualsecret99'],
        },
        {
          raw: 'DefaultEndpointsProtocol=https;AccountName=dev;AccountKey=[REDACTED]actualsecret99;',
          expected: 'DefaultEndpointsProtocol=https;AccountName=dev;AccountKey=[REDACTED_SECRET];',
          secretFragments: ['actualsecret99'],
        },
        {
          raw: 'curl -u [REDACTED]actualsecret99 https://api.example.com',
          expected: 'curl -u [REDACTED_CREDENTIALS] https://api.example.com',
          secretFragments: ['actualsecret99'],
        },
        {
          raw: 'token=[REDACTED]actualsecret99',
          expected: 'token=[REDACTED_SECRET]',
          secretFragments: ['actualsecret99'],
        },
        {
          raw: 'X-Api-Key: [redacted_my_real_secret_key]',
          expected: 'X-Api-Key: [REDACTED]',
          secretFragments: ['my_real_secret_key'],
        },
        {
          raw: 'https://example.com/cb?token=[redacted_abc123]',
          expected: 'https://example.com/cb?token=[REDACTED]',
          secretFragments: ['abc123'],
        },
        {
          raw: 'api_key=[REDACTED_my_real_key_123]',
          expected: 'api_key=[REDACTED_SECRET]',
          secretFragments: ['my_real_key_123'],
        },
        {
          raw: 'Authorization: Bearer [redacted]',
          expected: 'Authorization: Bearer [REDACTED]',
          secretFragments: ['[redacted]'],
        },
      ];

      for (const { raw, expected, secretFragments } of placeholderBypassCases) {
        expect(containsSensitiveSecretPattern(raw)).toBe(true);
        let current = raw;
        for (let pass = 0; pass < 5; pass += 1) {
          current = redactGitHubSecrets(current);
          expect(current).toBe(expected);
          expect(containsSensitiveSecretPattern(current)).toBe(false);
        }
        for (const fragment of secretFragments) {
          expect(current).not.toContain(fragment);
        }
        expect(sanitizeEvidenceExcerpt(raw, MAX_EVIDENCE_EXCERPT_LENGTH)).toBe(expected);
      }

      // Preserve legitimate uppercase placeholders across delimiters and 5 passes without corrupting prose
      const validDelimitedPlaceholdersAndProse = [
        'Authorization: Bearer [REDACTED]',
        'Authorization: Bearer [REDACTED_SECRET]',
        'Proxy-Authorization: Digest [REDACTED_CREDENTIALS]',
        'X-Api-Key: [REDACTED_GITHUB_TOKEN]',
        'https://x-access-token:[REDACTED_SECRET]@github.com/org/repo.git',
        '(https://example.com/cb?token=[REDACTED_SECRET])',
        'token=[REDACTED]',
        '[token=[REDACTED]]',
        'See the API Authorization guide for details',
        'Basic auth is disabled by policy',
        'Bearer token is expired',
        'Authorization: N/A',
      ];

      for (const safeSample of validDelimitedPlaceholdersAndProse) {
        expect(containsSensitiveSecretPattern(safeSample)).toBe(false);
        let current = safeSample;
        for (let pass = 0; pass < 5; pass += 1) {
          current = redactGitHubSecrets(current);
          expect(current).toBe(safeSample);
          expect(containsSensitiveSecretPattern(current)).toBe(false);
        }
      }
    });

    it('remediates FIND-REAUDIT4-001, 002 and 003: AWS SigV4 semicolons, JSON-escaped quotes, Digest OWS around =, and NBSP/Unicode horizontal whitespace', () => {
      const reaudit4Cases: Array<{
        raw: string;
        expected: string;
        leakedFragments: string[];
        preservedFragments?: string[];
      }> = [
        {
          // FIND-REAUDIT4-001: real AWS SigV4 with semicolon-delimited SignedHeaders
          raw: 'Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=abcdef1234567890',
          expected: 'Authorization: AWS4-HMAC-SHA256 [REDACTED]',
          leakedFragments: ['AKIAIOSFODNN7EXAMPLE', 'x-amz-date', 'Signature', 'abcdef1234567890'],
        },
        {
          raw: 'Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=abcdef1234567890; X-Api-Key: secret99',
          expected: 'Authorization: AWS4-HMAC-SHA256 [REDACTED]; X-Api-Key: [REDACTED]',
          leakedFragments: ['x-amz-date', 'abcdef1234567890', 'secret99'],
          preservedFragments: ['X-Api-Key: [REDACTED]'],
        },
        {
          raw: 'Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=abcdef1234567890 -- keep trailing prose',
          expected: 'Authorization: AWS4-HMAC-SHA256 [REDACTED] -- keep trailing prose',
          leakedFragments: ['abcdef1234567890', 'Signature'],
          preservedFragments: ['keep trailing prose'],
        },
        {
          // FIND-REAUDIT4-002: JSON-escaped quoted credentials, escaped backslashes, malformed quotes, adjacent fields
          raw: '{"msg": "Authorization: Bearer \\"mysecret123\\"", "ok": true}',
          expected: '{"msg": "Authorization: Bearer [REDACTED]", "ok": true}',
          leakedFragments: ['mysecret123'],
          preservedFragments: ['"ok": true'],
        },
        {
          raw: '{"msg": "Authorization: Bearer \\"my\\\\secret\\"", "ok": true}',
          expected: '{"msg": "Authorization: Bearer [REDACTED]", "ok": true}',
          leakedFragments: ['my\\\\secret', 'secret'],
          preservedFragments: ['"ok": true'],
        },
        {
          raw: '{"msg": "Authorization: Bearer \\"unclosedSecret", "ok": true}',
          expected: '{"msg": "Authorization: Bearer [REDACTED]", "ok": true}',
          leakedFragments: ['unclosedSecret'],
          preservedFragments: ['"ok": true'],
        },
        {
          raw: '{"msg": "Authorization: Bearer \'mysecret123\'; X-Api-Key: 12345", "ok": true}',
          expected:
            '{"msg": "Authorization: Bearer [REDACTED]; X-Api-Key: [REDACTED]", "ok": true}',
          leakedFragments: ['mysecret123', '12345'],
          preservedFragments: ['"ok": true'],
        },
        {
          raw: '{"msg": "Authorization: Digest username=\\"Mufasa\\", response=\\"6629fae\\"", "ok": true}',
          expected: '{"msg": "Authorization: Digest [REDACTED]", "ok": true}',
          leakedFragments: ['Mufasa', '6629fae'],
          preservedFragments: ['"ok": true'],
        },
        {
          // FIND-REAUDIT4-003: Digest optional whitespace around = & different parameter orders
          raw: 'Authorization: Digest username = "Mufasa", response = "6629fae"',
          expected: 'Authorization: Digest [REDACTED]',
          leakedFragments: ['Mufasa', '6629fae'],
        },
        {
          raw: 'Authorization: Digest response = "6629fae", nc = 00000001, username = Alice; X-Api-Key: 98765',
          expected: 'Authorization: Digest [REDACTED]; X-Api-Key: [REDACTED]',
          leakedFragments: ['6629fae', '00000001', 'Alice', '98765'],
          preservedFragments: ['X-Api-Key: [REDACTED]'],
        },
        {
          // FIND-REAUDIT4-003: NBSP (U+00A0), EM SPACE (U+2003), vertical tab around schemes/headers
          raw: 'Authorization: Bearer\u00a0secret123',
          expected: 'Authorization: Bearer [REDACTED]',
          leakedFragments: ['secret123', '[REDACTED]\u00a0secret123'],
        },
        {
          raw: 'Proxy-Authorization: Basic\u00a0dXNlcjpwYXNz',
          expected: 'Proxy-Authorization: Basic [REDACTED]',
          leakedFragments: ['dXNlcjpwYXNz'],
        },
        {
          raw: 'Authorization:\u00a0Bearer\u00a0abcd',
          expected: 'Authorization:\u00a0Bearer\u00a0[REDACTED]',
          leakedFragments: ['abcd'],
        },
        {
          raw: 'Authorization: Token\u2003myToken99',
          expected: 'Authorization: Token\u2003[REDACTED]',
          leakedFragments: ['myToken99'],
        },
      ];

      for (const { raw, expected, leakedFragments, preservedFragments } of reaudit4Cases) {
        expect(containsSensitiveSecretPattern(raw)).toBe(true);
        let current = raw;
        for (let pass = 0; pass < 5; pass += 1) {
          current = redactGitHubSecrets(current);
          expect(current).toBe(expected);
          expect(containsSensitiveSecretPattern(current)).toBe(false);
        }
        for (const fragment of leakedFragments) {
          expect(current).not.toContain(fragment);
        }
        for (const safePart of preservedFragments ?? []) {
          expect(current).toContain(safePart);
        }
        const excerpt = sanitizeEvidenceExcerpt(raw, MAX_EVIDENCE_EXCERPT_LENGTH);
        expect(excerpt).toBe(expected);
        expect(containsSensitiveSecretPattern(excerpt)).toBe(false);
      }

      // Already-redacted JSON-escaped placeholder & NBSP placeholder remain stable & non-sensitive
      for (const safeSample of [
        '{"msg": "Authorization: Bearer \\"[REDACTED]\\"", "ok": true}',
        'Authorization: Bearer\u00a0[REDACTED]',
      ]) {
        expect(containsSensitiveSecretPattern(safeSample)).toBe(false);
        let current = safeSample;
        for (let pass = 0; pass < 5; pass += 1) {
          current = redactGitHubSecrets(current);
          expect(current).toBe(safeSample);
          expect(containsSensitiveSecretPattern(current)).toBe(false);
        }
      }
    });

    it('remediates FIND-REAUDIT5-001 through FIND-REAUDIT5-004: tab normalization in error/model sinks, U+2028/U+2029 header separation, JSON-escaped inner quotes, and semicolon-delimited Digest params', () => {
      // FIND-REAUDIT5-001: tab-separated scheme + Digest/SigV4 params through formatSafeError and model/error sinks
      const tabCases: Array<{ raw: string; leakedFragments: string[] }> = [
        {
          raw: 'Authorization: Digest\tusername="Mufasa", response="6629fae"',
          leakedFragments: ['Mufasa', '6629fae'],
        },
        {
          raw: 'Authorization: Digest\tusername = "Mufasa", response = "6629fae"',
          leakedFragments: ['Mufasa', '6629fae', 'Digestusername'],
        },
        {
          raw: 'Authorization: AWS4-HMAC-SHA256\tCredential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=abcdef1234567890',
          leakedFragments: ['AKIAIOSFODNN7EXAMPLE', 'x-amz-date', 'abcdef1234567890'],
        },
      ];

      for (const { raw, leakedFragments } of tabCases) {
        expect(containsSensitiveSecretPattern(raw)).toBe(true);
        const safeErr = formatSafeError(new Error(raw));
        expect(containsSensitiveSecretPattern(safeErr)).toBe(false);
        expect(safeErr).not.toContain('\t');
        expect(safeErr).not.toContain('\n');

        const lifecycleErr = new ScanLifecycleError(raw);
        expect(containsSensitiveSecretPattern(lifecycleErr.message)).toBe(false);
        expect(lifecycleErr.message).not.toContain('\t');

        const webhookDoc = new WebhookDeliveryModel({
          deliveryId: 'deliv-reaudit5',
          event: 'push',
          payloadSha256: 'b'.repeat(64),
          outcome: 'FAILED',
          errorMessage: raw,
          receivedAt: new Date(),
          expiresAt: new Date(Date.now() + 60_000),
        });
        expect(containsSensitiveSecretPattern(webhookDoc.errorMessage)).toBe(false);

        const outboxDoc = new ScanDispatchOutboxModel({
          scanId: new mongoose.Types.ObjectId(),
          organizationId: new mongoose.Types.ObjectId(),
          projectId: new mongoose.Types.ObjectId(),
          state: 'PENDING',
          nextAttemptAt: new Date(),
          lastError: raw,
        });
        expect(containsSensitiveSecretPattern(outboxDoc.lastError)).toBe(false);

        const scanDoc = new ScanModel({
          organizationId: new mongoose.Types.ObjectId(),
          projectId: new mongoose.Types.ObjectId(),
          repositoryConnectionId: new mongoose.Types.ObjectId(),
          githubInstallationId: 1,
          githubRepositoryId: 2,
          requestedRef: 'main',
          triggerSource: ScanTriggerSourceValue.MANUAL,
          status: ScanLifecycleStatusValue.FAILED,
          isActive: false,
          attemptCount: 1,
          maxAttempts: 3,
          failureMessage: raw,
        });
        expect(containsSensitiveSecretPattern(scanDoc.failureMessage)).toBe(false);

        for (const fragment of leakedFragments) {
          expect(safeErr).not.toContain(fragment);
          expect(lifecycleErr.message).not.toContain(fragment);
          expect(webhookDoc.errorMessage).not.toContain(fragment);
          expect(outboxDoc.lastError).not.toContain(fragment);
          expect(scanDoc.failureMessage).not.toContain(fragment);
        }
      }

      // FIND-REAUDIT5-002, 003, 004 + combined multi-finding cases across 5 passes
      const crossPathCases: Array<{
        raw: string;
        expected: string;
        leakedFragments: string[];
        preservedFragments?: string[];
      }> = [
        {
          // FIND-REAUDIT5-002: U+2028 / U+2029 separating adjacent auth headers
          raw: 'Authorization: Bearer tok1\u2028Proxy-Authorization: Digest tok2',
          expected: 'Authorization: Bearer [REDACTED]\nProxy-Authorization: Digest [REDACTED]',
          leakedFragments: ['tok1', 'tok2'],
        },
        {
          raw: 'Authorization: Bearer tok1\u2029Proxy-Authorization: Digest tok2',
          expected: 'Authorization: Bearer [REDACTED]\nProxy-Authorization: Digest [REDACTED]',
          leakedFragments: ['tok1', 'tok2'],
        },
        {
          raw: 'Authorization: Bearer tok1\u2028safe prose untouched',
          expected: 'Authorization: Bearer [REDACTED]\nsafe prose untouched',
          leakedFragments: ['tok1'],
          preservedFragments: ['safe prose untouched'],
        },
        {
          // FIND-REAUDIT5-003: escaped inner quotes, backslash parity, and single-quoted outer unclosed \'
          raw: '{"msg": "Authorization: Bearer \\"a\\\\\\"b\\"", "ok": true}',
          expected: '{"msg": "Authorization: Bearer [REDACTED]", "ok": true}',
          leakedFragments: ['a\\\\\\"b', 'b\\"'],
          preservedFragments: ['"ok": true'],
        },
        {
          raw: '{"msg": "Authorization: Bearer \\"my\\\\\\"", "ok": true}',
          expected: '{"msg": "Authorization: Bearer [REDACTED]", "ok": true}',
          leakedFragments: ['my\\\\'],
          preservedFragments: ['"ok": true'],
        },
        {
          raw: '{"msg": "Authorization: Bearer \\"foo\\\\", "ok": true}',
          expected: '{"msg": "Authorization: Bearer [REDACTED]", "ok": true}',
          leakedFragments: ['foo\\\\'],
          preservedFragments: ['"ok": true'],
        },
        {
          raw: "{'msg': 'Authorization: Bearer \\'unclosed', 'ok': true}",
          expected: "{'msg': 'Authorization: Bearer [REDACTED]', 'ok': true}",
          leakedFragments: ['unclosed'],
          preservedFragments: ["'ok': true"],
        },
        {
          // FIND-REAUDIT5-004: semicolon-delimited Digest params across orders/OWS while preserving adjacent headers/unrelated assignments
          raw: 'Authorization: Digest username="Mufasa"; response="6629fae"',
          expected: 'Authorization: Digest [REDACTED]',
          leakedFragments: ['Mufasa', '6629fae'],
        },
        {
          raw: 'Authorization: Digest response = "6629fae"; qop = auth; username = alice; nc=00000001; safe trailing prose',
          expected: 'Authorization: Digest [REDACTED]; safe trailing prose',
          leakedFragments: ['6629fae', 'alice', '00000001'],
          preservedFragments: ['safe trailing prose'],
        },
        {
          raw: 'Authorization: Digest username="Mufasa"; response="6629fae"; X-Api-Key: secret99',
          expected: 'Authorization: Digest [REDACTED]; X-Api-Key: [REDACTED]',
          leakedFragments: ['Mufasa', '6629fae', 'secret99'],
          preservedFragments: ['X-Api-Key: [REDACTED]'],
        },
        {
          // Combined all 4 findings in one excerpt
          raw: 'Authorization: Digest\tusername="Mufasa"; response="6629fae"\u2028Proxy-Authorization: Bearer "a\\"b" | {"msg": "Authorization: Bearer \\"c\\\\\\"d\\"", "ok": true} | Authorization: AWS4-HMAC-SHA256\tCredential=AKIAIOSFODNN7EXAMPLE/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=sig999',
          expected:
            'Authorization: Digest\t[REDACTED]\nProxy-Authorization: Bearer [REDACTED] | {"msg": "Authorization: Bearer [REDACTED]", "ok": true} | Authorization: AWS4-HMAC-SHA256\t[REDACTED]',
          leakedFragments: [
            'Mufasa',
            '6629fae',
            'a\\"b',
            'c\\\\\\"d',
            'AKIAIOSFODNN7EXAMPLE',
            'sig999',
          ],
          preservedFragments: ['"ok": true'],
        },
      ];

      for (const { raw, expected, leakedFragments, preservedFragments } of crossPathCases) {
        expect(containsSensitiveSecretPattern(raw)).toBe(true);
        let current = raw;
        for (let pass = 0; pass < 5; pass += 1) {
          current = redactGitHubSecrets(current);
          expect(current).toBe(expected);
          expect(containsSensitiveSecretPattern(current)).toBe(false);
        }
        const excerpt = sanitizeEvidenceExcerpt(raw, MAX_EVIDENCE_EXCERPT_LENGTH);
        expect(excerpt).toBe(expected);
        expect(containsSensitiveSecretPattern(excerpt)).toBe(false);
        const safeErr = formatSafeError(new Error(raw));
        expect(containsSensitiveSecretPattern(safeErr)).toBe(false);

        for (const fragment of leakedFragments) {
          expect(current).not.toContain(fragment);
          expect(excerpt).not.toContain(fragment);
          expect(safeErr).not.toContain(fragment);
        }
        for (const safePart of preservedFragments ?? []) {
          expect(current).toContain(safePart);
          expect(excerpt).toContain(safePart);
        }
      }
    });

    it('remediates FIND-REAUDIT6-001 through FIND-REAUDIT6-003: multi-backslash escaped JSON quotes, C0/C1 control preservation, and unknown semicolon Digest params', () => {
      // FIND-REAUDIT6-001: backslash runs 0..8 before quotes, double-encoded JSON, inner escaped quote + space
      for (let n = 0; n <= 8; n += 1) {
        const bs = '\\'.repeat(n);
        const raw = `{"msg": "Authorization: Bearer ${bs}"secret123${bs}"", "ok": true}`;
        expect(containsSensitiveSecretPattern(raw)).toBe(true);
        let current = raw;
        for (let pass = 0; pass < 5; pass += 1) {
          current = redactGitHubSecrets(current);
          expect(current).toBe('{"msg": "Authorization: Bearer [REDACTED]", "ok": true}');
          expect(containsSensitiveSecretPattern(current)).toBe(false);
        }
        expect(current).not.toContain('secret123');
      }

      const reaudit6QuotedAndSemicolonCases: Array<{
        raw: string;
        expected: string;
        leakedFragments: string[];
        preservedFragments?: string[];
      }> = [
        {
          raw: '{"outer": "{\\"msg\\": \\"Authorization: Bearer \\\\\\"mysecret123\\\\\\"\\"}", "ok": true}',
          expected:
            '{"outer": "{\\"msg\\": \\"Authorization: [REDACTED_SECRET] [REDACTED]\\"}", "ok": true}',
          leakedFragments: ['mysecret123'],
          preservedFragments: ['"ok": true'],
        },
        {
          raw: '{"msg": "Authorization: Bearer \\"a\\\\\\" b\\"", "ok": true}',
          expected: '{"msg": "Authorization: Bearer [REDACTED]", "ok": true}',
          leakedFragments: ['a\\\\\\" b', ' b"'],
          preservedFragments: ['"ok": true'],
        },
        {
          raw: "{'msg': 'Authorization: Bearer \\'secret123\\'', 'ok': true}",
          expected: "{'msg': 'Authorization: Bearer [REDACTED]', 'ok': true}",
          leakedFragments: ['secret123'],
          preservedFragments: ["'ok': true"],
        },
        {
          // FIND-REAUDIT6-003: unknown semicolon param before recognized Digest param, trailing safe fields, AWS SigV4
          raw: 'Authorization: Digest username="Mufasa"; mac="deadbeef1234"; response="6629fae"',
          expected: 'Authorization: Digest [REDACTED]',
          leakedFragments: ['Mufasa', 'deadbeef1234', '6629fae'],
        },
        {
          raw: 'Authorization: Digest username="Mufasa"; ext1=foo; response="6629fae"; trailing prose',
          expected: 'Authorization: Digest [REDACTED]; trailing prose',
          leakedFragments: ['Mufasa', 'deadbeef', '6629fae', 'ext1'],
          preservedFragments: ['trailing prose'],
        },
        {
          raw: 'Authorization: Digest username="Mufasa"; mac="deadbeef"; response="6629fae"; X-Api-Key: 12345',
          expected: 'Authorization: Digest [REDACTED]; X-Api-Key: [REDACTED]',
          leakedFragments: ['Mufasa', 'deadbeef', '6629fae', '12345'],
          preservedFragments: ['X-Api-Key: [REDACTED]'],
        },
      ];

      for (const {
        raw,
        expected,
        leakedFragments,
        preservedFragments,
      } of reaudit6QuotedAndSemicolonCases) {
        expect(containsSensitiveSecretPattern(raw)).toBe(true);
        let current = raw;
        for (let pass = 0; pass < 5; pass += 1) {
          current = redactGitHubSecrets(current);
          expect(current).toBe(expected);
          expect(containsSensitiveSecretPattern(current)).toBe(false);
        }
        const excerpt = sanitizeEvidenceExcerpt(raw, MAX_EVIDENCE_EXCERPT_LENGTH);
        expect(excerpt).toBe(expected);
        expect(containsSensitiveSecretPattern(excerpt)).toBe(false);
        const safeErr = formatSafeError(new Error(raw));
        expect(containsSensitiveSecretPattern(safeErr)).toBe(false);

        for (const fragment of leakedFragments) {
          expect(current).not.toContain(fragment);
          expect(excerpt).not.toContain(fragment);
          expect(safeErr).not.toContain(fragment);
        }
        for (const safePart of preservedFragments ?? []) {
          expect(current).toContain(safePart);
          expect(excerpt).toContain(safePart);
        }
      }

      // FIND-REAUDIT6-002: C0/C1 whitespace controls (\x09, \x0b, \x0c, \x0d, \x0a, \x85, \u2028, \u2029)
      const mixedControls =
        'Authorization: Bearer\x0bsecret1\nAuthorization: Digest\x0cusername="Mufasa", response="6629fae"\r\nAuthorization: Bearer tok1\u0085Proxy-Authorization: Digest tok2\u2028Authorization: Token\tmyTok99\u2029Proxy-Authorization: Basic secret99';
      expect(containsSensitiveSecretPattern(mixedControls)).toBe(true);

      const excerptMixed = sanitizeEvidenceExcerpt(mixedControls, MAX_EVIDENCE_EXCERPT_LENGTH);
      const errMixed = formatSafeError(new Error(mixedControls));
      const directMixed = redactGitHubSecrets(mixedControls);
      for (const out of [excerptMixed, errMixed, directMixed]) {
        expect(containsSensitiveSecretPattern(out)).toBe(false);
        for (const fragment of [
          'secret1',
          'Mufasa',
          '6629fae',
          'tok1',
          'tok2',
          'myTok99',
          'secret99',
          'Digestusername',
          'Bearersecret1',
        ]) {
          expect(out).not.toContain(fragment);
        }
      }
      expect(errMixed).not.toContain('\n');
      expect(errMixed).not.toContain('\r');
      expect(errMixed).not.toContain('\t');
      expect(errMixed).not.toContain('\x0b');
      expect(errMixed).not.toContain('\x0c');
      expect(errMixed).not.toContain('\u0085');
    });

    it('remediates FIND-REAUDIT7-001 through FIND-REAUDIT7-003: C0/C1 control boundaries, RFC 7616 extended params, escaped semicolons, and trailing unknown Digest params', () => {
      // FIND-REAUDIT7-001: exact reproductions and full non-line-break/non-CSI C0/C1 control matrix
      const c0c1Inputs = [
        {
          raw: 'Authorization: Bearer\x01secret1\nAuthorization: Digest\x08username="Mufasa", response="6629fae"',
          fragments: ['secret1', 'Mufasa', '6629fae', 'Bearersecret1', 'Digestusername'],
        },
        {
          raw: 'Authorization: Bearer\x00secret1\nAuthorization: Digest\x00username="Mufasa", response="6629fae"',
          fragments: ['secret1', 'Mufasa', '6629fae', 'Bearersecret1', 'Digestusername'],
        },
        {
          raw: 'Authorization: Bearer\x7fsecret1\nAuthorization: Bearer\x80secret2\nAuthorization: Digest\x9fusername="Mufasa", response="6629fae"',
          fragments: ['secret1', 'secret2', 'Mufasa', '6629fae', 'Bearersecret1', 'Bearersecret2'],
        },
      ];

      for (const { raw, fragments } of c0c1Inputs) {
        expect(containsSensitiveSecretPattern(raw)).toBe(true);
        const r = redactGitHubSecrets(raw);
        const ex = sanitizeEvidenceExcerpt(raw, MAX_EVIDENCE_EXCERPT_LENGTH);
        const err = formatSafeError(new Error(raw));
        for (const out of [r, ex, err]) {
          expect(containsSensitiveSecretPattern(out)).toBe(false);
          for (const frag of fragments) {
            expect(out).not.toContain(frag);
          }
        }
        const scanDoc = new ScanModel({
          organizationId: new mongoose.Types.ObjectId(),
          projectId: new mongoose.Types.ObjectId(),
          repositoryConnectionId: new mongoose.Types.ObjectId(),
          githubInstallationId: 1,
          githubRepositoryId: 2,
          requestedRef: 'main',
          triggerSource: ScanTriggerSourceValue.MANUAL,
          status: ScanLifecycleStatusValue.FAILED,
          isActive: false,
          attemptCount: 1,
          maxAttempts: 3,
          failureMessage: raw,
        });
        expect(containsSensitiveSecretPattern(scanDoc.failureMessage)).toBe(false);
        for (const frag of fragments) {
          expect(scanDoc.failureMessage).not.toContain(frag);
        }
      }

      // Sweep non-line-break, non-CSI C0/C1 controls (0x00..0x1f and 0x7f..0x9f excluding \n, \r, \x85, \x9b CSI)
      for (let code = 0x00; code <= 0x9f; code += 1) {
        if (code > 0x1f && code < 0x7f) {
          continue;
        }
        if (code === 0x0a || code === 0x0d || code === 0x85 || code === 0x9b) {
          continue;
        }
        const ch = String.fromCharCode(code);
        for (const raw of [
          `Authorization: Bearer${ch}secret1`,
          `Authorization: Digest${ch}username="Mufasa", response="6629fae"`,
        ]) {
          const r = redactGitHubSecrets(raw);
          const ex = sanitizeEvidenceExcerpt(raw, MAX_EVIDENCE_EXCERPT_LENGTH);
          const err = formatSafeError(new Error(raw));
          for (const out of [r, ex, err]) {
            expect(out).not.toContain('secret1');
            expect(out).not.toContain('Mufasa');
            expect(out).not.toContain('6629fae');
            expect(containsSensitiveSecretPattern(out)).toBe(false);
          }
        }
      }

      // FIND-REAUDIT7-002 & 003: RFC 7616 username*=, escaped semicolons (bs=0..12), and trailing unknown Digest params
      for (let n = 0; n <= 12; n += 1) {
        const bs = '\\'.repeat(n);
        const raw = `{"msg": "Authorization: Bearer ${bs}"a;b${bs}"", "ok": true}`;
        expect(containsSensitiveSecretPattern(raw)).toBe(true);
        let cur = raw;
        for (let pass = 0; pass < 5; pass += 1) {
          cur = redactGitHubSecrets(cur);
          expect(cur).toBe('{"msg": "Authorization: Bearer [REDACTED]", "ok": true}');
          expect(containsSensitiveSecretPattern(cur)).toBe(false);
        }
      }

      const reaudit7Cases: Array<{
        raw: string;
        expected: string;
        leakedFragments: string[];
        preservedFragments?: string[];
      }> = [
        {
          raw: 'Authorization: Digest username*=UTF-8\'\'Mufasa, response="6629fae"',
          expected: 'Authorization: Digest [REDACTED]',
          leakedFragments: ['Mufasa', '6629fae', 'UTF-8'],
        },
        {
          raw: 'Authorization: Digest realm="app"; custom*=UTF-8\'en\'Alice%20Smith, response = "6629fae"; X-Api-Key: 12345',
          expected: 'Authorization: Digest [REDACTED]; X-Api-Key: [REDACTED]',
          leakedFragments: ['Alice', '6629fae', '12345'],
          preservedFragments: ['X-Api-Key: [REDACTED]'],
        },
        {
          raw: '{"msg": "Authorization: Bearer \\"a\\\\\\";b\\"", "ok": true}',
          expected: '{"msg": "Authorization: Bearer [REDACTED]", "ok": true}',
          leakedFragments: ['a\\\\\\";b', ';b"'],
          preservedFragments: ['"ok": true'],
        },
        {
          raw: 'Authorization: Digest username="Mufasa"; proof="secret999"',
          expected: 'Authorization: Digest [REDACTED]',
          leakedFragments: ['Mufasa', 'secret999', 'proof'],
        },
        {
          raw: 'Authorization: Digest username="Mufasa"; proof="secret999"; safe trailing prose',
          expected: 'Authorization: Digest [REDACTED]; safe trailing prose',
          leakedFragments: ['Mufasa', 'secret999'],
          preservedFragments: ['safe trailing prose'],
        },
        {
          raw: 'Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=abcdef1234567890; safe=ok',
          expected: 'Authorization: AWS4-HMAC-SHA256 [REDACTED]; safe=ok',
          leakedFragments: ['AKIAIOSFODNN7EXAMPLE', 'x-amz-date', 'abcdef1234567890'],
          preservedFragments: ['safe=ok'],
        },
      ];

      for (const { raw, expected, leakedFragments, preservedFragments } of reaudit7Cases) {
        expect(containsSensitiveSecretPattern(raw)).toBe(true);
        let cur = raw;
        for (let pass = 0; pass < 5; pass += 1) {
          cur = redactGitHubSecrets(cur);
          expect(cur).toBe(expected);
          expect(containsSensitiveSecretPattern(cur)).toBe(false);
        }
        const ex = sanitizeEvidenceExcerpt(raw, MAX_EVIDENCE_EXCERPT_LENGTH);
        expect(ex).toBe(expected);
        expect(containsSensitiveSecretPattern(ex)).toBe(false);
        const err = formatSafeError(new Error(raw));
        expect(containsSensitiveSecretPattern(err)).toBe(false);
        for (const frag of leakedFragments) {
          expect(cur).not.toContain(frag);
          expect(ex).not.toContain(frag);
          expect(err).not.toContain(frag);
        }
        for (const safePart of preservedFragments ?? []) {
          expect(cur).toContain(safePart);
          expect(ex).toContain(safePart);
        }
      }
    });

    it('remediates FIND-REAUDIT8-001 through FIND-REAUDIT8-005: ANSI/CSI/OSC boundaries, escaped quotes, odd backslash-run Digest, unknown directives/AWS4 semicolons, and JSON-escaped Bearer idempotency', () => {
      interface Reaudit8Case {
        raw: string;
        expected: string;
        leakedFragments: string[];
        preservedFragments?: string[];
      }

      const reaudit8Cases: Reaudit8Case[] = [
        // FIND-REAUDIT8-001: ANSI, CSI (0x9B), OSC (0x9D), and invisible/bidi Unicode boundaries + embedded inside secrets
        {
          raw: 'Authorization: Digest\x9busername="Mufasa", response="6629fae"',
          expected: 'Authorization: Digest [REDACTED]',
          leakedFragments: ['Mufasa', '6629fae'],
        },
        {
          raw: 'Authorization: Digest\x1b[31musername="Mufasa", response="6629fae"',
          expected: 'Authorization: Digest [REDACTED]',
          leakedFragments: ['Mufasa', '6629fae'],
        },
        {
          raw: 'Authorization: Digest\x9d0;title\x9cusername="Mufasa", response="6629fae"',
          expected: 'Authorization: Digest [REDACTED]',
          leakedFragments: ['Mufasa', '6629fae'],
        },
        {
          raw: 'Authorization: Digest\u200busername="Mufasa", response="6629fae"',
          expected: 'Authorization: Digest [REDACTED]',
          leakedFragments: ['Mufasa', '6629fae'],
        },
        {
          raw: 'Bearer\x1b[31msecret_tok123',
          expected: 'Bearer [REDACTED]',
          leakedFragments: ['secret_tok123'],
        },
        {
          raw: 'Bearer\u200bsecret_tok123',
          expected: 'Bearer [REDACTED]',
          leakedFragments: ['secret_tok123'],
        },
        {
          raw: 'Bearer\x1b[31msec\u200bret_tok123',
          expected: 'Bearer [REDACTED]',
          leakedFragments: ['secret_tok123', 'ret_tok123'],
        },
        {
          raw: '{"token"\x9b:"ghp_1234567890abcdef"}',
          expected: '{"token" :"[REDACTED_GITHUB_TOKEN]"}',
          leakedFragments: ['ghp_1234567890abcdef'],
        },
        {
          raw: 'ghp_\x1b[31m123456\u202e7890abcdef',
          expected: '[REDACTED_GITHUB_TOKEN]',
          leakedFragments: ['ghp_', '123456', '7890abcdef'],
        },
        // FIND-REAUDIT8-002: Backslash-escaped quoted credentials
        {
          raw: 'password=\\"hunter2\\"',
          expected: 'password=\\"[REDACTED_SECRET]\\"',
          leakedFragments: ['hunter2'],
        },
        {
          raw: 'secret=\\"mysecret123\\"',
          expected: 'secret=\\"[REDACTED_SECRET]\\"',
          leakedFragments: ['mysecret123'],
        },
        {
          raw: 'token=\\"tok_secret_123\\"',
          expected: 'token=\\"[REDACTED_SECRET]\\"',
          leakedFragments: ['tok_secret_123'],
        },
        {
          raw: 'X-Api-Key: \\"apikey_secret_123\\"',
          expected: 'X-Api-Key: \\"[REDACTED]\\"',
          leakedFragments: ['apikey_secret_123'],
        },
        {
          raw: 'Authorization: \\"secret_123456\\"',
          expected: 'Authorization: \\"[REDACTED_SECRET]\\"',
          leakedFragments: ['secret_123456'],
        },
        // FIND-REAUDIT8-003: Odd backslash-run Digest parsing
        {
          raw: 'Authorization: Digest username=\\"a\\\\\\", response=\\"6629fae\\"',
          expected: 'Authorization: Digest [REDACTED]',
          leakedFragments: ['6629fae'],
        },
        // FIND-REAUDIT8-004: Unknown directives, malformed parameters, and AWS4 semicolons
        {
          raw: 'Authorization: Digest username="Mufasa"; customflag; response="6629fae"',
          expected: 'Authorization: Digest [REDACTED]',
          leakedFragments: ['Mufasa', '6629fae'],
        },
        {
          raw: 'Authorization: Digest username="Mufasa"; customflag; Signature="abcdef1234567890"',
          expected: 'Authorization: Digest [REDACTED]',
          leakedFragments: ['Mufasa', 'abcdef1234567890'],
        },
        {
          raw: 'Authorization: Digest username="Mufasa", customflag, response="6629fae"',
          expected: 'Authorization: Digest [REDACTED]',
          leakedFragments: ['Mufasa', '6629fae'],
        },
        {
          raw: 'Authorization: Digest username**=abc, response="6629fae"',
          expected: 'Authorization: Digest [REDACTED]',
          leakedFragments: ['6629fae'],
        },
        {
          raw: 'Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20260101/us-east-1/s3/aws4_request; SignedHeaders=host;x-amz-date; Signature=abcdef1234567890',
          expected: 'Authorization: AWS4-HMAC-SHA256 [REDACTED]',
          leakedFragments: ['AKIAIOSFODNN7EXAMPLE', 'x-amz-date', 'abcdef1234567890'],
        },
        {
          raw: 'Authorization: Digest username="Mufasa"; customflag; response="6629fae"; trailing prose',
          expected: 'Authorization: Digest [REDACTED]; trailing prose',
          leakedFragments: ['Mufasa', '6629fae'],
          preservedFragments: ['trailing prose'],
        },
        {
          raw: 'Authorization: Digest username="Mufasa"; customflag; response="6629fae"; X-Api-Key: secret_key_99',
          expected: 'Authorization: Digest [REDACTED]; X-Api-Key: [REDACTED]',
          leakedFragments: ['Mufasa', '6629fae', 'secret_key_99'],
          preservedFragments: ['X-Api-Key: [REDACTED]'],
        },
        // FIND-REAUDIT8-005: JSON-escaped Bearer idempotency
        {
          raw: '{"h":"Authorization: \\\\\\"Bearer secret_123456\\\\\\""}',
          expected: '{"h":"Authorization: \\\\\\"Bearer [REDACTED]\\\\\\""}',
          leakedFragments: ['secret_123456'],
          preservedFragments: ['"h":"Authorization:'],
        },
        {
          raw: '{"h":"Authorization: \\"Bearer secret_123456\\""}',
          expected: '{"h":"Authorization: \\"Bearer [REDACTED]\\""}',
          leakedFragments: ['secret_123456'],
          preservedFragments: ['"h":"Authorization:'],
        },
        // Combined multi-finding case
        {
          raw: '{"auth":"Authorization: Digest\x1b[31musername=\\"a\\\\\\", customflag, response=\\"6629fae\\"","b":"Authorization: \\\\\\"Bearer tok_comb_99\\\\\\""}',
          expected:
            '{"auth":"Authorization: Digest [REDACTED]","b":"Authorization: \\\\\\"Bearer [REDACTED]\\\\\\""}',
          leakedFragments: ['6629fae', 'tok_comb_99'],
        },
      ];

      for (const { raw, expected, leakedFragments, preservedFragments } of reaudit8Cases) {
        expect(containsSensitiveSecretPattern(raw)).toBe(true);
        expect(containsPlaintextSecretPattern(raw)).toBe(true);

        let cur = raw;
        for (let pass = 0; pass < 5; pass += 1) {
          cur = redactGitHubSecrets(cur);
          expect(cur).toBe(expected);
          expect(containsSensitiveSecretPattern(cur)).toBe(false);
          expect(containsPlaintextSecretPattern(cur)).toBe(false);
        }

        const excerpt = sanitizeEvidenceExcerpt(raw, MAX_EVIDENCE_EXCERPT_LENGTH);
        expect(excerpt).toBe(expected);
        expect(containsSensitiveSecretPattern(excerpt)).toBe(false);
        expect(containsPlaintextSecretPattern(excerpt)).toBe(false);

        const safeErr = formatSafeError(new Error(raw));
        expect(containsSensitiveSecretPattern(safeErr)).toBe(false);
        expect(containsPlaintextSecretPattern(safeErr)).toBe(false);

        const lifecycleErr = new ScanLifecycleError(
          formatSafeError(new Error(raw)),
          'INVALID_FINDING_INPUT'
        );
        expect(containsSensitiveSecretPattern(lifecycleErr.message)).toBe(false);

        const digest = createHash('sha256').update(excerpt, 'utf8').digest('hex');
        const vfDoc = new VulnerabilityFindingModel(
          makeValidFindingDoc({ evidence: { redactedExcerpt: excerpt, digestSha256: digest } })
        );
        const occDoc = new ScanFindingOccurrenceModel(
          makeValidOccurrenceDoc({ evidence: { redactedExcerpt: excerpt, digestSha256: digest } })
        );
        expect(vfDoc.validateSync()).toBeUndefined();
        expect(occDoc.validateSync()).toBeUndefined();
        expect(vfDoc.evidence?.redactedExcerpt).toBe(occDoc.evidence?.redactedExcerpt);
        expect(vfDoc.evidence?.digestSha256).toBe(occDoc.evidence?.digestSha256);

        for (const frag of leakedFragments) {
          expect(cur).not.toContain(frag);
          expect(excerpt).not.toContain(frag);
          expect(safeErr).not.toContain(frag);
        }
        for (const safePart of preservedFragments ?? []) {
          expect(cur).toContain(safePart);
          expect(excerpt).toContain(safePart);
        }
      }

      // FIND-REAUDIT8-003: Sweep odd openBs (1..21) and even openBs (2..6) with `,` and `;`
      for (const sep of [',', ';']) {
        for (let openBs = 1; openBs <= 21; openBs += 2) {
          const openDelim = '\\'.repeat(openBs) + '"';
          const closeWithLiteralBs = '\\'.repeat(openBs + 2) + '"';
          const input = `Authorization: Digest username=${openDelim}a${closeWithLiteralBs}${sep} response=${openDelim}6629fae${openDelim}`;
          expect(containsSensitiveSecretPattern(input)).toBe(true);
          const redacted = redactGitHubSecrets(input);
          expect(redacted).toBe('Authorization: Digest [REDACTED]');
          expect(redacted).not.toContain('6629fae');
          expect(containsSensitiveSecretPattern(redacted)).toBe(false);
          expect(redactGitHubSecrets(redacted)).toBe(redacted);
        }
        for (let evenBs = 2; evenBs <= 6; evenBs += 2) {
          const openDelim = '\\'.repeat(evenBs) + '"';
          const input = `Authorization: Digest username=${openDelim}a${openDelim}${sep} response=${openDelim}6629fae${openDelim}`;
          expect(containsSensitiveSecretPattern(input)).toBe(true);
          const redacted = redactGitHubSecrets(input);
          expect(redacted).toBe('Authorization: Digest [REDACTED]');
          expect(redacted).not.toContain('6629fae');
          expect(containsSensitiveSecretPattern(redacted)).toBe(false);
        }
      }

      // FIND-REAUDIT8-002: Safe short values in escaped quotes must not trigger false positives
      for (const safeInput of ['password=\\"ok\\"', 'token=\\"ab\\"', 'secret=\\"null\\"']) {
        expect(containsSensitiveSecretPattern(safeInput)).toBe(false);
        expect(redactGitHubSecrets(safeInput)).toBe(safeInput);
      }
    });

    it('remediates FIND-REAUDIT9-001 through FIND-REAUDIT9-006: boundary fusion, colon/0-param CSI, Unicode format/invisible chars, structured odd backslash runs, malformed Digest quotes, and AWS4 Signature continuation', () => {
      interface Reaudit9Case {
        raw: string;
        expected: string;
        leakedFragments: string[];
        preservedFragments?: string[];
      }

      const reaudit9Cases: Reaudit9Case[] = [
        // FIND-REAUDIT9-001: Boundary-fusion bypasses
        {
          raw: 'val\x1b[31mghp_1234567890abcdef',
          expected: 'val [REDACTED_GITHUB_TOKEN]',
          leakedFragments: ['ghp_1234567890abcdef', '1234567890abcdef'],
          preservedFragments: ['val '],
        },
        {
          raw: 'hdr\x1b[31mBearer secret_tok123',
          expected: 'hdr Bearer [REDACTED]',
          leakedFragments: ['secret_tok123'],
          preservedFragments: ['hdr Bearer [REDACTED]'],
        },
        {
          raw: 'log\u200bpostgres://admin:s3cr3t@db.internal:5432/prod',
          expected: 'log postgres://[REDACTED_CREDENTIALS]@db.internal:5432/prod',
          leakedFragments: ['admin', 's3cr3t'],
          preservedFragments: ['db.internal:5432/prod'],
        },
        {
          raw: 'conn\x1b[31mAccountKey=supersecretkey123',
          expected: 'conn AccountKey=[REDACTED_SECRET]',
          leakedFragments: ['supersecretkey123'],
          preservedFragments: ['conn AccountKey=[REDACTED_SECRET]'],
        },
        // FIND-REAUDIT9-002: Colon-delimited SGR and 0-param ESC [
        {
          raw: 'ghp_\x1b[38:2:255:0:0m1234567890abcdef',
          expected: '[REDACTED_GITHUB_TOKEN]',
          leakedFragments: ['1234567890abcdef'],
        },
        {
          raw: 'ghp_\x9b38:2:255:0:0m1234567890abcdef',
          expected: '[REDACTED_GITHUB_TOKEN]',
          leakedFragments: ['1234567890abcdef'],
        },
        {
          raw: '{"\x1b[password":"hunter2"}',
          expected: '{"password":"[REDACTED_SECRET]"}',
          leakedFragments: ['hunter2'],
        },
        {
          raw: '{"t":"\x1b[ghp_1234567890abcdef"}',
          expected: '{"t":"[REDACTED_GITHUB_TOKEN]"}',
          leakedFragments: ['ghp_1234567890abcdef', '1234567890abcdef'],
        },
        {
          raw: 'Author\x1b[31mization: Digest username="Mufasa", response="6629fae"',
          expected: 'Authorization: Digest [REDACTED]',
          leakedFragments: ['Mufasa', '6629fae'],
        },
        {
          raw: 'pass\x1b[31mword=hunter2',
          expected: 'password=[REDACTED_SECRET]',
          leakedFragments: ['hunter2'],
        },
        // FIND-REAUDIT9-003: Variation selectors, MVS, Hangul fillers, Unicode Tags, NBSP
        {
          raw: 'ghp_\ufe0f1234567890abcdef',
          expected: '[REDACTED_GITHUB_TOKEN]',
          leakedFragments: ['1234567890abcdef'],
        },
        {
          raw: 'Bearer\u180esecret_tok123',
          expected: 'Bearer [REDACTED]',
          leakedFragments: ['secret_tok123'],
        },
        {
          raw: 'ghp_\u{E0001}1234567890abcdef',
          expected: '[REDACTED_GITHUB_TOKEN]',
          leakedFragments: ['1234567890abcdef'],
        },
        {
          raw: 'ghp_\u31641234567890abcdef',
          expected: '[REDACTED_GITHUB_TOKEN]',
          leakedFragments: ['1234567890abcdef'],
        },
        {
          raw: 'ghp_\u00a01234567890abcdef',
          expected: '[REDACTED_GITHUB_TOKEN]',
          leakedFragments: ['1234567890abcdef'],
        },
        // FIND-REAUDIT9-004: Odd backslash runs in structured assignments and API-key headers
        {
          raw: 'password=\\"abcd\\\\\\", token=\\"secret123\\"',
          expected: 'password=\\"[REDACTED_SECRET]\\", token=\\"[REDACTED_SECRET]\\"',
          leakedFragments: ['abcd', 'secret123'],
        },
        {
          raw: 'X-Api-Key: \\"abcd\\\\\\", X-Auth-Token: \\"secret123\\"',
          expected: 'X-Api-Key: \\"[REDACTED]\\", X-Auth-Token: \\"[REDACTED]\\"',
          leakedFragments: ['abcd', 'secret123'],
        },
        {
          raw: '{"password":\\"abcd\\\\\\", "token":"secret123"}',
          expected: '{"password":\\"[REDACTED_SECRET]\\", "token":"[REDACTED_SECRET]"}',
          leakedFragments: ['abcd', 'secret123'],
        },
        // FIND-REAUDIT9-005: Unclosed / stray quotes in Digest parameters
        {
          raw: 'Authorization: Digest username="unclosed, response="6629fae"',
          expected: 'Authorization: Digest [REDACTED]',
          leakedFragments: ['6629fae'],
        },
        {
          raw: 'Authorization: Digest username=\\"unclosed, response=\\"6629fae\\"',
          expected: 'Authorization: Digest [REDACTED]',
          leakedFragments: ['6629fae'],
        },
        {
          raw: 'Authorization: Digest realm="foo", username=abc"def, response="6629fae"',
          expected: 'Authorization: Digest [REDACTED]',
          leakedFragments: ['6629fae'],
        },
        // FIND-REAUDIT9-006: AWS4 Signature continuation past unknown header-like token
        {
          raw: 'Authorization: AWS4-HMAC-SHA256 Credential=AKIA123/aws4_request, Signature=sig1; safe=ok; X-Custom: foo; Signature=sig2',
          expected:
            'Authorization: AWS4-HMAC-SHA256 [REDACTED]; X-Custom: foo; Signature=[REDACTED_SECRET]',
          leakedFragments: ['AKIA123', 'sig1', 'sig2'],
          preservedFragments: ['X-Custom: foo;'],
        },
        // Combined multi-finding case
        {
          raw: 'log\u200bpostgres://admin:s3cr3t@db.internal:5432/prod; ghp_\x1b[38:2:255:0:0m\u{E0001}1234567890abcdef; password=\\"abcd\\\\\\", token=\\"secret123\\"',
          expected:
            'log postgres://[REDACTED_CREDENTIALS]@db.internal:5432/prod; [REDACTED_GITHUB_TOKEN]; password=\\"[REDACTED_SECRET]\\", token=\\"[REDACTED_SECRET]\\"',
          leakedFragments: ['admin', 's3cr3t', '1234567890abcdef', 'abcd', 'secret123'],
        },
      ];

      for (const { raw, expected, leakedFragments, preservedFragments } of reaudit9Cases) {
        expect(containsSensitiveSecretPattern(raw)).toBe(true);
        expect(containsPlaintextSecretPattern(raw)).toBe(true);

        let cur = raw;
        for (let pass = 0; pass < 5; pass += 1) {
          cur = redactGitHubSecrets(cur);
          expect(cur).toBe(expected);
          expect(containsSensitiveSecretPattern(cur)).toBe(false);
          expect(containsPlaintextSecretPattern(cur)).toBe(false);
        }

        const excerpt = sanitizeEvidenceExcerpt(raw, MAX_EVIDENCE_EXCERPT_LENGTH);
        expect(excerpt).toBe(expected);
        expect(containsSensitiveSecretPattern(excerpt)).toBe(false);
        expect(containsPlaintextSecretPattern(excerpt)).toBe(false);

        const safeErr = formatSafeError(new Error(raw));
        expect(containsSensitiveSecretPattern(safeErr)).toBe(false);
        expect(containsPlaintextSecretPattern(safeErr)).toBe(false);

        const lifecycleErr = new ScanLifecycleError(
          formatSafeError(new Error(raw)),
          'INVALID_FINDING_INPUT'
        );
        expect(containsSensitiveSecretPattern(lifecycleErr.message)).toBe(false);

        const digest = createHash('sha256').update(excerpt, 'utf8').digest('hex');
        const vfDoc = new VulnerabilityFindingModel(
          makeValidFindingDoc({ evidence: { redactedExcerpt: excerpt, digestSha256: digest } })
        );
        const occDoc = new ScanFindingOccurrenceModel(
          makeValidOccurrenceDoc({ evidence: { redactedExcerpt: excerpt, digestSha256: digest } })
        );
        expect(vfDoc.validateSync()).toBeUndefined();
        expect(occDoc.validateSync()).toBeUndefined();

        for (const frag of leakedFragments) {
          expect(cur).not.toContain(frag);
          expect(excerpt).not.toContain(frag);
          expect(safeErr).not.toContain(frag);
        }
        for (const safePart of preservedFragments ?? []) {
          expect(cur).toContain(safePart);
          expect(excerpt).toContain(safePart);
        }
      }

      // FIND-REAUDIT9-004: Sweep odd/even backslash runs (1..31) on structured assignments & API-key headers
      for (const sep of [',', ';']) {
        for (let bs = 1; bs <= 31; bs += 1) {
          const open = '\\'.repeat(bs) + '"';
          const closeWithLit = bs % 2 === 1 ? '\\'.repeat(bs + 2) + '"' : open;
          const kv = `password=${open}abcd${closeWithLit}${sep} token=${open}secret123${open}`;
          const kvRedacted = redactGitHubSecrets(kv);
          expect(kvRedacted).toBe(
            `password=${open}[REDACTED_SECRET]${open}${sep} token=${open}[REDACTED_SECRET]${open}`
          );
          expect(kvRedacted).not.toContain('secret123');
          expect(containsSensitiveSecretPattern(kvRedacted)).toBe(false);
          expect(redactGitHubSecrets(kvRedacted)).toBe(kvRedacted);
        }
      }

      // FIND-REAUDIT9-006: Ordinary prose with short non-auth `signature=ok` must not over-redact
      const safeProse = 'Please confirm signature=ok before merging';
      expect(containsSensitiveSecretPattern(safeProse)).toBe(false);
      expect(redactGitHubSecrets(safeProse)).toBe(safeProse);
    });

    it('hardens allowlist-free boundary preservation and multi-line obs-fold header continuations (Task 1.7.3.7.6.4.21)', () => {
      interface HardeningCase {
        raw: string;
        expected: string;
        leakedFragments: string[];
        preservedFragments?: string[];
      }

      const hardeningCases: HardeningCase[] = [
        // 1. Unknown custom non-hyphenated labels + ANSI / C0 / C1 / Cf / variation selectors / Tags
        {
          raw: 'customlabel\x1b[31mghp_1234567890abcdef',
          expected: 'customlabel [REDACTED_GITHUB_TOKEN]',
          leakedFragments: ['ghp_1234567890abcdef', '1234567890abcdef'],
          preservedFragments: ['customlabel'],
        },
        {
          raw: 'mytag\u200bBearer secret_tok123',
          expected: 'mytag Bearer [REDACTED]',
          leakedFragments: ['secret_tok123'],
          preservedFragments: ['mytag'],
        },
        {
          raw: 'mytag\u{E0001}postgres://admin:s3cr3t@db.internal:5432/prod',
          expected: 'mytag postgres://[REDACTED_CREDENTIALS]@db.internal:5432/prod',
          leakedFragments: ['admin', 's3cr3t'],
          preservedFragments: ['mytag', 'db.internal:5432/prod'],
        },
        {
          raw: 'customprefix\x1b[31mX-Api-Key: apikey_secret_123',
          expected: 'customprefix X-Api-Key: [REDACTED]',
          leakedFragments: ['apikey_secret_123'],
          preservedFragments: ['customprefix'],
        },
        {
          raw: 'customprefix\ufe0fAccountKey=supersecretkey123',
          expected: 'customprefix AccountKey=[REDACTED_SECRET]',
          leakedFragments: ['supersecretkey123'],
          preservedFragments: ['customprefix'],
        },
        {
          raw: 'customlabel\x1b[31mAccountKey=supersecret123; ghp_\x1b[38:2:255:0:0m\u{E0001}1234567890abcdef',
          expected: 'customlabel AccountKey=[REDACTED_SECRET]; [REDACTED_GITHUB_TOKEN]',
          leakedFragments: ['supersecret123', '1234567890abcdef'],
          preservedFragments: ['customlabel'],
        },
        // 2. Multi-line CRLF + spaces/tabs (obs-fold) header continuations
        {
          raw: 'Authorization:\r\n Bearer secret_tok123',
          expected: 'Authorization: Bearer [REDACTED]',
          leakedFragments: ['secret_tok123'],
        },
        {
          raw: 'Authorization: Bearer\r\n\tsecret_tok123',
          expected: 'Authorization: Bearer [REDACTED]',
          leakedFragments: ['secret_tok123'],
        },
        {
          raw: 'Authorization:\r\n secret_123456',
          expected: 'Authorization: [REDACTED]',
          leakedFragments: ['secret_123456'],
        },
        {
          raw: 'Authorization: Digest username="Mufasa",\r\n realm="testrealm@host.com",\r\n\tresponse="6629fae"\r\nHost: example.com',
          expected: 'Authorization: Digest [REDACTED]\nHost: example.com',
          leakedFragments: ['Mufasa', 'testrealm@host.com', '6629fae'],
          preservedFragments: ['Host: example.com'],
        },
        {
          raw: 'Authorization: AWS4-HMAC-SHA256\r\n Credential=AKIAIOSFODNN7EXAMPLE/20260101/us-east-1/s3/aws4_request,\r\n SignedHeaders=host;x-amz-date,\r\n Signature=abcdef1234567890\r\nOrdinary prose remains intact.',
          expected: 'Authorization: AWS4-HMAC-SHA256 [REDACTED]\nOrdinary prose remains intact.',
          leakedFragments: ['AKIAIOSFODNN7EXAMPLE', 'x-amz-date', 'abcdef1234567890'],
          preservedFragments: ['Ordinary prose remains intact.'],
        },
        {
          raw: 'Proxy-Authorization: Basic\r\n dXNlcjpwYXNz',
          expected: 'Proxy-Authorization: Basic [REDACTED]',
          leakedFragments: ['dXNlcjpwYXNz'],
        },
        {
          raw: 'X-Api-Key:\r\n apikey_secret_123\r\nHost: api.example.com',
          expected: 'X-Api-Key: [REDACTED]\nHost: api.example.com',
          leakedFragments: ['apikey_secret_123'],
          preservedFragments: ['Host: api.example.com'],
        },
        {
          raw: 'Authorization: Digest\r\n  malformed_garbage\r\n  more_secret_data\r\nHost: safe.example.com',
          expected: 'Authorization: Digest [REDACTED]\nHost: safe.example.com',
          leakedFragments: ['malformed_garbage', 'more_secret_data'],
          preservedFragments: ['Host: safe.example.com'],
        },
      ];

      for (const { raw, expected, leakedFragments, preservedFragments } of hardeningCases) {
        expect(containsSensitiveSecretPattern(raw)).toBe(true);
        expect(containsPlaintextSecretPattern(raw)).toBe(true);

        let cur = raw;
        for (let pass = 0; pass < 5; pass += 1) {
          cur = redactGitHubSecrets(cur);
          expect(cur).toBe(expected);
          expect(containsSensitiveSecretPattern(cur)).toBe(false);
          expect(containsPlaintextSecretPattern(cur)).toBe(false);
        }

        const excerpt = sanitizeEvidenceExcerpt(raw, MAX_EVIDENCE_EXCERPT_LENGTH);
        expect(excerpt).toBe(expected);
        expect(containsSensitiveSecretPattern(excerpt)).toBe(false);
        expect(containsPlaintextSecretPattern(excerpt)).toBe(false);

        const safeErr = formatSafeError(new Error(raw));
        expect(containsSensitiveSecretPattern(safeErr)).toBe(false);
        expect(containsPlaintextSecretPattern(safeErr)).toBe(false);

        const lifecycleErr = new ScanLifecycleError(
          formatSafeError(new Error(raw)),
          'INVALID_FINDING_INPUT'
        );
        expect(containsSensitiveSecretPattern(lifecycleErr.message)).toBe(false);

        const digest = createHash('sha256').update(excerpt, 'utf8').digest('hex');
        const vfDoc = new VulnerabilityFindingModel(
          makeValidFindingDoc({ evidence: { redactedExcerpt: excerpt, digestSha256: digest } })
        );
        const occDoc = new ScanFindingOccurrenceModel(
          makeValidOccurrenceDoc({ evidence: { redactedExcerpt: excerpt, digestSha256: digest } })
        );
        expect(vfDoc.validateSync()).toBeUndefined();
        expect(occDoc.validateSync()).toBeUndefined();

        for (const frag of leakedFragments) {
          expect(cur).not.toContain(frag);
          expect(excerpt).not.toContain(frag);
          expect(safeErr).not.toContain(frag);
        }
        for (const safePart of preservedFragments ?? []) {
          expect(cur).toContain(safePart);
          expect(excerpt).toContain(safePart);
        }
      }

      // Extra-secrets boundary preservation with unknown custom label
      const customSecret = 'super_custom_extra_secret';
      const customSecretInput = `customlabel\x1b[31m${customSecret}`;
      const customRedacted = redactGitHubSecrets(customSecretInput, [customSecret]);
      expect(customRedacted).toBe('customlabel [REDACTED_SECRET]');
      expect(customRedacted).not.toContain(customSecret);

      // Ordinary international text & unrelated headers remain intact
      const intl = 'café 日本語 🔒\nHost: example.com\nUser-Agent: vibeshield-test';
      expect(containsSensitiveSecretPattern(intl)).toBe(false);
      expect(redactGitHubSecrets(intl)).toBe(intl);
      expect(sanitizeEvidenceExcerpt(intl, MAX_EVIDENCE_EXCERPT_LENGTH)).toBe(intl);
    });

    it('remediates FIND-AUDIT10-001..004: mixed boundary/interior obfuscation, raw-first sink sanitization, obs-fold/JSON CRLF continuations, and multi-secret span preservation (Task 1.7.3.7.6.4.23)', () => {
      const auditCases: Array<{
        name: string;
        raw: string;
        expected: string;
        leakedFragments: string[];
        preservedFragments?: string[];
        extraSecrets?: string[];
      }> = [
        // FIND-AUDIT10-001: Mixed boundary + interior ANSI/C0/C1/Unicode obfuscation
        {
          name: 'AUDIT10-001: C1 CSI boundary + truecolor SGR interior in AccountKey',
          raw: 'lbl\x9b31mAcco\x1b[38:2:1:2:3muntKey=fuzzAzureSecret1234',
          expected: 'lblAcco untKey=[REDACTED_SECRET]',
          leakedFragments: ['fuzzAzureSecret1234'],
        },
        {
          name: 'AUDIT10-001: CSI boundary + bidi interior in AccountKey',
          raw: 'lbl\x1b[31mAccountK\u202eey=fuzzAzureSecret1234',
          expected: 'lblAccountK ey=[REDACTED_SECRET]',
          leakedFragments: ['fuzzAzureSecret1234'],
        },
        {
          name: 'AUDIT10-001: CSI boundary + tag-plane interior in password',
          raw: 'lbl\x1b[31mpassw\u{E0001}ord="fuzzPass99"',
          expected: 'lblpassw ord="[REDACTED_SECRET]"',
          leakedFragments: ['fuzzPass99'],
        },
        {
          name: 'AUDIT10-001: variation-selector boundary + truecolor interior in Bearer',
          raw: 'lbl\ufe0fBearer sec\x1b[38:2:1:2:3mret_fuzz_123',
          expected: 'lbl Bearer [REDACTED]',
          leakedFragments: ['secret_fuzz_123', 'ret_fuzz_123'],
        },
        {
          name: 'AUDIT10-001: BEL C0 interior split with variation-selector boundary',
          raw: 'lbl\ufe0fAcco\u0007untKey=fuzzAzureSecret1234',
          expected: 'lblAcco untKey=[REDACTED_SECRET]',
          leakedFragments: ['fuzzAzureSecret1234'],
        },
        {
          name: 'AUDIT10-001: multi-split Bearer with boundary and interior ANSI',
          raw: 'lbl\x1b[31mBea\x1b[31mrer\x1b[31msec\x1b[31mret_tok123',
          expected: 'lblBearer [REDACTED]',
          leakedFragments: ['secret_tok123'],
        },
        // FIND-AUDIT10-003: Folded headers & JSON-escaped continuations
        {
          name: 'AUDIT10-003: X-Api-Key space before CRLF obs-fold',
          raw: 'X-Api-Key: \r\n  apikey_secret_123',
          expected: 'X-Api-Key: [REDACTED]',
          leakedFragments: ['apikey_secret_123'],
        },
        {
          name: 'AUDIT10-003: Bearer space before CRLF+tab obs-fold',
          raw: 'Bearer \r\n\tsecret_tok123',
          expected: 'Bearer [REDACTED]',
          leakedFragments: ['secret_tok123'],
        },
        {
          name: 'AUDIT10-003: X-Api-Key obs-fold with JSON-escaped quotes',
          raw: 'X-Api-Key:\r\n  \\"apikey_secret_123\\"',
          expected: 'X-Api-Key: \\"[REDACTED]\\"',
          leakedFragments: ['apikey_secret_123'],
        },
        {
          name: 'AUDIT10-003: Authorization with whitespace-only folded line before secret',
          raw: 'Authorization:\r\n \r\n  secret_123456',
          expected: 'Authorization: [REDACTED]',
          leakedFragments: ['secret_123456'],
        },
        {
          name: 'AUDIT10-003: JSON-escaped CRLF in Digest header',
          raw: '{"h":"Authorization: Digest username=\\"Mufasa\\",\\r\\n response=\\"6629fae\\""}',
          expected: '{"h":"Authorization: Digest [REDACTED]"}',
          leakedFragments: ['Mufasa', '6629fae'],
          preservedFragments: ['{"h":"Authorization: Digest [REDACTED]"}'],
        },
        {
          name: 'AUDIT10-003: JSON-escaped CRLF in Bearer header',
          raw: '{"h":"Authorization: Bearer \\r\\n secret_tok123"}',
          expected: '{"h":"Authorization: Bearer [REDACTED]"}',
          leakedFragments: ['secret_tok123'],
          preservedFragments: ['{"h":"Authorization: Bearer [REDACTED]"}'],
        },
        // FIND-AUDIT10-004: Close multi-secret span preservation
        {
          name: 'AUDIT10-004: close secrets with ANSI and extraSecrets separated by 5 chars',
          raw: 'custom\x1b[31mmy_custom_extra_secret_99 and ghp_\x1b[31m1234567890abcdef',
          expected: 'custom [REDACTED_SECRET] and [REDACTED_GITHUB_TOKEN]',
          leakedFragments: ['my_custom_extra_secret_99', '1234567890abcdef'],
          preservedFragments: [' and '],
          extraSecrets: ['my_custom_extra_secret_99'],
        },
        {
          name: 'AUDIT10-004: adjacent secrets separated by 0, 1, 3, and 7 chars in JSON/text',
          raw: 'a\x1b[31mghp_\x1b[31m1111111111aaaaaa:b\x1b[31mghp_\x1b[31m2222222222bbbbbb, c\x1b[31mghp_\x1b[31m3333333333cccccc; ok=1',
          expected:
            'a [REDACTED_GITHUB_TOKEN]:b [REDACTED_GITHUB_TOKEN], c [REDACTED_GITHUB_TOKEN]; ok=1',
          leakedFragments: ['1111111111aaaaaa', '2222222222bbbbbb', '3333333333cccccc'],
          preservedFragments: [':b ', ', c ', '; ok=1'],
        },
      ];

      for (const tc of auditCases) {
        if (!tc.extraSecrets) {
          expect(containsSensitiveSecretPattern(tc.raw), tc.name).toBe(true);
        }

        let cur = tc.raw;
        for (let pass = 0; pass < 5; pass += 1) {
          cur = redactGitHubSecrets(cur, tc.extraSecrets ?? []);
          expect(cur, `${tc.name} pass=${pass}`).toBe(tc.expected);
          expect(containsSensitiveSecretPattern(cur), `${tc.name} det pass=${pass}`).toBe(false);
          expect(containsPlaintextSecretPattern(cur), `${tc.name} pt pass=${pass}`).toBe(false);
        }

        const excerpt = tc.extraSecrets
          ? redactAndBoundText(tc.raw, MAX_EVIDENCE_EXCERPT_LENGTH, tc.extraSecrets)
          : sanitizeEvidenceExcerpt(tc.raw, MAX_EVIDENCE_EXCERPT_LENGTH);
        expect(excerpt, `${tc.name} excerpt`).toBe(tc.expected);
        expect(containsSensitiveSecretPattern(excerpt)).toBe(false);
        expect(containsPlaintextSecretPattern(excerpt)).toBe(false);

        const singleLine = sanitizeSingleLineSafeText(tc.raw, 500, tc.extraSecrets ?? []);
        expect(containsSensitiveSecretPattern(singleLine)).toBe(false);
        expect(containsPlaintextSecretPattern(singleLine)).toBe(false);

        const safeErr = formatSafeError(new Error(tc.raw));
        const lifecycleErr = new ScanLifecycleError(tc.raw, 'INVALID_FINDING_INPUT');
        const digest = createHash('sha256').update(excerpt, 'utf8').digest('hex');
        const vfDoc = new VulnerabilityFindingModel(
          makeValidFindingDoc({ evidence: { redactedExcerpt: excerpt, digestSha256: digest } })
        );
        const occDoc = new ScanFindingOccurrenceModel(
          makeValidOccurrenceDoc({ evidence: { redactedExcerpt: excerpt, digestSha256: digest } })
        );
        expect(vfDoc.validateSync()).toBeUndefined();
        expect(occDoc.validateSync()).toBeUndefined();

        for (const frag of tc.leakedFragments) {
          expect(cur).not.toContain(frag);
          expect(excerpt).not.toContain(frag);
          expect(singleLine).not.toContain(frag);
          if (!tc.extraSecrets?.includes(frag)) {
            expect(safeErr).not.toContain(frag);
            expect(lifecycleErr.message).not.toContain(frag);
          }
        }
        for (const safePart of tc.preservedFragments ?? []) {
          expect(cur).toContain(safePart);
          expect(excerpt).toContain(safePart);
        }
      }

      // FIND-AUDIT10-002: Raw-first sanitization across all database models & ScanLifecycleError
      const sinkInputs = [
        {
          raw: 'customlabel\x1b[31mghp_1234567890abcdef',
          frag: '1234567890abcdef',
        },
        {
          raw: 'hdr\x1b[31mBearer secret_tok123',
          frag: 'secret_tok123',
        },
        {
          raw: 'conn\x1b[31mAccountKey=supersecretkey123',
          frag: 'supersecretkey123',
        },
      ];
      for (const { raw, frag } of sinkInputs) {
        const scanDoc = new ScanModel({
          organizationId: new mongoose.Types.ObjectId(),
          projectId: new mongoose.Types.ObjectId(),
          repositoryConnectionId: new mongoose.Types.ObjectId(),
          idempotencyKey: `idem-${Date.now()}`,
          requestedRef: 'main',
          triggerSource: 'MANUAL',
          failureMessage: raw,
          cancellation: { reason: raw },
        });
        expect(scanDoc.failureMessage).not.toContain(frag);
        expect(scanDoc.cancellation?.reason).not.toContain(frag);
        expect(containsPlaintextSecretPattern(scanDoc.failureMessage)).toBe(false);
        expect(containsPlaintextSecretPattern(scanDoc.cancellation?.reason)).toBe(false);

        const webhookDoc = new WebhookDeliveryModel({
          deliveryId: `del-${Date.now()}`,
          event: 'push',
          payloadSha256: 'a'.repeat(64),
          outcome: 'FAILED',
          errorMessage: raw,
          receivedAt: new Date(),
          expiresAt: new Date(Date.now() + 60_000),
        });
        expect(webhookDoc.errorMessage).not.toContain(frag);
        expect(containsPlaintextSecretPattern(webhookDoc.errorMessage)).toBe(false);

        const outboxDoc = new ScanDispatchOutboxModel({
          scanId: new mongoose.Types.ObjectId(),
          organizationId: new mongoose.Types.ObjectId(),
          projectId: new mongoose.Types.ObjectId(),
          state: 'PENDING',
          lastError: raw,
        });
        expect(outboxDoc.lastError).not.toContain(frag);
        expect(containsPlaintextSecretPattern(outboxDoc.lastError)).toBe(false);

        const lifecycleErr = new ScanLifecycleError(raw);
        expect(lifecycleErr.message).not.toContain(frag);
        expect(containsSensitiveSecretPattern(lifecycleErr.message)).toBe(false);
      }

      // Bounded deterministic property-based fuzz check over mixed boundary + interior obfuscations
      const obfTokens = [
        '\x1b[31m',
        '\x1b[38:2:1:2:3m',
        '\x9b31m',
        '\u200b',
        '\u202e',
        '\ufe0f',
        '\u{E0001}',
        '\u0007',
      ];
      const fuzzTemplates = [
        (b: string, i: string) => `lbl${b}Acco${i}untKey=fuzzAzureSecret1234`,
        (b: string, i: string) => `lbl${b}passw${i}ord="fuzzPass99"`,
        (b: string, i: string) => `lbl${b}Bea${i}rer secret_fuzz_123`,
        (b: string, i: string) => `lbl${b}ghp_${i}1234567890abcdef`,
        (b: string, i: string) => `lbl${b}post${i}gres://admin:s3cr3t@db.internal:5432/prod`,
      ];
      let seed = 0x12345678;
      const nextRand = () => {
        seed = (seed * 1664525 + 1013904223) >>> 0;
        return seed;
      };
      for (let iter = 0; iter < 120; iter += 1) {
        const b = obfTokens[nextRand() % obfTokens.length]!;
        const i = obfTokens[nextRand() % obfTokens.length]!;
        const tmpl = fuzzTemplates[nextRand() % fuzzTemplates.length]!;
        const raw = tmpl(b, i);
        expect(containsSensitiveSecretPattern(raw), `fuzz iter=${iter}`).toBe(true);
        const r1 = redactGitHubSecrets(raw);
        const r2 = redactGitHubSecrets(r1);
        expect(r2).toBe(r1);
        expect(containsSensitiveSecretPattern(r1), `fuzz post iter=${iter} r1=${r1}`).toBe(false);
        expect(containsPlaintextSecretPattern(r1), `fuzz pt iter=${iter} r1=${r1}`).toBe(false);
      }
    });

    it('remediates boundary-window cap bypasses and multiline YAML/config secrets (Task 1.7.3.7.6.4.25)', () => {
      // 1. Boundary-window cap bypass tests: 255, 256, 257, 300, 510 (total 512), and > 512 (520) distracting boundary points
      for (const count of [255, 256, 257, 300, 510, 520]) {
        const distractors = Array.from({ length: count }, () => 'a\x1b[31mb').join(' ');
        const raw = `${distractors} lbl\x9b31mAcco\x1b[38:2:1:2:3muntKey=fuzzAzureSecret1234`;
        const tStart = performance.now();
        expect(containsSensitiveSecretPattern(raw), `boundary count=${count}`).toBe(true);
        const r1 = redactGitHubSecrets(raw);
        const r2 = redactGitHubSecrets(r1);
        const elapsedMs = performance.now() - tStart;

        expect(elapsedMs, `bounded runtime count=${count}`).toBeLessThan(500);
        expect(r2, `idempotent count=${count}`).toBe(r1);
        expect(r1, `no leaked secret count=${count}`).not.toContain('fuzzAzureSecret1234');
        expect(containsSensitiveSecretPattern(r1), `det post count=${count}`).toBe(false);
        expect(containsPlaintextSecretPattern(r1), `pt post count=${count}`).toBe(false);
        if (count <= 510) {
          expect(r1).toContain('lblAcco untKey=[REDACTED_SECRET]');
        } else {
          // Beyond MAX_BOUNDARY_SPLIT_WINDOWS (512 total points), unexamined tail fails closed cleanly.
          expect(r1).toContain('[REDACTED]');
        }
      }

      // 2. Multiline YAML/config secret assignments
      const yamlCases: Array<{
        name: string;
        raw: string;
        expected: string;
        leaked: string[];
        preserved?: string[];
      }> = [
        {
          name: 'YAML 2-space indented password',
          raw: 'password:\n  hunter2',
          expected: 'password:\n  [REDACTED_SECRET]',
          leaked: ['hunter2'],
        },
        {
          name: 'YAML 4-space indented api_key',
          raw: 'api_key:\n    secret_value_123',
          expected: 'api_key:\n    [REDACTED_SECRET]',
          leaked: ['secret_value_123'],
        },
        {
          name: 'YAML tab-indented client_secret',
          raw: 'client_secret:\n\tsecret_value_123',
          expected: 'client_secret:\n\t[REDACTED_SECRET]',
          leaked: ['secret_value_123'],
        },
        {
          name: 'YAML quoted multiline secret values',
          raw: 'password:\n  "quoted_secret_123"\ntoken:\n  \'single_quoted_123\'',
          expected: 'password:\n  "[REDACTED_SECRET]"\ntoken:\n  \'[REDACTED_SECRET]\'',
          leaked: ['quoted_secret_123', 'single_quoted_123'],
        },
        {
          name: 'YAML multiple adjacent keys with blank lines and non-secret keys',
          raw: 'password:\n  hunter2\n\nhost: example.com\nport: 5432\ndb_password:\n  db_secret_999\nregion: us-east-1',
          expected:
            'password:\n  [REDACTED_SECRET]\n\nhost: example.com\nport: 5432\ndb_password:\n  [REDACTED_SECRET]\nregion: us-east-1',
          leaked: ['hunter2', 'db_secret_999'],
          preserved: ['host: example.com', 'port: 5432', 'region: us-east-1'],
        },
        {
          name: 'YAML nested sensitive mapping key under parent secret key',
          raw: 'password:\n  db_password:\n    nested_secret_456\nhost: example.com',
          expected: 'password:\n  db_password:\n    [REDACTED_SECRET]\nhost: example.com',
          leaked: ['nested_secret_456'],
          preserved: ['host: example.com'],
        },
        {
          name: 'YAML multiline with mixed ANSI and invisible obfuscation',
          raw: 'lbl\x1b[31mpass\u200bword:\n  hun\x1b[31mter2',
          expected: 'lblpassword:\n  [REDACTED_SECRET]',
          leaked: ['hunter2'],
        },
      ];

      for (const yc of yamlCases) {
        expect(containsSensitiveSecretPattern(yc.raw), yc.name).toBe(true);
        const r1 = redactGitHubSecrets(yc.raw);
        const r2 = redactGitHubSecrets(r1);
        expect(r1, `${yc.name} r1`).toBe(yc.expected);
        expect(r2, `${yc.name} idempotent`).toBe(r1);

        const ex = sanitizeEvidenceExcerpt(yc.raw, MAX_EVIDENCE_EXCERPT_LENGTH);
        expect(ex, `${yc.name} excerpt`).toBe(yc.expected);
        expect(containsSensitiveSecretPattern(ex), `${yc.name} det`).toBe(false);
        expect(containsPlaintextSecretPattern(ex), `${yc.name} pt`).toBe(false);

        const digest = createHash('sha256').update(ex, 'utf8').digest('hex');
        const vfDoc = new VulnerabilityFindingModel(
          makeValidFindingDoc({ evidence: { redactedExcerpt: ex, digestSha256: digest } })
        );
        expect(vfDoc.validateSync()).toBeUndefined();

        for (const frag of yc.leaked) {
          expect(ex).not.toContain(frag);
        }
        for (const okPart of yc.preserved ?? []) {
          expect(ex).toContain(okPart);
        }
      }
    });
  });
});
