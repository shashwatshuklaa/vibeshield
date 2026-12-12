import express from 'express';
import request from 'supertest';
import { describe, expect, it, vi } from 'vitest';
import { Severity, type PublicScanRecord } from '@vibeshield/types';
import { createCiRunnerRouter } from '../modules/ci/ci.routes.js';
import { triggerCiScanSchema } from '../modules/ci/ci.schemas.js';
import { hashCiToken, type CiService } from '../modules/ci/ci.service.js';
import { evaluateSecurityGateForScan } from '../modules/ci/security-gate.service.js';
import { errorHandler } from '../middlewares/error-handler.js';

function makeScan(overrides: Partial<PublicScanRecord> = {}): PublicScanRecord {
  return {
    id: '507f1f77bcf86cd799439011',
    organizationId: '507f1f77bcf86cd799439012',
    projectId: '507f1f77bcf86cd799439013',
    repositoryConnectionId: '507f1f77bcf86cd799439014',
    githubInstallationId: 100,
    githubRepositoryId: 200,
    requestedRef: 'main',
    requestedCommitHash: 'a'.repeat(40),
    resolvedCommitSha: 'a'.repeat(40),
    status: 'COMPLETED',
    isActive: false,
    triggerSource: 'webhook',
    createdByUserId: null,
    correlationId: null,
    attemptCount: 1,
    maxAttempts: 3,
    lease: null,
    cancellation: { requestedAt: null, requestedByUserId: null, reason: null },
    acquisition: null,
    scannerStages: [
      {
        scannerName: 'semgrep',
        category: 'SAST',
        status: 'COMPLETED',
        scannerVersion: '1.0.0',
        startedAt: null,
        finishedAt: null,
        findingCount: 0,
        failureCode: null,
      },
    ],
    findingSummary: {
      totalFindings: 0,
      criticalCount: 0,
      highCount: 0,
      mediumCount: 0,
      lowCount: 0,
      infoCount: 0,
    },
    policySnapshot: {
      organizationPolicyVersion: 2,
      projectOverrideVersion: null,
      enforcementMode: 'ENFORCED',
      enabledScanners: ['semgrep'],
      requiredScanners: ['semgrep'],
      blockingSeverity: Severity.CRITICAL,
      minimumAlertSeverity: Severity.LOW,
      failureHandling: 'FAIL_CLOSED',
      evaluationStatus: 'COMPLIANT',
      violations: [],
      evaluatedAt: new Date().toISOString(),
    },
    failureCode: null,
    failureMessage: null,
    queuedAt: new Date().toISOString(),
    startedAt: null,
    acquiringAt: null,
    preparedAt: null,
    inProgressAt: null,
    completedAt: new Date().toISOString(),
    failedAt: null,
    cancelledAt: null,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    ...overrides,
  };
}

describe('CI/CD Security Integration & Automated Security Gates', () => {
  it('evaluates security gate outcomes accurately for incomplete, failed, blocked, warning, and passed scans', () => {
    const incomplete = evaluateSecurityGateForScan(
      makeScan({ status: 'IN_PROGRESS', isActive: true })
    );
    expect(incomplete.outcome).toBe('ERROR');
    expect(incomplete.allowedToProceed).toBe(false);
    expect(incomplete.reasonCodes).toContain('SCAN_INCOMPLETE');

    const cancelled = evaluateSecurityGateForScan(makeScan({ status: 'CANCELLED' }));
    expect(cancelled.outcome).toBe('ERROR');
    expect(cancelled.reasonCodes).toContain('SCAN_CANCELLED');

    const failed = evaluateSecurityGateForScan(
      makeScan({ status: 'FAILED', failureCode: 'SCANNER_EXECUTION_FAILED' })
    );
    expect(failed.outcome).toBe('ERROR');
    expect(failed.reasonCodes).toContain('SCAN_EXECUTION_FAILED');

    const missingReqScanner = evaluateSecurityGateForScan(
      makeScan({
        status: 'COMPLETED',
        scannerStages: [
          {
            scannerName: 'semgrep',
            category: 'SAST',
            status: 'FAILED',
            scannerVersion: null,
            startedAt: null,
            finishedAt: null,
            findingCount: 0,
            failureCode: 'ERR',
          },
        ],
      })
    );
    expect(missingReqScanner.outcome).toBe('ERROR');
    expect(missingReqScanner.reasonCodes).toContain('REQUIRED_SCANNER_FAILED');

    const blocked = evaluateSecurityGateForScan(
      makeScan({
        findingSummary: {
          totalFindings: 1,
          criticalCount: 1,
          highCount: 0,
          mediumCount: 0,
          lowCount: 0,
          infoCount: 0,
        },
      })
    );
    expect(blocked.outcome).toBe('BLOCKED');
    expect(blocked.allowedToProceed).toBe(false);
    expect(blocked.reasonCodes).toContain('BLOCKING_SEVERITY_EXCEEDED');

    const warning = evaluateSecurityGateForScan(
      makeScan({
        findingSummary: {
          totalFindings: 1,
          criticalCount: 1,
          highCount: 0,
          mediumCount: 0,
          lowCount: 0,
          infoCount: 0,
        },
        policySnapshot: {
          organizationPolicyVersion: 2,
          projectOverrideVersion: null,
          enforcementMode: 'WARNING',
          enabledScanners: ['semgrep'],
          requiredScanners: ['semgrep'],
          blockingSeverity: Severity.CRITICAL,
          minimumAlertSeverity: Severity.LOW,
          failureHandling: 'FAIL_CLOSED',
          evaluationStatus: 'WARNING',
          violations: [],
          evaluatedAt: new Date().toISOString(),
        },
      })
    );
    expect(warning.outcome).toBe('WARNING');
    expect(warning.allowedToProceed).toBe(true);
    expect(warning.reasonCodes).toContain('WARNING_MODE_ALLOWED');

    const passed = evaluateSecurityGateForScan(makeScan());
    expect(passed.outcome).toBe('PASSED');
    expect(passed.allowedToProceed).toBe(true);
    expect(passed.reasonCodes).toEqual(['GATE_PASSED']);
  });

  it('validates commit SHA format and hashes CI tokens deterministically', () => {
    expect(
      triggerCiScanSchema.safeParse({
        commitSha: 'not-a-sha',
        branch: 'main',
      }).success
    ).toBe(false);

    expect(
      triggerCiScanSchema.safeParse({
        commitSha: 'A'.repeat(40),
        branch: 'feature/ci-gate',
        pullRequestNumber: 42,
      }).success
    ).toBe(true);

    expect(hashCiToken('vs_ci_abc')).toBe(hashCiToken('vs_ci_abc'));
    expect(hashCiToken('vs_ci_abc')).not.toBe(hashCiToken('vs_ci_def'));
  });

  it('enforces CI token authentication and cross-organization/project isolation', async () => {
    const org1 = '507f1f77bcf86cd799439012';
    const proj1 = '507f1f77bcf86cd799439013';
    const otherOrg = '507f1f77bcf86cd799439099';

    const mockService = {
      authenticateCiToken: vi.fn(async (tok: string) =>
        tok === 'vs_ci_valid' ? { tokenId: 't1', organizationId: org1, projectId: proj1 } : null
      ),
      triggerCiScan: vi.fn(async () => ({
        created: true,
        scan: {
          scanId: '507f1f77bcf86cd799439011',
          organizationId: org1,
          projectId: proj1,
          status: 'QUEUED',
          isTerminal: false,
          requestedRef: 'main',
          commitSha: 'a'.repeat(40),
          resolvedCommitSha: null,
          pullRequestNumber: 12,
          failureCode: null,
          failureMessage: null,
          gate: evaluateSecurityGateForScan(makeScan({ status: 'QUEUED', isActive: true })),
        },
      })),
    } as unknown as CiService;

    const app = express();
    app.use(express.json());
    app.use('/ci', createCiRunnerRouter({ ciService: mockService }));
    app.use(errorHandler);

    // Missing token -> 401
    expect(
      (
        await request(app)
          .post(`/ci/organizations/${org1}/projects/${proj1}/scans`)
          .send({ commitSha: 'a'.repeat(40), branch: 'main' })
      ).status
    ).toBe(401);

    // Cross-org access with valid token -> 403
    expect(
      (
        await request(app)
          .post(`/ci/organizations/${otherOrg}/projects/${proj1}/scans`)
          .set('Authorization', 'Bearer vs_ci_valid')
          .send({ commitSha: 'a'.repeat(40), branch: 'main' })
      ).status
    ).toBe(403);

    // Valid scoped CI scan trigger -> 201
    const okRes = await request(app)
      .post(`/ci/organizations/${org1}/projects/${proj1}/scans`)
      .set('Authorization', 'Bearer vs_ci_valid')
      .send({ commitSha: 'a'.repeat(40), branch: 'main', pullRequestNumber: 12 });
    expect(okRes.status).toBe(201);
    expect(okRes.body.scan.pullRequestNumber).toBe(12);
  });
});
