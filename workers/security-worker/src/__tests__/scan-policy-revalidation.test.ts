import { describe, expect, it, vi } from 'vitest';
import type { PublicScanRecord, ScanPolicySnapshot } from '@vibeshield/types';
import type { WorkerConfig } from '../config/env.js';
import { createSecurityScanProcessor } from '../scans/scan-execution-processor.js';
import type { Job, ScanQueueJobPayload } from '@vibeshield/queue';

function makeBaseScan(policySnapshot: ScanPolicySnapshot | null): PublicScanRecord {
  return {
    id: '507f1f77bcf86cd799439011',
    organizationId: '507f1f77bcf86cd799439012',
    projectId: '507f1f77bcf86cd799439013',
    repositoryConnectionId: '507f1f77bcf86cd799439014',
    githubInstallationId: 123,
    githubRepositoryId: 456,
    requestedRef: 'main',
    requestedCommitHash: null,
    resolvedCommitSha: 'a'.repeat(40),
    status: 'QUEUED',
    isActive: true,
    triggerSource: 'manual',
    createdByUserId: '507f1f77bcf86cd799439015',
    correlationId: null,
    attemptCount: 1,
    maxAttempts: 3,
    lease: null,
    cancellation: { requestedAt: null, requestedByUserId: null, reason: null },
    acquisition: null,
    scannerStages: [],
    findingSummary: null,
    policySnapshot,
    failureCode: null,
    failureMessage: null,
    queuedAt: new Date().toISOString(),
    startedAt: null,
    acquiringAt: null,
    preparedAt: null,
    inProgressAt: null,
    completedAt: null,
    failedAt: null,
    cancelledAt: null,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
}

const baseConfig: WorkerConfig = {
  nodeEnv: 'test',
  mongodbUri: 'mongodb://localhost:27017/test',
  redisUrl: 'redis://localhost:6379',
  internalApiBaseUrl: 'http://127.0.0.1:4001',
  internalWorkerAuthSecret: 'test-secret-test-secret-test-secret-12',
  workerConcurrency: 1,
  leaseDurationMs: 60_000,
  heartbeatIntervalMs: 15_000,
  workerWorkspaceDir: '/tmp/vs-test-workspaces',
  logLevel: 'error',
  enabledScanners: ['semgrep', 'gitleaks'],
  scannerTimeoutMs: 5_000,
  semgrepImage: 'semgrep:test',
  gitleaksImage: 'gitleaks:test',
  trivyImage: 'trivy:test',
  osvImage: 'osv:test',
  semgrepRulesPath: '/tmp/rules.yml',
  trivyDbDir: '/tmp/trivy-db',
  osvDbDir: '/tmp/osv-db',
  maxArchiveBytes: 1024 * 1024,
  maxExtractedBytes: 1024 * 1024,
  maxExtractedFiles: 100,
  internalRequestTimeoutMs: 5000,
} as unknown as WorkerConfig;

describe('Worker Policy Revalidation & Required Scanner Enforcement', () => {
  it('fails closed when a policy-required scanner is unavailable in worker config', async () => {
    const scan = makeBaseScan({
      organizationPolicyVersion: 1,
      projectOverrideVersion: null,
      enforcementMode: 'ENFORCED',
      enabledScanners: ['semgrep', 'gitleaks', 'trivy'],
      requiredScanners: ['trivy'],
      blockingSeverity: 'CRITICAL',
      minimumAlertSeverity: 'LOW',
      failureHandling: 'FAIL_CLOSED',
      evaluationStatus: 'COMPLIANT',
      violations: [],
      evaluatedAt: new Date().toISOString(),
    });

    const failScanWithLease = vi.fn(async () => ({ status: 'UPDATED' as const, scan }));
    const processor = createSecurityScanProcessor({
      config: baseConfig,
      acquisitionClient: {
        acquireRepositoryArchive: vi.fn(async () => ({
          archiveBuffer: Buffer.from(''),
          resolvedCommitSha: 'a'.repeat(40),
          compressedArchiveBytes: 0,
        })) as never,
      },
      extractArchive: vi.fn(async () => ({
        workspaceId: 'ws-1',
        workspacePath: '/tmp/ws-1',
        metadata: { compressedBytes: 0, decompressedBytes: 0, fileCount: 1 },
        cleanup: vi.fn(async () => undefined),
      })) as never,
      lifecycle: {
        loadScanExecutionTarget: vi.fn(async () => ({
          status: 'READY' as const,
          target: scan,
        })) as never,
        claimQueuedScanForAcquisition: vi.fn(async () => ({
          status: 'CLAIMED' as const,
          scan,
          leaseToken: 'lease-tok-1234567890',
        })),
        findScanByIdInOrganization: vi.fn(async () => scan),
        renewScanWorkerLease: vi.fn(async () => ({ status: 'UPDATED' as const, scan })),
        transitionScanToInProgress: vi.fn(async () => ({ status: 'UPDATED' as const, scan })),
        updateScanScannerStagesWithLease: vi.fn(async () => ({ status: 'UPDATED' as const, scan })),
        persistScanFindingsWithLease: vi.fn(),
        completeScanWithLease: vi.fn(),
        failScanWithLease,
        cancelScanWithLease: vi.fn(),
        releaseScanLeaseForRetry: vi.fn(),
      },
    });

    await expect(
      processor({ scanId: scan.id }, {} as Job<ScanQueueJobPayload, unknown, 'scan'>)
    ).rejects.toThrow(/Required scanner "trivy" is unavailable/i);

    expect(failScanWithLease).toHaveBeenCalledTimes(1);
  });
});
