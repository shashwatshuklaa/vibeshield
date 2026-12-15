import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  claimQueuedScanForAcquisition,
  connectDatabase,
  createQueuedScanWithOutbox,
  disconnectDatabase,
  GitHubInstallationModel,
  OrganizationMembershipModel,
  OrganizationModel,
  persistScanFindingsWithLease,
  pingDatabase,
  ProjectModel,
  ProjectRepositoryConnectionModel,
  ScanDispatchOutboxModel,
  ScanFindingOccurrenceModel,
  ScanModel,
  SessionModel,
  syncAllDatabaseIndexes,
  transitionScanToInProgress,
  UserModel,
  VulnerabilityFindingModel,
} from '@vibeshield/database';
import {
  FindingCategoryValue,
  FindingConfidenceValue,
  ScanTriggerSourceValue,
  Severity,
} from '@vibeshield/types';
import { createApp } from '../app.js';
import type { AuthRuntimeConfig } from '../modules/auth/auth.types.js';

const REPLICA_URI = process.env.MONGODB_INTEGRATION_URI;

const TEST_AUTH_CONFIG: AuthRuntimeConfig = {
  jwtAccessSecret: 'integration_perf_jwt_access_secret_32_chars',
  jwtAccessTtl: '15m',
  jwtAccessTtlSeconds: 900,
  jwtIssuer: 'vibeshield-api',
  jwtAudience: 'vibeshield-clients',
  refreshTokenTtlSeconds: 7 * 24 * 60 * 60,
  isProduction: false,
  cookiePath: '/api/v1/auth',
};

describe.skipIf(!REPLICA_URI)(
  'Performance & Reliability Real MongoDB Replica-Set Integration Tests',
  () => {
    const app = createApp({ authConfig: TEST_AUTH_CONFIG });

    beforeAll(async () => {
      await connectDatabase(REPLICA_URI!);
      await syncAllDatabaseIndexes();
    });

    afterAll(async () => {
      await disconnectDatabase();
    });

    beforeEach(async () => {
      await Promise.all([
        UserModel.deleteMany({}),
        SessionModel.deleteMany({}),
        OrganizationModel.deleteMany({}),
        OrganizationMembershipModel.deleteMany({}),
        ProjectModel.deleteMany({}),
        ProjectRepositoryConnectionModel.deleteMany({}),
        GitHubInstallationModel.deleteMany({}),
        ScanModel.deleteMany({}),
        ScanDispatchOutboxModel.deleteMany({}),
        VulnerabilityFindingModel.deleteMany({}),
        ScanFindingOccurrenceModel.deleteMany({}),
      ]);
    });

    it('verifies live pingDatabase() and supports DB-level paged member search + concurrent reads', async () => {
      expect(await pingDatabase(2000)).toBe(true);

      const ownerReg = await request(app).post('/api/v1/auth/register').send({
        email: 'owner-perf@vibeshield.dev',
        displayName: 'Owner Perf',
        password: 'StrongPassword!123',
      });
      expect(ownerReg.status).toBe(201);

      const ownerLogin = await request(app).post('/api/v1/auth/login').send({
        email: 'owner-perf@vibeshield.dev',
        password: 'StrongPassword!123',
      });
      expect(ownerLogin.status).toBe(200);
      const token = ownerLogin.body.accessToken as string;

      const orgRes = await request(app)
        .post('/api/v1/organizations')
        .set('Authorization', `Bearer ${token}`)
        .send({ name: 'Perf Org', slug: 'perf-org' });
      expect(orgRes.status).toBe(201);
      const orgId = orgRes.body.organization.id as string;

      // Seed 4 additional users and memberships (and 1 user in a separate org for tenant isolation)
      const [u2, u3, u4, otherOrgUser] = await Promise.all([
        UserModel.create({
          email: 'alice.sec+1@example.com',
          displayName: 'Alice Security',
          passwordHash: 'hash',
          status: 'ACTIVE',
        }),
        UserModel.create({
          email: 'bob.ops@example.com',
          displayName: 'Bob Operations',
          passwordHash: 'hash',
          status: 'ACTIVE',
        }),
        UserModel.create({
          email: 'alice.two@example.com',
          displayName: 'Alice Two',
          passwordHash: 'hash',
          status: 'ACTIVE',
        }),
        UserModel.create({
          email: 'alice.other@example.com',
          displayName: 'Alice OtherTenant',
          passwordHash: 'hash',
          status: 'ACTIVE',
        }),
      ]);

      await OrganizationMembershipModel.create([
        { organizationId: orgId, userId: u2._id, role: 'MEMBER', status: 'ACTIVE' },
        { organizationId: orgId, userId: u3._id, role: 'VIEWER', status: 'ACTIVE' },
        { organizationId: orgId, userId: u4._id, role: 'ADMIN', status: 'ACTIVE' },
      ]);

      const otherOrg = await OrganizationModel.create({
        name: 'Other Org',
        slug: 'other-org-perf',
        createdBy: otherOrgUser._id,
      });
      await OrganizationMembershipModel.create({
        organizationId: otherOrg._id,
        userId: otherOrgUser._id,
        role: 'OWNER',
        status: 'ACTIVE',
      });

      // Search with regex special char '+' and pagination
      const page1 = await request(app)
        .get(`/api/v1/organizations/${orgId}/members?page=1&limit=1&search=alice`)
        .set('Authorization', `Bearer ${token}`);
      expect(page1.status).toBe(200);
      expect(page1.body.pagination).toEqual({
        page: 1,
        limit: 1,
        total: 2,
        totalPages: 2,
      });
      expect(page1.body.members).toHaveLength(1);
      expect(page1.body.members[0].email).toBe('alice.sec+1@example.com');

      const escapedPlus = await request(app)
        .get(
          `/api/v1/organizations/${orgId}/members?page=1&limit=10&search=${encodeURIComponent('sec+1')}`
        )
        .set('Authorization', `Bearer ${token}`);
      expect(escapedPlus.status).toBe(200);
      expect(escapedPlus.body.members).toHaveLength(1);
      expect(escapedPlus.body.members[0].email).toBe('alice.sec+1@example.com');

      // Concurrent authenticated requests using lean + parallel auth queries
      const concurrentResponses = await Promise.all(
        Array.from({ length: 12 }, () =>
          request(app)
            .get(`/api/v1/organizations/${orgId}/projects`)
            .set('Authorization', `Bearer ${token}`)
        )
      );
      for (const r of concurrentResponses) {
        expect(r.status).toBe(200);
      }
    });

    it('persists >250 findings in batched bulkWrite chunks atomically and idempotently', async () => {
      const user = await UserModel.create({
        email: 'batch-owner@vibeshield.dev',
        displayName: 'Batch Owner',
        passwordHash: 'hash',
        status: 'ACTIVE',
      });
      const org = await OrganizationModel.create({
        name: 'Batch Org',
        slug: 'batch-org',
        createdBy: user._id,
      });
      const project = await ProjectModel.create({
        organizationId: org._id,
        name: 'Batch Project',
        slug: 'batch-project',
        createdBy: user._id,
      });
      const installation = await GitHubInstallationModel.create({
        organizationId: org._id,
        githubInstallationId: 8881,
        githubAppId: 123,
        accountId: 456,
        accountLogin: 'batch-org',
        accountType: 'Organization',
        repositorySelection: 'selected',
        status: 'ACTIVE',
        isActive: true,
        connectedByUserId: user._id,
      });
      const repoConn = await ProjectRepositoryConnectionModel.create({
        organizationId: org._id,
        projectId: project._id,
        installationRecordId: installation._id,
        githubInstallationId: 8881,
        githubRepositoryId: 7771,
        ownerLogin: 'batch-org',
        repoName: 'batch-repo',
        fullName: 'batch-org/batch-repo',
        defaultBranch: 'main',
        isPrivate: true,
        repositoryAccessState: 'CONNECTED',
        installationAvailability: 'ACTIVE',
        isActive: true,
        connectedByUserId: user._id,
      });

      const created = await createQueuedScanWithOutbox({
        organizationId: org._id.toString(),
        projectId: project._id.toString(),
        repositoryConnectionId: repoConn._id.toString(),
        githubInstallationId: 8881,
        githubRepositoryId: 7771,
        requestedRef: 'main',
        triggerSource: ScanTriggerSourceValue.MANUAL,
        createdByUserId: user._id.toString(),
      });

      const claimed = await claimQueuedScanForAcquisition({
        scanId: created.scan.id,
        organizationId: org._id.toString(),
        projectId: project._id.toString(),
        workerId: 'batch-worker-1',
        leaseDurationMs: 60_000,
      });
      expect(claimed.status).toBe('CLAIMED');
      const leaseToken = claimed.leaseToken!;
      const commitSha = 'a'.repeat(40);

      const inProg = await transitionScanToInProgress({
        scanId: created.scan.id,
        organizationId: org._id.toString(),
        projectId: project._id.toString(),
        leaseToken,
        resolvedCommitSha: commitSha,
        acquisition: {
          resolvedCommitSha: commitSha,
          compressedArchiveBytes: 1024,
          extractedBytes: 4096,
          extractedFileCount: 5,
          acquisitionCompletedAt: new Date(),
        },
        scannerStages: [
          {
            scannerName: 'semgrep',
            category: FindingCategoryValue.SAST,
            status: 'COMPLETED',
            scannerVersion: '1.99.0',
            startedAt: new Date(),
            finishedAt: new Date(),
            findingCount: 600,
            failureCode: null,
          },
        ],
      });
      expect(inProg.status).toBe('UPDATED');

      const findings = Array.from({ length: 600 }, (_, i) => ({
        fingerprint: i.toString(16).padStart(64, '0'),
        scannerName: 'semgrep',
        scannerVersion: '1.99.0',
        ruleId: `rule-${i}`,
        category: FindingCategoryValue.SAST,
        severity: Severity.MEDIUM,
        confidence: FindingConfidenceValue.HIGH,
        title: `Finding ${i}`,
        description: `Description for finding ${i}`,
        cweIds: ['CWE-79'],
        cveIds: [],
        references: [],
        location: {
          filePath: `src/file-${i}.ts`,
          startLine: i + 1,
          endLine: i + 1,
        },
        evidence: {
          redactedExcerpt: `const x = ${i};`,
          digestSha256: null,
        },
      }));

      const firstPersist = await persistScanFindingsWithLease({
        scanId: created.scan.id,
        organizationId: org._id.toString(),
        projectId: project._id.toString(),
        leaseToken,
        expectedAttemptCount: 1,
        findings,
      });
      expect(firstPersist.status).toBe('PERSISTED');
      if (firstPersist.status === 'PERSISTED') {
        expect(firstPersist.persistedCount).toBe(600);
      }

      // Idempotent retry on same attempt must not duplicate VulnerabilityFinding or ScanFindingOccurrence
      const secondPersist = await persistScanFindingsWithLease({
        scanId: created.scan.id,
        organizationId: org._id.toString(),
        projectId: project._id.toString(),
        leaseToken,
        expectedAttemptCount: 1,
        findings,
      });
      expect(secondPersist.status).toBe('PERSISTED');
      expect(await VulnerabilityFindingModel.countDocuments({ organizationId: org._id })).toBe(600);
      expect(await ScanFindingOccurrenceModel.countDocuments({ scanId: created.scan.id })).toBe(
        600
      );
    });
  }
);
