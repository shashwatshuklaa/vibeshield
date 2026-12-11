import { createHash, randomBytes } from 'node:crypto';
import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  claimQueuedScanForAcquisition,
  connectDatabase,
  disconnectDatabase,
  GitHubInstallationModel,
  GitHubInstallationStatusValue,
  InstallationAvailabilityValue,
  OrganizationMembershipModel,
  OrganizationModel,
  persistScanFindingsWithLease,
  ProjectModel,
  ProjectRepositoryConnectionModel,
  RepositoryAccessStateValue,
  ScanDispatchOutboxModel,
  ScanFindingOccurrenceModel,
  ScanModel,
  SessionModel,
  transitionScanToInProgress,
  UserModel,
  VulnerabilityFindingModel,
} from '@vibeshield/database';
import { FindingCategoryValue, FindingConfidenceValue, Severity } from '@vibeshield/types';
import { createApp } from '../app.js';
import type { AuthRuntimeConfig } from '../modules/auth/auth.types.js';

const REPLICA_URI = process.env.MONGODB_INTEGRATION_URI;

const TEST_AUTH_CONFIG: AuthRuntimeConfig = {
  jwtAccessSecret: 'integration_findings_jwt_access_secret_32_chars',
  jwtAccessTtl: '15m',
  jwtAccessTtlSeconds: 900,
  jwtIssuer: 'vibeshield-api',
  jwtAudience: 'vibeshield-clients',
  refreshTokenTtlSeconds: 7 * 24 * 60 * 60,
  isProduction: false,
  cookiePath: '/api/v1/auth',
  cookieSameSite: 'lax',
};

describe.skipIf(!REPLICA_URI)(
  'Public Findings & Triage API — Real MongoDB Integration Tests',
  () => {
    beforeAll(async () => {
      await connectDatabase(REPLICA_URI!, { serverSelectionTimeoutMS: 10_000 });
      await Promise.all([
        UserModel.syncIndexes(),
        SessionModel.syncIndexes(),
        OrganizationModel.syncIndexes(),
        OrganizationMembershipModel.syncIndexes(),
        ProjectModel.syncIndexes(),
        GitHubInstallationModel.syncIndexes(),
        ProjectRepositoryConnectionModel.syncIndexes(),
        ScanModel.syncIndexes(),
        ScanDispatchOutboxModel.syncIndexes(),
        VulnerabilityFindingModel.syncIndexes(),
        ScanFindingOccurrenceModel.syncIndexes(),
      ]);
    });

    beforeEach(async () => {
      await Promise.all([
        ScanFindingOccurrenceModel.deleteMany({}),
        VulnerabilityFindingModel.deleteMany({}),
        ScanDispatchOutboxModel.deleteMany({}),
        ScanModel.deleteMany({}),
        ProjectRepositoryConnectionModel.deleteMany({}),
        GitHubInstallationModel.deleteMany({}),
        ProjectModel.deleteMany({}),
        OrganizationMembershipModel.deleteMany({}),
        OrganizationModel.deleteMany({}),
        SessionModel.deleteMany({}),
        UserModel.deleteMany({}),
      ]);
    });

    afterAll(async () => {
      await disconnectDatabase();
    });

    function buildApp() {
      return createApp({ authConfig: TEST_AUTH_CONFIG });
    }

    async function seedProjectWithPersistedFindings() {
      const app = buildApp();
      const email = `findings-${randomBytes(4).toString('hex')}@example.com`;
      const password = 'StrongPassword123!';
      const regRes = await request(app).post('/api/v1/auth/register').send({
        email,
        displayName: 'Findings Owner',
        password,
      });
      expect(regRes.status).toBe(201);
      const userId = regRes.body.user.id as string;

      const loginRes = await request(app).post('/api/v1/auth/login').send({ email, password });
      expect(loginRes.status).toBe(200);
      const accessToken = loginRes.body.accessToken as string;

      const orgRes = await request(app)
        .post('/api/v1/organizations')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ name: 'Findings Org', slug: `findings-org-${randomBytes(4).toString('hex')}` });
      expect(orgRes.status).toBe(201);
      const orgId = orgRes.body.organization.id as string;

      const projRes = await request(app)
        .post(`/api/v1/organizations/${orgId}/projects`)
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ name: 'Findings App', slug: `findings-app-${randomBytes(4).toString('hex')}` });
      expect(projRes.status).toBe(201);
      const projectId = projRes.body.project.id as string;

      const installation = await GitHubInstallationModel.create({
        organizationId: orgId,
        githubInstallationId: 900_001,
        githubAppId: 99_999,
        accountId: 950_001,
        accountLogin: 'acme-sec',
        accountType: 'Organization',
        repositorySelection: 'selected',
        grantedPermissions: { contents: 'read', metadata: 'read' },
        status: GitHubInstallationStatusValue.ACTIVE,
        isActive: true,
        connectedByUserId: userId,
        lastSyncedAt: new Date(),
      });

      const connection = await ProjectRepositoryConnectionModel.create({
        organizationId: orgId,
        projectId,
        installationRecordId: installation._id,
        githubInstallationId: 900_001,
        githubRepositoryId: 77_001,
        ownerLogin: 'acme-sec',
        repoName: 'findings-app',
        fullName: 'acme-sec/findings-app',
        htmlUrl: 'https://github.com/acme-sec/findings-app',
        defaultBranch: 'main',
        isPrivate: true,
        isArchivedOnGitHub: false,
        repositoryAccessState: RepositoryAccessStateValue.CONNECTED,
        installationAvailability: InstallationAvailabilityValue.ACTIVE,
        connectedByUserId: userId,
      });

      const scan = await ScanModel.create({
        organizationId: orgId,
        projectId,
        repositoryConnectionId: connection._id,
        githubInstallationId: 900_001,
        githubRepositoryId: 77_001,
        idempotencyKey: `idem-${randomBytes(6).toString('hex')}`,
        requestedRef: 'main',
        triggerSource: 'manual',
        status: 'QUEUED',
        isActive: true,
        attemptCount: 0,
        maxAttempts: 3,
        queuedAt: new Date(),
      });

      const claim = await claimQueuedScanForAcquisition({
        organizationId: orgId,
        projectId,
        scanId: scan._id.toString(),
        workerId: 'worker-findings-1',
      });
      expect(claim.status).toBe('CLAIMED');
      if (claim.status !== 'CLAIMED') throw new Error('Expected CLAIMED');
      const leaseToken = claim.leaseToken;

      const inProg = await transitionScanToInProgress({
        scanId: scan._id.toString(),
        organizationId: orgId,
        projectId,
        leaseToken,
        acquisition: {
          resolvedCommitSha: 'a'.repeat(40),
          compressedArchiveBytes: 1024,
          extractedBytes: 4096,
          extractedFileCount: 12,
        },
      });
      expect(inProg.status).toBe('UPDATED');

      const fp1 = '1'.repeat(64);
      const fp2 = '2'.repeat(64);
      const persistRes = await persistScanFindingsWithLease({
        scanId: scan._id.toString(),
        organizationId: orgId,
        projectId,
        leaseToken,
        findings: [
          {
            fingerprint: fp1,
            scannerName: 'semgrep',
            scannerVersion: '1.99.0',
            ruleId: 'js.sqli',
            category: FindingCategoryValue.SAST,
            severity: Severity.HIGH,
            confidence: FindingConfidenceValue.HIGH,
            title: 'SQL Injection',
            description: 'Query built from untrusted input.',
            cweIds: ['CWE-89'],
            cveIds: [],
            references: ['https://example.com/sqli'],
            location: { filePath: 'src/query.ts', startLine: 10, endLine: 12 },
            evidence: {
              redactedExcerpt: 'db.query(req.body.q)',
              digestSha256: createHash('sha256')
                .update('db.query(req.body.q)', 'utf8')
                .digest('hex'),
            },
          },
          {
            fingerprint: fp2,
            scannerName: 'gitleaks',
            scannerVersion: '8.20.0',
            ruleId: 'generic-api-key',
            category: FindingCategoryValue.SECRET,
            severity: Severity.CRITICAL,
            confidence: FindingConfidenceValue.HIGH,
            title: 'Hardcoded Secret',
            description: 'Secret token detected in source.',
            cweIds: ['CWE-798'],
            cveIds: [],
            references: [],
            location: { filePath: 'src/config.ts', startLine: 4, endLine: 4 },
            evidence: {
              redactedExcerpt: 'token = [REDACTED_GITHUB_TOKEN]',
              digestSha256: createHash('sha256')
                .update('token = [REDACTED_GITHUB_TOKEN]', 'utf8')
                .digest('hex'),
            },
          },
        ],
      });
      expect(persistRes.status).toBe('PERSISTED');

      return {
        app,
        accessToken,
        userId,
        orgId,
        projectId,
        scanId: scan._id.toString(),
      };
    }

    it('lists, filters, inspects, and triages persisted findings and scan occurrences end-to-end', async () => {
      const { app, accessToken, orgId, projectId, scanId } =
        await seedProjectWithPersistedFindings();
      const base = `/api/v1/organizations/${orgId}/projects/${projectId}`;

      // 1. List all project findings
      const allRes = await request(app)
        .get(`${base}/findings`)
        .set('Authorization', `Bearer ${accessToken}`);
      expect(allRes.status).toBe(200);
      expect(allRes.body.findings).toHaveLength(2);
      expect(allRes.body.pagination.total).toBe(2);

      // 2. Filter by severity + category + scannerName + branch
      const filteredRes = await request(app)
        .get(
          `${base}/findings?branch=refs/heads/main&severity=CRITICAL&category=SECRET&scannerName=gitleaks`
        )
        .set('Authorization', `Bearer ${accessToken}`);
      expect(filteredRes.status).toBe(200);
      expect(filteredRes.body.findings).toHaveLength(1);
      const secretFindingId = filteredRes.body.findings[0].id as string;
      expect(filteredRes.body.findings[0].branchKey).toBe('main');
      expect(filteredRes.body.findings[0].status).toBe('OPEN');

      // 3. Get single finding detail
      const detailRes = await request(app)
        .get(`${base}/findings/${secretFindingId}`)
        .set('Authorization', `Bearer ${accessToken}`);
      expect(detailRes.status).toBe(200);
      expect(detailRes.body.finding.id).toBe(secretFindingId);

      // 4. Triage: OPEN -> DISMISSED -> RESOLVED (sets resolvedAt) -> OPEN (clears resolvedAt)
      const dismissedRes = await request(app)
        .patch(`${base}/findings/${secretFindingId}/status`)
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ status: 'DISMISSED' });
      expect(dismissedRes.status).toBe(200);
      expect(dismissedRes.body.finding.status).toBe('DISMISSED');
      expect(dismissedRes.body.finding.resolvedAt).toBeNull();

      const resolvedRes = await request(app)
        .patch(`${base}/findings/${secretFindingId}/status`)
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ status: 'RESOLVED' });
      expect(resolvedRes.status).toBe(200);
      expect(resolvedRes.body.finding.status).toBe('RESOLVED');
      expect(resolvedRes.body.finding.resolvedAt).toBeTruthy();

      const reopenedRes = await request(app)
        .patch(`${base}/findings/${secretFindingId}/status`)
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ status: 'OPEN' });
      expect(reopenedRes.status).toBe(200);
      expect(reopenedRes.body.finding.status).toBe('OPEN');
      expect(reopenedRes.body.finding.resolvedAt).toBeNull();

      // 5. List scan occurrences
      const occRes = await request(app)
        .get(`${base}/scans/${scanId}/findings?severity=HIGH`)
        .set('Authorization', `Bearer ${accessToken}`);
      expect(occRes.status).toBe(200);
      expect(occRes.body.occurrences).toHaveLength(1);
      expect(occRes.body.occurrences[0].scanner.scannerName).toBe('semgrep');
    });

    it('prevents cross-org and same-org cross-project IDOR and enforces in-transaction RBAC', async () => {
      const { app, accessToken, userId, orgId, projectId, scanId } =
        await seedProjectWithPersistedFindings();

      const listRes = await request(app)
        .get(`/api/v1/organizations/${orgId}/projects/${projectId}/findings`)
        .set('Authorization', `Bearer ${accessToken}`);
      const findingId = listRes.body.findings[0].id as string;

      // Same-org second project cannot access project 1's findings or scan occurrences
      const otherProjRes = await request(app)
        .post(`/api/v1/organizations/${orgId}/projects`)
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ name: 'Other Project', slug: `other-project-${randomBytes(4).toString('hex')}` });
      expect(otherProjRes.status).toBe(201);
      const otherBase = `/api/v1/organizations/${orgId}/projects/${otherProjRes.body.project.id as string}`;
      expect(
        (
          await request(app)
            .get(`${otherBase}/findings/${findingId}`)
            .set('Authorization', `Bearer ${accessToken}`)
        ).status
      ).toBe(404);
      expect(
        (
          await request(app)
            .patch(`${otherBase}/findings/${findingId}/status`)
            .set('Authorization', `Bearer ${accessToken}`)
            .send({ status: 'DISMISSED' })
        ).status
      ).toBe(404);
      expect(
        (
          await request(app)
            .get(`${otherBase}/scans/${scanId}/findings`)
            .set('Authorization', `Bearer ${accessToken}`)
        ).status
      ).toBe(404);

      // Cross-org isolation: second user in org2 gets 404 on org1
      const outsiderEmail = `outsider-${randomBytes(4).toString('hex')}@example.com`;
      const outsiderPass = 'StrongPassword123!';
      await request(app).post('/api/v1/auth/register').send({
        email: outsiderEmail,
        displayName: 'Outsider',
        password: outsiderPass,
      });
      const outsiderLogin = await request(app).post('/api/v1/auth/login').send({
        email: outsiderEmail,
        password: outsiderPass,
      });
      const outsiderToken = outsiderLogin.body.accessToken as string;
      expect(
        (
          await request(app)
            .get(`/api/v1/organizations/${orgId}/projects/${projectId}/findings`)
            .set('Authorization', `Bearer ${outsiderToken}`)
        ).status
      ).toBe(404);

      // Demoting OWNER to VIEWER blocks triage with 403 FORBIDDEN
      await OrganizationMembershipModel.updateOne(
        { organizationId: orgId, userId },
        { $set: { role: 'VIEWER' } }
      );
      const demotedRes = await request(app)
        .patch(`/api/v1/organizations/${orgId}/projects/${projectId}/findings/${findingId}/status`)
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ status: 'FALSE_POSITIVE' });
      expect(demotedRes.status).toBe(403);
      expect(demotedRes.body.error.code).toBe('FORBIDDEN');
    });
  }
);
