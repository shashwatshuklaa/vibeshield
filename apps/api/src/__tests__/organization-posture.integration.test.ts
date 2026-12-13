import { createHash } from 'node:crypto';
import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  connectDatabase,
  disconnectDatabase,
  GitHubInstallationModel,
  GitHubInstallationStatusValue,
  InstallationAvailabilityValue,
  OrganizationMembershipModel,
  OrganizationModel,
  ProjectModel,
  ProjectRepositoryConnectionModel,
  RepositoryAccessStateValue,
  ScanFindingOccurrenceModel,
  ScanModel,
  SessionModel,
  UserModel,
  VulnerabilityFindingModel,
} from '@vibeshield/database';
import {
  FindingCategoryValue,
  FindingStatusValue,
  ScanLifecycleStatusValue,
  ScanTriggerSourceValue,
  Severity,
} from '@vibeshield/types';
import { createApp } from '../app.js';
import type { AuthRuntimeConfig } from '../modules/auth/auth.types.js';

const REPLICA_URI = process.env.MONGODB_INTEGRATION_URI;

const TEST_AUTH_CONFIG: AuthRuntimeConfig = {
  jwtAccessSecret: 'integration_posture_jwt_access_secret_32_chars',
  jwtAccessTtl: '15m',
  jwtAccessTtlSeconds: 900,
  jwtIssuer: 'vibeshield-api',
  jwtAudience: 'vibeshield-clients',
  refreshTokenTtlSeconds: 7 * 24 * 60 * 60,
  isProduction: false,
  cookiePath: '/api/v1/auth',
};

function formatSafeFailure(step: string, res: { status: number; body: unknown }): string {
  const body =
    res.body && typeof res.body === 'object' && !Array.isArray(res.body)
      ? (res.body as Record<string, unknown>)
      : null;
  const errorObj =
    body?.error && typeof body.error === 'object' && !Array.isArray(body.error)
      ? (body.error as Record<string, unknown>)
      : null;
  const code = errorObj?.code ?? body?.code ?? 'UNKNOWN';
  const message = errorObj?.message ?? body?.message ?? 'No error message';
  return `${step} failed with HTTP ${res.status} (${String(code)}: ${String(message)})`;
}

async function registerAndLogin(
  app: ReturnType<typeof createApp>,
  input: { email: string; displayName: string; password: string }
): Promise<{ userId: string; accessToken: string }> {
  const regRes = await request(app).post('/api/v1/auth/register').send(input);
  expect(regRes.status, formatSafeFailure('POST /api/v1/auth/register', regRes)).toBe(201);
  const userId = (regRes.body as { user?: { id?: unknown } })?.user?.id;
  expect(typeof userId, 'Register response missing user.id').toBe('string');

  const loginRes = await request(app).post('/api/v1/auth/login').send({
    email: input.email,
    password: input.password,
  });
  expect(loginRes.status, formatSafeFailure('POST /api/v1/auth/login', loginRes)).toBe(200);
  const accessToken = (loginRes.body as { accessToken?: unknown })?.accessToken;
  expect(typeof accessToken, 'Login response missing accessToken').toBe('string');
  expect((accessToken as string).length).toBeGreaterThan(0);

  return { userId: userId as string, accessToken: accessToken as string };
}

describe.skipIf(!REPLICA_URI)(
  'Organization Security Posture API — Real MongoDB Integration Tests',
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
        VulnerabilityFindingModel.syncIndexes(),
        ScanFindingOccurrenceModel.syncIndexes(),
      ]);
    });

    beforeEach(async () => {
      await Promise.all([
        ScanFindingOccurrenceModel.deleteMany({}),
        VulnerabilityFindingModel.deleteMany({}),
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

    it('aggregates organization posture with strict tenant isolation and open-finding semantics', async () => {
      const app = createApp({ authConfig: TEST_AUTH_CONFIG });

      const ownerA = await registerAndLogin(app, {
        email: 'posture-a@vibeshield.dev',
        displayName: 'Org A Owner',
        password: 'StrongPassword123!',
      });
      const tokenA = ownerA.accessToken;
      const userAId = ownerA.userId;

      const regB = await request(app).post('/api/v1/auth/register').send({
        email: 'posture-b@vibeshield.dev',
        displayName: 'Org B Owner',
        password: 'StrongPassword123!',
      });
      expect(regB.status, formatSafeFailure('POST /api/v1/auth/register (Org B)', regB)).toBe(201);
      const userBId = (regB.body as { user?: { id?: unknown } })?.user?.id as string;
      expect(typeof userBId, 'Org B register response missing user.id').toBe('string');

      const orgARes = await request(app)
        .post('/api/v1/organizations')
        .set('Authorization', `Bearer ${tokenA}`)
        .send({ name: 'Org A', slug: 'org-a-posture' });
      expect(orgARes.status, formatSafeFailure('POST /api/v1/organizations', orgARes)).toBe(201);
      const orgAId = (orgARes.body as { organization?: { id?: unknown } })?.organization
        ?.id as string;
      expect(typeof orgAId, 'Organization creation response missing organization.id').toBe(
        'string'
      );

      const orgBDoc = await OrganizationModel.create({
        name: 'Org B',
        slug: 'org-b-posture',
        createdBy: userBId,
      });
      await OrganizationMembershipModel.create({
        organizationId: orgBDoc._id,
        userId: userBId,
        role: 'OWNER',
        status: 'ACTIVE',
      });

      // Empty organization posture check
      const emptyRes = await request(app)
        .get(`/api/v1/organizations/${orgAId}/security-posture`)
        .set('Authorization', `Bearer ${tokenA}`);
      expect(emptyRes.status).toBe(200);
      expect(emptyRes.body.posture.summary).toMatchObject({
        totalActiveProjects: 0,
        connectedRepositoriesCount: 0,
        scannedProjectsCount: 0,
        totalOpenFindings: 0,
        criticalAndHighOpen: 0,
        riskLevel: 'CLEAN',
      });

      // Create projects in Org A and Org B
      const projA1 = await ProjectModel.create({
        organizationId: orgAId,
        name: 'Payments API',
        slug: 'payments-api',
        createdBy: userAId,
      });
      const projA2 = await ProjectModel.create({
        organizationId: orgAId,
        name: 'Billing Worker',
        slug: 'billing-worker',
        createdBy: userAId,
      });
      const projB1 = await ProjectModel.create({
        organizationId: orgBDoc._id,
        name: 'Secret Org B Project',
        slug: 'org-b-proj',
        createdBy: userBId,
      });

      const instA = await GitHubInstallationModel.create({
        organizationId: orgAId,
        githubInstallationId: 1001,
        githubAppId: 99_999,
        accountLogin: 'org-a',
        accountId: 2001,
        accountType: 'Organization',
        repositorySelection: 'all',
        grantedPermissions: { contents: 'read', metadata: 'read' },
        status: GitHubInstallationStatusValue.ACTIVE,
        isActive: true,
        connectedByUserId: userAId,
      });

      const connA1 = await ProjectRepositoryConnectionModel.create({
        organizationId: orgAId,
        projectId: projA1._id,
        installationRecordId: instA._id,
        githubInstallationId: 1001,
        githubRepositoryId: 3001,
        ownerLogin: 'org-a',
        repoName: 'payments-api',
        fullName: 'org-a/payments-api',
        defaultBranch: 'main',
        isPrivate: true,
        repositoryAccessState: RepositoryAccessStateValue.CONNECTED,
        installationAvailability: InstallationAvailabilityValue.ACTIVE,
        isActive: true,
        connectedByUserId: userAId,
      });

      const scanA1 = await ScanModel.create({
        organizationId: orgAId,
        projectId: projA1._id,
        repositoryConnectionId: connA1._id,
        githubInstallationId: 1001,
        githubRepositoryId: 3001,
        requestedRef: 'main',
        triggerSource: ScanTriggerSourceValue.MANUAL,
        status: ScanLifecycleStatusValue.FAILED,
        isActive: false,
        queuedAt: new Date(),
        failedAt: new Date(),
      });

      // Org A: 1 OPEN CRITICAL SAST finding + 1 RESOLVED HIGH finding (must NOT count as open)
      const fp1 = createHash('sha256').update('fp-1').digest('hex');
      const fp2 = createHash('sha256').update('fp-2').digest('hex');
      const fpB = createHash('sha256').update('fp-b').digest('hex');

      const [findingA1] = await VulnerabilityFindingModel.create([
        {
          organizationId: orgAId,
          projectId: projA1._id,
          branchKey: 'main',
          fingerprint: fp1,
          scanner: { scannerName: 'semgrep', scannerVersion: '1.99.0' },
          ruleId: 'sql-injection',
          category: FindingCategoryValue.SAST,
          severity: Severity.CRITICAL,
          title: 'SQL Injection',
          description: 'Unsanitized query',
          location: { filePath: 'src/db.ts', startLine: 10 },
          firstDetectedScanId: scanA1._id,
          latestScanId: scanA1._id,
          firstSeenAt: new Date(),
          lastSeenAt: new Date(),
          status: FindingStatusValue.OPEN,
        },
        {
          organizationId: orgAId,
          projectId: projA1._id,
          branchKey: 'main',
          fingerprint: fp2,
          scanner: { scannerName: 'gitleaks', scannerVersion: '8.21.2' },
          ruleId: 'generic-secret',
          category: FindingCategoryValue.SECRET,
          severity: Severity.HIGH,
          title: 'Resolved Token',
          description: 'Already resolved',
          location: { filePath: 'src/env.ts', startLine: 2 },
          firstDetectedScanId: scanA1._id,
          latestScanId: scanA1._id,
          firstSeenAt: new Date(),
          lastSeenAt: new Date(),
          status: FindingStatusValue.RESOLVED,
          resolvedAt: new Date(),
        },
        // Org B finding that must NEVER leak into Org A
        {
          organizationId: orgBDoc._id,
          projectId: projB1._id,
          branchKey: 'main',
          fingerprint: fpB,
          scanner: { scannerName: 'trivy', scannerVersion: '0.58.1' },
          ruleId: 'CVE-2026-0001',
          category: FindingCategoryValue.SCA,
          severity: Severity.HIGH,
          title: 'Org B Vulnerability',
          description: 'Cross-tenant leak test',
          location: { filePath: 'package.json', startLine: 5 },
          firstSeenAt: new Date(),
          lastSeenAt: new Date(),
          status: FindingStatusValue.OPEN,
        },
      ]);

      // Historical ScanFindingOccurrence records must NOT inflate open finding counts
      await ScanFindingOccurrenceModel.create({
        organizationId: orgAId,
        projectId: projA1._id,
        scanId: scanA1._id,
        findingId: findingA1!._id,
        attemptCount: 1,
        commitSha: 'a'.repeat(40),
        fingerprint: fp1,
        scanner: { scannerName: 'semgrep', scannerVersion: '1.99.0' },
        ruleId: 'sql-injection',
        category: FindingCategoryValue.SAST,
        severity: Severity.CRITICAL,
        title: 'SQL Injection',
        location: { filePath: 'src/db.ts', startLine: 10 },
        evidence: { redactedExcerpt: null, digestSha256: null },
        detectedAt: new Date(),
      });

      const postureRes = await request(app)
        .get(`/api/v1/organizations/${orgAId}/security-posture`)
        .set('Authorization', `Bearer ${tokenA}`);

      expect(postureRes.status).toBe(200);
      const { posture } = postureRes.body;

      expect(posture.summary).toMatchObject({
        totalActiveProjects: 2,
        connectedRepositoriesCount: 1,
        scannedProjectsCount: 1,
        totalOpenFindings: 1,
        criticalAndHighOpen: 1,
        riskLevel: 'CRITICAL',
      });
      expect(posture.openFindingsBySeverity).toEqual({
        CRITICAL: 1,
        HIGH: 0,
        MEDIUM: 0,
        LOW: 0,
        INFO: 0,
      });
      expect(posture.openFindingsByCategory).toEqual({
        SAST: 1,
        SECRET: 0,
        SCA: 0,
        IAC: 0,
      });
      expect(posture.scanHealth.projectsWithFailedLatestScan).toBe(1);
      expect(posture.scanHealth.projectsWithNoScans).toBe(1);
      expect(posture.projects.map((p: { projectId: string }) => p.projectId)).not.toContain(
        String(projB1._id)
      );
      expect(
        posture.projects.find((p: { projectId: string }) => p.projectId === String(projA2._id))
      ).toMatchObject({
        latestScan: null,
        isScanOutdated: true,
      });

      // Cross-org access attempt must be rejected
      const crossOrgRes = await request(app)
        .get(`/api/v1/organizations/${String(orgBDoc._id)}/security-posture`)
        .set('Authorization', `Bearer ${tokenA}`);
      expect([403, 404]).toContain(crossOrgRes.status);
    });
  }
);
