import { createHash, randomBytes } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import type {
  AiRemediationAuditAction,
  OrganizationRole,
  PublicVulnerabilityFindingRecord,
} from '@vibeshield/database';
import {
  FindingCategoryValue,
  FindingConfidenceValue,
  FindingStatusValue,
  Severity,
} from '@vibeshield/types';
import { createApp } from '../app.js';
import {
  createAuthService,
  type AuthStore,
  type StoredSessionRef,
  type StoredUserWithPassword,
} from '../modules/auth/auth.service.js';
import type { AuthRuntimeConfig, PublicUser } from '../modules/auth/auth.types.js';
import { createOrganizationService } from '../modules/organizations/organization.service.js';
import type {
  OrganizationStore,
  OrganizationTransactionContext,
  StoredMembershipRecord,
  StoredUserSummary,
} from '../modules/organizations/organization.store.js';
import type {
  AuthorizedOrganizationMembership,
  OrganizationMemberView,
  OrganizationSummary,
  PublicOrganization,
} from '../modules/organizations/organization.types.js';
import type { GitHubClient } from '../modules/github/github.client.js';
import type {
  AiRemediationStore,
  CreateAnalysisRecordInput,
  CreateSuggestionRecordInput,
  PublicAiAuditLogEntry,
  PublicRemediationSuggestion,
  PublicVulnerabilityAnalysis,
} from '../modules/ai/ai-remediation.types.js';
import {
  buildRemediationBranchName,
  createRemediationPrService,
  type PublicRemediationPullRequest,
  type RemediationConnectionRecord,
  type RemediationInstallationRecord,
  type RemediationPrStore,
} from '../modules/ai/remediation-pr.service.js';

interface InMemorySessionRecord {
  id: string;
  userId: string;
  refreshTokenHash: string;
  expiresAt: Date;
  revokedAt: Date | null;
  lastUsedAt: Date | null;
}

class InMemoryRemediationPrDb
  implements AuthStore, OrganizationStore, AiRemediationStore, RemediationPrStore
{
  public readonly users = new Map<string, StoredUserWithPassword>();
  public readonly sessions = new Map<string, InMemorySessionRecord>();
  public readonly organizations = new Map<string, PublicOrganization>();
  public readonly memberships = new Map<string, StoredMembershipRecord>();
  public readonly findings = new Map<string, PublicVulnerabilityFindingRecord>();
  public readonly suggestions = new Map<string, PublicRemediationSuggestion>();
  public readonly connections = new Map<string, RemediationConnectionRecord>();
  public readonly installations = new Map<string, RemediationInstallationRecord>();
  public readonly pullRequests = new Map<string, PublicRemediationPullRequest>();
  public readonly auditLogs: PublicAiAuditLogEntry[] = [];

  async createUser(input: {
    email: string;
    displayName: string;
    passwordHash: string;
    status: 'ACTIVE' | 'SUSPENDED' | 'DELETED';
  }): Promise<PublicUser> {
    const id = randomBytes(12).toString('hex');
    const record: StoredUserWithPassword = {
      id,
      email: input.email,
      displayName: input.displayName,
      passwordHash: input.passwordHash,
      status: input.status,
      createdAt: new Date(),
    };
    this.users.set(id, record);
    return {
      id,
      email: input.email,
      displayName: input.displayName,
      status: input.status,
      createdAt: record.createdAt,
    };
  }
  async findUserWithPasswordByEmail(email: string) {
    for (const u of this.users.values()) {
      if (u.email === email.toLowerCase()) return u;
    }
    return null;
  }
  async findActiveUserById(userId: string) {
    const u = this.users.get(userId);
    if (!u || u.status !== 'ACTIVE') return null;
    return {
      id: u.id,
      email: u.email,
      displayName: u.displayName,
      status: u.status,
      createdAt: u.createdAt,
    };
  }
  async createSession(input: {
    userId: string;
    refreshTokenHash: string;
    expiresAt: Date;
    lastUsedAt: Date;
  }): Promise<StoredSessionRef> {
    const id = randomBytes(12).toString('hex');
    this.sessions.set(id, {
      id,
      userId: input.userId,
      refreshTokenHash: input.refreshTokenHash,
      expiresAt: input.expiresAt,
      revokedAt: null,
      lastUsedAt: input.lastUsedAt,
    });
    return { id, userId: input.userId };
  }
  async rotateSession() {
    return null;
  }
  async recordRotatedToken() {}
  async revokeSessionByPreviousTokenHash() {
    return false;
  }
  async revokeSessionByRotatedTokenHash() {
    return false;
  }
  async findActiveSessionByIdAndUserId(sessionId: string, userId: string, now: Date) {
    const s = this.sessions.get(sessionId);
    if (!s || s.userId !== userId || s.revokedAt || s.expiresAt <= now) return null;
    return { id: s.id, userId: s.userId };
  }
  async revokeSessionById(sessionId: string, revokedAt: Date) {
    const s = this.sessions.get(sessionId);
    if (s) s.revokedAt = revokedAt;
  }
  async revokeSessionByIdAndUserId(sessionId: string, userId: string, revokedAt: Date) {
    const s = this.sessions.get(sessionId);
    if (s && s.userId === userId) s.revokedAt = revokedAt;
  }
  async revokeSessionByTokenHash() {}
  async revokeAllUserSessions() {}

  async withTransaction<T>(fn: (tx: OrganizationTransactionContext) => Promise<T>): Promise<T> {
    return await fn({} as OrganizationTransactionContext);
  }
  async acquireOrganizationLock() {
    return true;
  }
  async createOrganization(input: {
    name: string;
    slug: string;
    createdByUserId: string;
  }): Promise<PublicOrganization> {
    const id = randomBytes(12).toString('hex');
    const org: PublicOrganization = {
      id,
      name: input.name,
      slug: input.slug,
      createdByUserId: input.createdByUserId,
      createdAt: new Date(),
      updatedAt: new Date(),
    };
    this.organizations.set(id, org);
    return org;
  }
  async findOrganizationById(id: string) {
    return this.organizations.get(id) ?? null;
  }
  async findOrganizationBySlug(slug: string) {
    for (const o of this.organizations.values()) {
      if (o.slug === slug) return o;
    }
    return null;
  }
  async listOrganizationsForUser(userId: string): Promise<OrganizationSummary[]> {
    const res: OrganizationSummary[] = [];
    for (const m of this.memberships.values()) {
      if (m.userId === userId && m.status === 'ACTIVE') {
        const o = this.organizations.get(m.organizationId);
        if (o) res.push({ ...o, role: m.role });
      }
    }
    return res;
  }
  async updateOrganizationName() {
    return null;
  }
  async deleteOrganizationById() {
    return false;
  }
  async createMembership(input: {
    organizationId: string;
    userId: string;
    role: OrganizationRole;
    status: 'ACTIVE' | 'INVITED' | 'SUSPENDED';
  }): Promise<StoredMembershipRecord> {
    const id = randomBytes(12).toString('hex');
    const rec: StoredMembershipRecord = {
      id,
      organizationId: input.organizationId,
      userId: input.userId,
      role: input.role,
      status: input.status,
      createdAt: new Date(),
      updatedAt: new Date(),
    };
    this.memberships.set(id, rec);
    return rec;
  }
  async findMembership(orgId: string, userId: string) {
    for (const m of this.memberships.values()) {
      if (m.organizationId === orgId && m.userId === userId) return m;
    }
    return null;
  }
  async findActiveMembership(orgId: string, userId: string) {
    const m = await this.findMembership(orgId, userId);
    return m && m.status === 'ACTIVE' ? m : null;
  }
  async findAuthorizedMembership(
    orgId: string,
    userId: string
  ): Promise<AuthorizedOrganizationMembership | null> {
    const org = this.organizations.get(orgId);
    if (!org) return null;
    const m = await this.findMembership(orgId, userId);
    if (!m || m.status !== 'ACTIVE') return null;
    return { organization: org, membership: m };
  }
  async listMembersWithUsers(): Promise<OrganizationMemberView[]> {
    return [];
  }
  async updateMembershipRole() {
    return null;
  }
  async removeMembership() {
    return false;
  }
  async removeAllMembershipsForOrganization() {}
  async countActiveOwners() {
    return 1;
  }
  async findMembershipById() {
    return null;
  }
  async updateMembershipRoleById() {
    return null;
  }
  async removeMembershipById() {
    return false;
  }
  async findActiveUserSummaryByEmail(): Promise<StoredUserSummary | null> {
    return null;
  }

  async findAuthorizedFinding(orgId: string, projectId: string, findingId: string) {
    const f = this.findings.get(findingId);
    return f && f.organizationId === orgId && f.projectId === projectId ? f : null;
  }
  async createAnalysis(_input: CreateAnalysisRecordInput): Promise<PublicVulnerabilityAnalysis> {
    throw new Error('unused');
  }
  async findLatestAnalysis() {
    return null;
  }
  async createSuggestion(
    _input: CreateSuggestionRecordInput
  ): Promise<PublicRemediationSuggestion> {
    throw new Error('unused');
  }
  async listSuggestions() {
    return [];
  }
  async findSuggestionById(orgId: string, projectId: string, findingId: string, sugId: string) {
    const s = this.suggestions.get(sugId);
    return s && s.organizationId === orgId && s.projectId === projectId && s.findingId === findingId
      ? s
      : null;
  }
  async decideSuggestion() {
    return 'NOT_FOUND' as const;
  }

  async findActiveConnection(orgId: string, projectId: string) {
    return this.connections.get(`${orgId}:${projectId}`) ?? null;
  }
  async findInstallationById(orgId: string, instId: string) {
    return this.installations.get(`${orgId}:${instId}`) ?? null;
  }
  async updateInstallationPermissions(
    orgId: string,
    instId: string,
    grantedPermissions: Record<string, string>
  ) {
    const inst = this.installations.get(`${orgId}:${instId}`);
    if (inst) inst.grantedPermissions = grantedPermissions;
  }
  async findPullRequestByIdempotencyKey(orgId: string, key: string) {
    return this.pullRequests.get(`${orgId}:${key}`) ?? null;
  }
  async upsertPullRequestRecord(
    input: Parameters<RemediationPrStore['upsertPullRequestRecord']>[0]
  ): Promise<PublicRemediationPullRequest> {
    const now = new Date().toISOString();
    const rec: PublicRemediationPullRequest = {
      id: randomBytes(12).toString('hex'),
      organizationId: input.organizationId,
      projectId: input.projectId,
      findingId: input.findingId,
      suggestionId: input.suggestionId,
      approvedPatchVersion: input.approvedPatchVersion,
      repositoryFullName: input.repositoryFullName,
      baseBranch: input.baseBranch,
      remediationBranch: input.remediationBranch,
      baseCommitSha: input.baseCommitSha,
      commitSha: input.commitSha,
      pullRequestNumber: input.pullRequestNumber,
      pullRequestUrl: input.pullRequestUrl,
      pullRequestState: input.pullRequestState,
      status: input.status,
      failureCode: input.failureCode,
      failureMessage: input.failureMessage,
      initiatedByUserId: input.initiatedByUserId,
      createdAt: now,
      updatedAt: now,
    };
    this.pullRequests.set(`${input.organizationId}:${input.idempotencyKey}`, rec);
    return rec;
  }
  async listPullRequests(orgId: string, projectId: string, findingId: string) {
    return Array.from(this.pullRequests.values()).filter(
      (p) => p.organizationId === orgId && p.projectId === projectId && p.findingId === findingId
    );
  }
  async recordAuditEvent(input: {
    organizationId: string;
    projectId: string;
    findingId: string;
    actorUserId: string;
    action: AiRemediationAuditAction;
    metadata?: Record<string, unknown>;
  }) {
    this.auditLogs.push({
      id: randomBytes(12).toString('hex'),
      organizationId: input.organizationId,
      projectId: input.projectId,
      findingId: input.findingId,
      actorUserId: input.actorUserId,
      action: input.action,
      metadata: input.metadata ?? {},
      createdAt: new Date().toISOString(),
    });
  }
  async listAuditEvents() {
    return this.auditLogs;
  }
}

const TEST_AUTH_CONFIG: AuthRuntimeConfig = {
  jwtAccessSecret: 'unit_remediation_pr_jwt_access_secret_32_chars',
  jwtAccessTtl: '15m',
  jwtAccessTtlSeconds: 900,
  jwtIssuer: 'vibeshield-api',
  jwtAudience: 'vibeshield-clients',
  refreshTokenTtlSeconds: 7 * 24 * 60 * 60,
  isProduction: false,
  cookiePath: '/api/v1/auth',
  cookieSameSite: 'lax',
};

describe('GitHub Remediation Branch & Pull Request Workflow (Task 111)', () => {
  const ORIGINAL_FILE = 'const sql = "SELECT * FROM users WHERE id = " + req.query.id;';
  const BASE_SHA256 = createHash('sha256').update(ORIGINAL_FILE, 'utf8').digest('hex');

  async function setup(
    options: {
      role?: OrganizationRole;
      grantedPermissions?: Record<string, string>;
      liveFileContent?: string;
      failPrCreation?: boolean;
      suggestionStatus?: 'PENDING_REVIEW' | 'APPROVED' | 'REJECTED';
    } = {}
  ) {
    const db = new InMemoryRemediationPrDb();
    const authService = createAuthService({ store: db, config: TEST_AUTH_CONFIG });
    const organizationService = createOrganizationService({ store: db });

    const grantedPermissions = options.grantedPermissions ?? {
      contents: 'write',
      pull_requests: 'write',
    };

    const mockGitHubClient = {
      getAppInstallation: vi.fn(async (installationId: number) => ({
        githubInstallationId: installationId,
        githubAppId: 100,
        accountId: 200,
        accountLogin: 'acme',
        accountType: 'Organization' as const,
        repositorySelection: 'selected' as const,
        grantedPermissions,
        suspendedAt: null,
      })),
      createRepositoryRemediationToken: vi.fn(async (input) => ({
        token: 'ghs_ephemeral_remediation_token',
        expiresAt: new Date(Date.now() + 600_000),
        installationId: input.installationId,
        githubRepositoryId: input.githubRepositoryId,
        permissions: { contents: 'write' as const, pull_requests: 'write' as const },
      })),
      revokeInstallationAccessToken: vi.fn(async () => ({
        revoked: true as const,
        alreadyInvalidOrExpired: false,
      })),
      getBranchHead: vi.fn(async () => ({
        ref: 'refs/heads/main',
        commitSha: 'a'.repeat(40),
      })),
      getFileContentAtRef: vi.fn(async () => ({
        filePath: 'src/db.ts',
        gitBlobSha: 'c'.repeat(40),
        contentUtf8: options.liveFileContent ?? ORIGINAL_FILE,
      })),
      createBranchRef: vi.fn(async () => undefined),
      createRemediationCommit: vi.fn(async () => 'b'.repeat(40)),
      createPullRequest: vi.fn(async () => {
        if (options.failPrCreation) {
          throw new Error('GitHub PR creation failed');
        }
        return {
          number: 77,
          htmlUrl: 'https://github.com/acme/checkout-api/pull/77',
          state: 'OPEN' as const,
        };
      }),
    } as unknown as GitHubClient;

    const remediationPrService = createRemediationPrService({
      aiStore: db,
      prStore: db,
      githubClient: mockGitHubClient,
    });

    const app = createApp({
      auth: { authService, config: TEST_AUTH_CONFIG },
      organizations: {
        organizationService,
        remediationPrService,
        authService,
        authConfig: TEST_AUTH_CONFIG,
      },
    });

    const alice = await authService.register({
      email: 'alice-pr@vibeshield.dev',
      displayName: 'Alice',
      password: 'StrongPassword123!',
    });
    const bob = await authService.register({
      email: 'bob-pr@vibeshield.dev',
      displayName: 'Bob',
      password: 'StrongPassword123!',
    });

    const orgA = await db.createOrganization({
      name: 'Org A',
      slug: 'org-a-pr',
      createdByUserId: alice.id,
    });
    await db.createMembership({
      organizationId: orgA.id,
      userId: alice.id,
      role: options.role ?? 'MEMBER',
      status: 'ACTIVE',
    });

    const orgB = await db.createOrganization({
      name: 'Org B',
      slug: 'org-b-pr',
      createdByUserId: bob.id,
    });
    await db.createMembership({
      organizationId: orgB.id,
      userId: bob.id,
      role: 'OWNER',
      status: 'ACTIVE',
    });

    const aliceLogin = await authService.login({
      email: 'alice-pr@vibeshield.dev',
      password: 'StrongPassword123!',
    });
    const bobLogin = await authService.login({
      email: 'bob-pr@vibeshield.dev',
      password: 'StrongPassword123!',
    });

    const projectId = randomBytes(12).toString('hex');
    const findingId = randomBytes(12).toString('hex');
    const suggestionId = randomBytes(12).toString('hex');
    const instId = randomBytes(12).toString('hex');
    const connId = randomBytes(12).toString('hex');
    const now = new Date();

    db.findings.set(findingId, {
      id: findingId,
      organizationId: orgA.id,
      projectId,
      branchKey: 'main',
      fingerprint: 'a'.repeat(64),
      scanner: { scannerName: 'semgrep', scannerVersion: '1.99.0' },
      ruleId: 'sql-injection',
      category: FindingCategoryValue.SAST,
      severity: Severity.CRITICAL,
      confidence: FindingConfidenceValue.HIGH,
      title: 'SQL Injection',
      description: 'Unsanitized query',
      cweIds: ['CWE-89'],
      cveIds: [],
      references: [],
      location: {
        filePath: 'src/db.ts',
        startLine: 1,
        endLine: 1,
        startColumn: 1,
        endColumn: 40,
      },
      evidence: { redactedExcerpt: ORIGINAL_FILE, digestSha256: 'b'.repeat(64) },
      firstDetectedScanId: randomBytes(12).toString('hex'),
      latestScanId: randomBytes(12).toString('hex'),
      firstSeenAt: now,
      lastSeenAt: now,
      status: FindingStatusValue.OPEN,
      resolvedAt: null,
      createdAt: now,
      updatedAt: now,
    });

    const status = options.suggestionStatus ?? 'APPROVED';
    db.suggestions.set(suggestionId, {
      id: suggestionId,
      organizationId: orgA.id,
      projectId,
      findingId,
      analysisId: null,
      requestedByUserId: alice.id,
      provider: 'openai',
      model: 'gpt-4o-mini',
      status,
      patchVersion: 1,
      approvedPatchVersion: status === 'APPROVED' ? 1 : null,
      structuredPatch: {
        version: 1,
        generatedAt: now.toISOString(),
        baseRef: 'main',
        files: [
          {
            filePath: 'src/db.ts',
            operation: 'MODIFY',
            expectedBaseSha256: BASE_SHA256,
            originalSnippet: ORIGINAL_FILE,
            proposedSnippet:
              'const sql = db.prepare("SELECT * FROM users WHERE id = ?", [req.query.id]);',
            unifiedDiff: '@@ -1 +1 @@\n-raw\n+prepared',
            explanation: 'Use parameterized query',
          },
        ],
      },
      title: 'Parameterize SQL query',
      explanation: 'Replace raw concatenation with bound query parameters.',
      proposedChanges: '- raw\n+ prepared',
      affectedFiles: ['src/db.ts'],
      validationInstructions: ['Run SQLi tests'],
      evidenceReferences: ['src/db.ts:1'],
      missingEvidence: [],
      confidence: 'HIGH',
      confidenceExplanation: 'Direct evidence',
      reviewedByUserId: status === 'APPROVED' ? alice.id : null,
      reviewedAt: status === 'APPROVED' ? now.toISOString() : null,
      reviewNote: null,
      createdAt: now.toISOString(),
      updatedAt: now.toISOString(),
    });

    db.installations.set(`${orgA.id}:${instId}`, {
      id: instId,
      githubInstallationId: 9001,
      status: 'ACTIVE',
      grantedPermissions,
    });

    db.connections.set(`${orgA.id}:${projectId}`, {
      id: connId,
      installationRecordId: instId,
      githubInstallationId: 9001,
      githubRepositoryId: 5001,
      ownerLogin: 'acme',
      repoName: 'checkout-api',
      fullName: 'acme/checkout-api',
      defaultBranch: 'main',
      repositoryAccessState: 'CONNECTED',
      installationAvailability: 'ACTIVE',
    });

    return {
      app,
      db,
      orgA,
      orgB,
      projectId,
      findingId,
      suggestionId,
      instId,
      aliceToken: aliceLogin.accessToken,
      bobToken: bobLogin.accessToken,
      mockGitHubClient,
    };
  }

  it('reports read-only capability and rejects create-pr with 403 when write permissions are missing', async () => {
    const { app, orgA, projectId, findingId, suggestionId, aliceToken } = await setup({
      grantedPermissions: { contents: 'read', metadata: 'read' },
    });

    const capRes = await request(app)
      .get(
        `/api/v1/organizations/${orgA.id}/projects/${projectId}/findings/${findingId}/ai/github-capability`
      )
      .set('Authorization', `Bearer ${aliceToken}`);
    expect(capRes.status).toBe(200);
    expect(capRes.body.capability.writeSupported).toBe(false);

    const prRes = await request(app)
      .post(
        `/api/v1/organizations/${orgA.id}/projects/${projectId}/findings/${findingId}/ai/suggestions/${suggestionId}/create-pr`
      )
      .set('Authorization', `Bearer ${aliceToken}`)
      .send({ patchVersion: 1 });
    expect(prRes.status).toBe(403);
  });

  it('enforces OWNER/ADMIN RBAC for permission upgrades and cross-organization isolation', async () => {
    const { app, orgA, orgB, projectId, findingId, suggestionId, instId, aliceToken, bobToken } =
      await setup({ role: 'MEMBER' });

    const memberUpgrade = await request(app)
      .post(`/api/v1/organizations/${orgA.id}/github/installations/${instId}/upgrade-permissions`)
      .set('Authorization', `Bearer ${aliceToken}`)
      .send({});
    expect(memberUpgrade.status).toBe(403);

    const crossOrg = await request(app)
      .post(
        `/api/v1/organizations/${orgA.id}/projects/${projectId}/findings/${findingId}/ai/suggestions/${suggestionId}/create-pr`
      )
      .set('Authorization', `Bearer ${bobToken}`)
      .send({ patchVersion: 1 });
    expect([403, 404]).toContain(crossOrg.status);

    const crossFinding = await request(app)
      .get(
        `/api/v1/organizations/${orgB.id}/projects/${projectId}/findings/${findingId}/ai/github-capability`
      )
      .set('Authorization', `Bearer ${bobToken}`);
    expect(crossFinding.status).toBe(404);
  });

  it('rejects stale file hash before creating any branch or commit, and revokes token', async () => {
    const { app, db, orgA, projectId, findingId, suggestionId, aliceToken, mockGitHubClient } =
      await setup({
        liveFileContent: 'const sql = "modified file on main";',
      });

    const res = await request(app)
      .post(
        `/api/v1/organizations/${orgA.id}/projects/${projectId}/findings/${findingId}/ai/suggestions/${suggestionId}/create-pr`
      )
      .set('Authorization', `Bearer ${aliceToken}`)
      .send({ patchVersion: 1 });

    expect(res.status).toBe(409);
    expect(mockGitHubClient.createBranchRef).not.toHaveBeenCalled();
    expect(mockGitHubClient.createRemediationCommit).not.toHaveBeenCalled();
    expect(mockGitHubClient.revokeInstallationAccessToken).toHaveBeenCalledWith(
      'ghs_ephemeral_remediation_token'
    );
    expect(db.auditLogs.some((l) => l.action === 'STALE_CONTENT_REJECTED')).toBe(true);
  });

  it('creates dedicated remediation branch, atomic commit, and PR idempotently without resolving finding', async () => {
    const { app, db, orgA, projectId, findingId, suggestionId, aliceToken, mockGitHubClient } =
      await setup({ role: 'MEMBER' });

    const expectedBranch = buildRemediationBranchName(findingId, 1, suggestionId);
    expect(expectedBranch).not.toBe('main');

    const first = await request(app)
      .post(
        `/api/v1/organizations/${orgA.id}/projects/${projectId}/findings/${findingId}/ai/suggestions/${suggestionId}/create-pr`
      )
      .set('Authorization', `Bearer ${aliceToken}`)
      .send({ patchVersion: 1, baseBranch: 'main' });

    expect(first.status).toBe(201);
    expect(first.body.created).toBe(true);
    expect(first.body.pullRequest).toMatchObject({
      remediationBranch: expectedBranch,
      baseBranch: 'main',
      commitSha: 'b'.repeat(40),
      pullRequestNumber: 77,
      pullRequestState: 'OPEN',
      status: 'PR_OPENED',
    });

    // Duplicate call is idempotent — does not create a second branch/commit/PR
    const second = await request(app)
      .post(
        `/api/v1/organizations/${orgA.id}/projects/${projectId}/findings/${findingId}/ai/suggestions/${suggestionId}/create-pr`
      )
      .set('Authorization', `Bearer ${aliceToken}`)
      .send({ patchVersion: 1, baseBranch: 'main' });

    expect(second.status).toBe(200);
    expect(second.body.created).toBe(false);
    expect(mockGitHubClient.createBranchRef).toHaveBeenCalledTimes(1);
    expect(mockGitHubClient.createPullRequest).toHaveBeenCalledTimes(1);
    expect(mockGitHubClient.revokeInstallationAccessToken).toHaveBeenCalledTimes(1);

    // Finding remains OPEN
    expect(db.findings.get(findingId)!.status).toBe(FindingStatusValue.OPEN);

    const actions = db.auditLogs.map((l) => l.action);
    expect(actions).toContain('REMEDIATION_BRANCH_CREATED');
    expect(actions).toContain('REMEDIATION_COMMIT_CREATED');
    expect(actions).toContain('REMEDIATION_PR_CREATED');
  });

  it('records FAILED metadata and audit event if PR creation fails after commit', async () => {
    const { app, db, orgA, projectId, findingId, suggestionId, aliceToken } = await setup({
      failPrCreation: true,
    });

    const res = await request(app)
      .post(
        `/api/v1/organizations/${orgA.id}/projects/${projectId}/findings/${findingId}/ai/suggestions/${suggestionId}/create-pr`
      )
      .set('Authorization', `Bearer ${aliceToken}`)
      .send({ patchVersion: 1 });

    expect(res.status).toBe(500);
    const listRes = await request(app)
      .get(
        `/api/v1/organizations/${orgA.id}/projects/${projectId}/findings/${findingId}/ai/pull-requests`
      )
      .set('Authorization', `Bearer ${aliceToken}`);
    expect(listRes.status).toBe(200);
    expect(listRes.body.pullRequests[0].status).toBe('FAILED');
    expect(db.auditLogs.some((l) => l.action === 'REMEDIATION_PR_FAILED')).toBe(true);
  });
});
