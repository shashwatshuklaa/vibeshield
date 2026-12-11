import { randomBytes } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import type {
  OrganizationRole,
  PublicScanFindingOccurrenceRecord,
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
import type { FindingService } from '../modules/findings/finding.service.js';
import { FindingError } from '../modules/findings/finding.types.js';

interface InMemorySessionRecord {
  id: string;
  userId: string;
  refreshTokenHash: string;
  previousRefreshTokenHash: string | null;
  expiresAt: Date;
  revokedAt: Date | null;
  lastUsedAt: Date | null;
}

class InMemoryFindingTestDatabase implements AuthStore, OrganizationStore {
  public readonly users = new Map<string, StoredUserWithPassword>();
  public readonly sessions = new Map<string, InMemorySessionRecord>();
  public organizations = new Map<string, PublicOrganization>();
  public memberships = new Map<string, StoredMembershipRecord>();

  private getOrgsMap(_tx?: OrganizationTransactionContext): Map<string, PublicOrganization> {
    return this.organizations;
  }
  private getMembershipsMap(
    _tx?: OrganizationTransactionContext
  ): Map<string, StoredMembershipRecord> {
    return this.memberships;
  }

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
  async findUserWithPasswordByEmail(email: string): Promise<StoredUserWithPassword | null> {
    for (const u of this.users.values()) {
      if (u.email === email.toLowerCase()) return u;
    }
    return null;
  }
  async findActiveUserById(userId: string): Promise<PublicUser | null> {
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
      previousRefreshTokenHash: null,
      expiresAt: input.expiresAt,
      revokedAt: null,
      lastUsedAt: input.lastUsedAt,
    });
    return { id, userId: input.userId };
  }
  async rotateSession() {
    return null;
  }
  async recordRotatedToken() {
    return;
  }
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
  async revokeSessionByTokenHash(tokenHash: string, revokedAt: Date) {
    for (const s of this.sessions.values()) {
      if (s.refreshTokenHash === tokenHash) s.revokedAt = revokedAt;
    }
  }
  async revokeAllUserSessions(userId: string, revokedAt: Date) {
    for (const s of this.sessions.values()) {
      if (s.userId === userId) s.revokedAt = revokedAt;
    }
  }
  async withTransaction<T>(fn: (tx: OrganizationTransactionContext) => Promise<T>): Promise<T> {
    return await fn({} as OrganizationTransactionContext);
  }
  async acquireOrganizationLock(): Promise<boolean> {
    return true;
  }
  async createOrganization(
    input: { name: string; slug: string; createdByUserId: string },
    tx?: OrganizationTransactionContext
  ): Promise<PublicOrganization> {
    const id = randomBytes(12).toString('hex');
    const org: PublicOrganization = {
      id,
      name: input.name,
      slug: input.slug,
      createdByUserId: input.createdByUserId,
      createdAt: new Date(),
      updatedAt: new Date(),
    };
    this.getOrgsMap(tx).set(id, org);
    return org;
  }
  async findOrganizationById(organizationId: string) {
    return this.organizations.get(organizationId) ?? null;
  }
  async findOrganizationBySlug(slug: string) {
    for (const o of this.organizations.values()) {
      if (o.slug === slug) return o;
    }
    return null;
  }
  async listOrganizationsForUser(userId: string): Promise<OrganizationSummary[]> {
    const result: OrganizationSummary[] = [];
    for (const m of this.memberships.values()) {
      if (m.userId === userId && m.status === 'ACTIVE') {
        const o = this.organizations.get(m.organizationId);
        if (o) result.push({ ...o, role: m.role });
      }
    }
    return result;
  }
  async updateOrganizationName(
    organizationId: string,
    name: string,
    tx?: OrganizationTransactionContext
  ) {
    const org = this.getOrgsMap(tx).get(organizationId);
    if (!org) return null;
    org.name = name;
    return org;
  }
  async deleteOrganizationById(organizationId: string, tx?: OrganizationTransactionContext) {
    return this.getOrgsMap(tx).delete(organizationId);
  }
  async createMembership(
    input: {
      organizationId: string;
      userId: string;
      role: OrganizationRole;
      status: 'ACTIVE' | 'INVITED' | 'SUSPENDED';
    },
    tx?: OrganizationTransactionContext
  ): Promise<StoredMembershipRecord> {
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
    this.getMembershipsMap(tx).set(id, rec);
    return rec;
  }
  async findMembership(
    organizationId: string,
    userId: string,
    tx?: OrganizationTransactionContext
  ) {
    for (const m of this.getMembershipsMap(tx).values()) {
      if (m.organizationId === organizationId && m.userId === userId) return m;
    }
    return null;
  }
  async findActiveMembership(
    organizationId: string,
    userId: string,
    tx?: OrganizationTransactionContext
  ) {
    const m = await this.findMembership(organizationId, userId, tx);
    if (!m || m.status !== 'ACTIVE') return null;
    return m;
  }
  async findAuthorizedMembership(
    organizationId: string,
    userId: string
  ): Promise<AuthorizedOrganizationMembership | null> {
    const org = this.organizations.get(organizationId);
    if (!org) return null;
    const m = await this.findMembership(organizationId, userId);
    if (!m || m.status !== 'ACTIVE') return null;
    return { organization: org, membership: m };
  }
  async listMembersWithUsers(organizationId: string): Promise<OrganizationMemberView[]> {
    const result: OrganizationMemberView[] = [];
    for (const m of this.memberships.values()) {
      if (m.organizationId === organizationId) {
        const u = this.users.get(m.userId);
        if (u) {
          result.push({
            membershipId: m.id,
            userId: u.id,
            email: u.email,
            displayName: u.displayName,
            role: m.role,
            status: m.status,
            createdAt: m.createdAt,
            updatedAt: m.updatedAt,
          });
        }
      }
    }
    return result;
  }
  async updateMembershipRole(
    organizationId: string,
    userId: string,
    role: OrganizationRole,
    tx?: OrganizationTransactionContext
  ) {
    const m = await this.findMembership(organizationId, userId, tx);
    if (!m) return null;
    m.role = role;
    return m;
  }
  async removeMembership(
    organizationId: string,
    userId: string,
    tx?: OrganizationTransactionContext
  ) {
    const m = await this.findMembership(organizationId, userId, tx);
    if (!m) return false;
    return this.getMembershipsMap(tx).delete(m.id);
  }
  async removeAllMembershipsForOrganization(
    organizationId: string,
    tx?: OrganizationTransactionContext
  ) {
    for (const [k, v] of this.getMembershipsMap(tx).entries()) {
      if (v.organizationId === organizationId) this.getMembershipsMap(tx).delete(k);
    }
  }
  async countActiveOwners(organizationId: string, tx?: OrganizationTransactionContext) {
    let count = 0;
    for (const m of this.getMembershipsMap(tx).values()) {
      if (m.organizationId === organizationId && m.role === 'OWNER' && m.status === 'ACTIVE') {
        count += 1;
      }
    }
    return count;
  }
  async findActiveUserSummaryById(userId: string): Promise<StoredUserSummary | null> {
    const u = this.users.get(userId);
    if (!u || u.status !== 'ACTIVE') return null;
    return { id: u.id, email: u.email, displayName: u.displayName, status: u.status };
  }
  async findActiveUserSummaryByEmail(email: string): Promise<StoredUserSummary | null> {
    for (const u of this.users.values()) {
      if (u.email === email.toLowerCase() && u.status === 'ACTIVE') {
        return { id: u.id, email: u.email, displayName: u.displayName, status: u.status };
      }
    }
    return null;
  }
}

const TEST_AUTH_CONFIG: AuthRuntimeConfig = {
  jwtAccessSecret: 'test_findings_jwt_access_secret_32_chars_min',
  jwtAccessTtl: '15m',
  jwtAccessTtlSeconds: 900,
  jwtIssuer: 'vibeshield-api',
  jwtAudience: 'vibeshield-clients',
  refreshTokenTtlSeconds: 7 * 24 * 60 * 60,
  isProduction: false,
  cookiePath: '/api/v1/auth',
  cookieSameSite: 'lax',
};

function makeSampleFinding(
  overrides: Partial<PublicVulnerabilityFindingRecord> = {}
): PublicVulnerabilityFindingRecord {
  const now = new Date('2026-12-01T00:00:00.000Z');
  return {
    id: randomBytes(12).toString('hex'),
    organizationId: randomBytes(12).toString('hex'),
    projectId: randomBytes(12).toString('hex'),
    branchKey: 'main',
    fingerprint: 'a'.repeat(64),
    scanner: { scannerName: 'semgrep', scannerVersion: '1.99.0' },
    ruleId: 'javascript.lang.security.audit.sqli',
    category: FindingCategoryValue.SAST,
    severity: Severity.HIGH,
    confidence: FindingConfidenceValue.HIGH,
    title: 'Potential SQL injection',
    description: 'Untrusted input reaches SQL query.',
    cweIds: ['CWE-89'],
    cveIds: [],
    references: ['https://example.com/sqli'],
    location: {
      filePath: 'src/db.ts',
      startLine: 12,
      endLine: 14,
      startColumn: 3,
      endColumn: 24,
    },
    evidence: {
      redactedExcerpt: 'db.query(userInput)',
      digestSha256: 'b'.repeat(64),
    },
    firstDetectedScanId: randomBytes(12).toString('hex'),
    latestScanId: randomBytes(12).toString('hex'),
    firstSeenAt: now,
    lastSeenAt: now,
    status: FindingStatusValue.OPEN,
    resolvedAt: null,
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

function makeSampleOccurrence(
  overrides: Partial<PublicScanFindingOccurrenceRecord> = {}
): PublicScanFindingOccurrenceRecord {
  const now = new Date('2026-12-01T00:00:00.000Z');
  return {
    id: randomBytes(12).toString('hex'),
    organizationId: randomBytes(12).toString('hex'),
    projectId: randomBytes(12).toString('hex'),
    scanId: randomBytes(12).toString('hex'),
    findingId: randomBytes(12).toString('hex'),
    attemptCount: 1,
    commitSha: 'c'.repeat(40),
    fingerprint: 'a'.repeat(64),
    scanner: { scannerName: 'semgrep', scannerVersion: '1.99.0' },
    ruleId: 'javascript.lang.security.audit.sqli',
    category: FindingCategoryValue.SAST,
    severity: Severity.HIGH,
    confidence: FindingConfidenceValue.HIGH,
    title: 'Potential SQL injection',
    cweIds: ['CWE-89'],
    cveIds: [],
    location: {
      filePath: 'src/db.ts',
      startLine: 12,
      endLine: 14,
      startColumn: 3,
      endColumn: 24,
    },
    evidence: {
      redactedExcerpt: 'db.query(userInput)',
      digestSha256: 'b'.repeat(64),
    },
    detectedAt: now,
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

async function setupHarness(
  findingServiceOverrides: Partial<FindingService> = {},
  role: OrganizationRole = 'MEMBER'
) {
  const db = new InMemoryFindingTestDatabase();
  const authService = createAuthService({ config: TEST_AUTH_CONFIG, store: db });
  const orgService = createOrganizationService({ store: db });

  const email = `user-${randomBytes(4).toString('hex')}@example.com`;
  const password = 'StrongPassword123!';
  const user = await authService.register({
    email,
    displayName: 'Test User',
    password,
  });

  const org = await db.createOrganization({
    name: 'Test Org',
    slug: `test-org-${randomBytes(4).toString('hex')}`,
    createdByUserId: user.id,
  });
  await db.createMembership({
    organizationId: org.id,
    userId: user.id,
    role,
    status: 'ACTIVE',
  });

  const projectId = randomBytes(12).toString('hex');
  const findingId = randomBytes(12).toString('hex');
  const scanId = randomBytes(12).toString('hex');

  const findingService: FindingService = {
    listProjectFindings: vi.fn(async () => ({
      findings: [makeSampleFinding({ id: findingId, organizationId: org.id, projectId })],
      pagination: { page: 1, limit: 20, total: 1, totalPages: 1 },
    })),
    getFindingById: vi.fn(async () =>
      makeSampleFinding({ id: findingId, organizationId: org.id, projectId })
    ),
    updateFindingStatus: vi.fn(async (_actor, _orgId, _projId, _fId, input) =>
      makeSampleFinding({
        id: findingId,
        organizationId: org.id,
        projectId,
        status: input.status,
        resolvedAt: input.status === 'RESOLVED' ? new Date() : null,
      })
    ),
    listScanOccurrences: vi.fn(async () => ({
      occurrences: [makeSampleOccurrence({ organizationId: org.id, projectId, scanId, findingId })],
      pagination: { page: 1, limit: 20, total: 1, totalPages: 1 },
    })),
    ...findingServiceOverrides,
  };

  const app = createApp({
    authConfig: TEST_AUTH_CONFIG,
    auth: { authService, config: TEST_AUTH_CONFIG },
    organizations: {
      organizationService: orgService,
      authService,
      authConfig: TEST_AUTH_CONFIG,
    },
    findingService,
  });

  const loginRes = await request(app).post('/api/v1/auth/login').send({ email, password });
  expect(loginRes.status).toBe(200);
  const accessToken = loginRes.body.accessToken as string;

  return {
    app,
    db,
    accessToken,
    orgId: org.id,
    projectId,
    findingId,
    scanId,
    findingService,
  };
}

describe('Public Findings & Triage API — Unit Tests (mocked service)', () => {
  it('enforces authentication on all finding and scan-occurrence endpoints', async () => {
    const { app, orgId, projectId, findingId, scanId } = await setupHarness();
    const base = `/api/v1/organizations/${orgId}/projects/${projectId}`;

    expect((await request(app).get(`${base}/findings`)).status).toBe(401);
    expect((await request(app).get(`${base}/findings/${findingId}`)).status).toBe(401);
    expect(
      (
        await request(app)
          .patch(`${base}/findings/${findingId}/status`)
          .send({ status: 'DISMISSED' })
      ).status
    ).toBe(401);
    expect((await request(app).get(`${base}/scans/${scanId}/findings`)).status).toBe(401);
  });

  it('validates route identifiers, strict query filters, and triage payloads', async () => {
    const { app, accessToken, orgId, projectId, findingId, scanId } = await setupHarness();
    const base = `/api/v1/organizations/${orgId}/projects/${projectId}`;

    const badProject = await request(app)
      .get(`/api/v1/organizations/${orgId}/projects/not-an-objectid/findings`)
      .set('Authorization', `Bearer ${accessToken}`);
    expect(badProject.status).toBe(400);
    expect(badProject.body.error.code).toBe('VALIDATION_ERROR');

    const badFindingId = await request(app)
      .get(`${base}/findings/not-an-objectid`)
      .set('Authorization', `Bearer ${accessToken}`);
    expect(badFindingId.status).toBe(400);

    const badQuery = await request(app)
      .get(`${base}/findings?unknownParam=1`)
      .set('Authorization', `Bearer ${accessToken}`);
    expect(badQuery.status).toBe(400);

    const badStatusBody = await request(app)
      .patch(`${base}/findings/${findingId}/status`)
      .set('Authorization', `Bearer ${accessToken}`)
      .send({ status: 'INVALID_STATUS' });
    expect(badStatusBody.status).toBe(400);

    const extraFieldBody = await request(app)
      .patch(`${base}/findings/${findingId}/status`)
      .set('Authorization', `Bearer ${accessToken}`)
      .send({ status: 'DISMISSED', organizationId: orgId });
    expect(extraFieldBody.status).toBe(400);

    const badScanQuery = await request(app)
      .get(`${base}/scans/${scanId}/findings?unknown=true`)
      .set('Authorization', `Bearer ${accessToken}`);
    expect(badScanQuery.status).toBe(400);
  });

  it('lists project findings with filters, gets finding detail, updates triage status, and lists scan occurrences', async () => {
    const { app, accessToken, orgId, projectId, findingId, scanId, findingService } =
      await setupHarness();
    const base = `/api/v1/organizations/${orgId}/projects/${projectId}`;

    const listRes = await request(app)
      .get(
        `${base}/findings?branch=main&status=OPEN&severity=HIGH&category=SAST&scannerName=semgrep&page=2&limit=10`
      )
      .set('Authorization', `Bearer ${accessToken}`);
    expect(listRes.status).toBe(200);
    expect(listRes.body.findings).toHaveLength(1);
    expect(findingService.listProjectFindings).toHaveBeenCalledWith(orgId, projectId, {
      branch: 'main',
      status: 'OPEN',
      severity: 'HIGH',
      category: 'SAST',
      scannerName: 'semgrep',
      page: 2,
      limit: 10,
    });

    const getRes = await request(app)
      .get(`${base}/findings/${findingId}`)
      .set('Authorization', `Bearer ${accessToken}`);
    expect(getRes.status).toBe(200);
    expect(getRes.body.finding.id).toBe(findingId);

    const triageRes = await request(app)
      .patch(`${base}/findings/${findingId}/status`)
      .set('Authorization', `Bearer ${accessToken}`)
      .send({ status: 'RESOLVED' });
    expect(triageRes.status).toBe(200);
    expect(triageRes.body.finding.status).toBe('RESOLVED');
    expect(triageRes.body.finding.resolvedAt).toBeTruthy();

    const occRes = await request(app)
      .get(`${base}/scans/${scanId}/findings?severity=HIGH&category=SAST`)
      .set('Authorization', `Bearer ${accessToken}`);
    expect(occRes.status).toBe(200);
    expect(occRes.body.occurrences).toHaveLength(1);
    expect(occRes.body.occurrences[0].scanId).toBe(scanId);
  });

  it('propagates 404 FINDING_NOT_FOUND and SCAN_NOT_FOUND cleanly', async () => {
    const { app, accessToken, orgId, projectId, findingId, scanId } = await setupHarness({
      getFindingById: vi.fn(async () => {
        throw new FindingError(404, 'FINDING_NOT_FOUND', 'Finding not found');
      }),
      updateFindingStatus: vi.fn(async () => {
        throw new FindingError(404, 'FINDING_NOT_FOUND', 'Finding not found');
      }),
      listScanOccurrences: vi.fn(async () => {
        throw new FindingError(404, 'SCAN_NOT_FOUND', 'Scan not found');
      }),
    });
    const base = `/api/v1/organizations/${orgId}/projects/${projectId}`;

    expect(
      (
        await request(app)
          .get(`${base}/findings/${findingId}`)
          .set('Authorization', `Bearer ${accessToken}`)
      ).status
    ).toBe(404);
    expect(
      (
        await request(app)
          .patch(`${base}/findings/${findingId}/status`)
          .set('Authorization', `Bearer ${accessToken}`)
          .send({ status: 'DISMISSED' })
      ).status
    ).toBe(404);
    expect(
      (
        await request(app)
          .get(`${base}/scans/${scanId}/findings`)
          .set('Authorization', `Bearer ${accessToken}`)
      ).status
    ).toBe(404);
  });

  it('enforces RBAC: VIEWER can read findings and scan occurrences but cannot triage finding status', async () => {
    const { app, accessToken, orgId, projectId, findingId, scanId, findingService } =
      await setupHarness({}, 'VIEWER');
    const base = `/api/v1/organizations/${orgId}/projects/${projectId}`;

    expect(
      (await request(app).get(`${base}/findings`).set('Authorization', `Bearer ${accessToken}`))
        .status
    ).toBe(200);
    expect(
      (
        await request(app)
          .get(`${base}/findings/${findingId}`)
          .set('Authorization', `Bearer ${accessToken}`)
      ).status
    ).toBe(200);
    expect(
      (
        await request(app)
          .get(`${base}/scans/${scanId}/findings`)
          .set('Authorization', `Bearer ${accessToken}`)
      ).status
    ).toBe(200);

    const triageRes = await request(app)
      .patch(`${base}/findings/${findingId}/status`)
      .set('Authorization', `Bearer ${accessToken}`)
      .send({ status: 'FALSE_POSITIVE' });
    expect(triageRes.status).toBe(403);
    expect(triageRes.body.error.code).toBe('FORBIDDEN');
    expect(findingService.updateFindingStatus).not.toHaveBeenCalled();
  });
});
