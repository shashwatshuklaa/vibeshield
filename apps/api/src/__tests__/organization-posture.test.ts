import { randomBytes } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import type { OrganizationRole } from '@vibeshield/database';
import { ScanLifecycleStatusValue, Severity } from '@vibeshield/types';
import { createApp } from '../app.js';
import {
  createAuthService,
  type AuthStore,
  type StoredSessionRef,
  type StoredUserWithPassword,
} from '../modules/auth/auth.service.js';
import type { AuthRuntimeConfig, PublicUser } from '../modules/auth/auth.types.js';
import { createOrganizationService } from '../modules/organizations/organization.service.js';
import {
  isProjectScanOutdated,
  type OrganizationSecurityPosture,
  type SecurityPostureService,
} from '../modules/organizations/organization-posture.service.js';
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

interface InMemorySessionRecord {
  id: string;
  userId: string;
  refreshTokenHash: string;
  expiresAt: Date;
  revokedAt: Date | null;
  lastUsedAt: Date | null;
}

class InMemoryPostureAuthDb implements AuthStore, OrganizationStore {
  public readonly users = new Map<string, StoredUserWithPassword>();
  public readonly sessions = new Map<string, InMemorySessionRecord>();
  public readonly organizations = new Map<string, PublicOrganization>();
  public readonly memberships = new Map<string, StoredMembershipRecord>();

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
  async findMembership(organizationId: string, userId: string) {
    for (const m of this.memberships.values()) {
      if (m.organizationId === organizationId && m.userId === userId) return m;
    }
    return null;
  }
  async findActiveMembership(organizationId: string, userId: string) {
    const m = await this.findMembership(organizationId, userId);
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
}

const TEST_AUTH_CONFIG: AuthRuntimeConfig = {
  jwtAccessSecret: 'unit_posture_jwt_access_secret_32_characters',
  jwtAccessTtl: '15m',
  jwtAccessTtlSeconds: 900,
  jwtIssuer: 'vibeshield-api',
  jwtAudience: 'vibeshield-clients',
  refreshTokenTtlSeconds: 7 * 24 * 60 * 60,
  isProduction: false,
  cookiePath: '/api/v1/auth',
  cookieSameSite: 'lax',
};

function makePosturePayload(organizationId: string): OrganizationSecurityPosture {
  return {
    organizationId,
    generatedAt: '2026-12-11T00:00:00.000Z',
    limits: {
      maxProjectsEvaluated: 50,
      recentScansLimit: 10,
      outdatedScanThresholdDays: 14,
      projectsTruncated: false,
    },
    summary: {
      totalActiveProjects: 2,
      connectedRepositoriesCount: 1,
      scannedProjectsCount: 1,
      totalOpenFindings: 3,
      criticalAndHighOpen: 2,
      riskLevel: 'CRITICAL',
    },
    openFindingsBySeverity: {
      [Severity.CRITICAL]: 1,
      [Severity.HIGH]: 1,
      [Severity.MEDIUM]: 1,
      [Severity.LOW]: 0,
      [Severity.INFO]: 0,
    },
    openFindingsByCategory: {
      SAST: 2,
      SECRET: 1,
      SCA: 0,
      IAC: 0,
    },
    scanHealth: {
      latestScan: null,
      projectsWithFailedLatestScan: 0,
      projectsWithOutdatedScan: 1,
      projectsWithNoScans: 1,
    },
    projects: [],
    recentScans: [],
  };
}

describe('Organization Security Posture API — Unit Tests', () => {
  async function setup(role: OrganizationRole = 'VIEWER') {
    const db = new InMemoryPostureAuthDb();
    const authService = createAuthService({ store: db, config: TEST_AUTH_CONFIG });
    const organizationService = createOrganizationService({ store: db });
    const getOrganizationSecurityPosture = vi.fn(async (orgId: string) =>
      makePosturePayload(orgId)
    );
    const securityPostureService: SecurityPostureService = {
      getOrganizationSecurityPosture,
    };

    const app = createApp({
      auth: { authService, config: TEST_AUTH_CONFIG },
      organizations: {
        organizationService,
        securityPostureService,
        authService,
        authConfig: TEST_AUTH_CONFIG,
      },
    });

    const user = await authService.register({
      email: 'alice@vibeshield.dev',
      displayName: 'Alice',
      password: 'StrongPassword123!',
    });
    const otherUser = await authService.register({
      email: 'bob@vibeshield.dev',
      displayName: 'Bob',
      password: 'StrongPassword123!',
    });

    const orgA = await db.createOrganization({
      name: 'Org A',
      slug: 'org-a',
      createdByUserId: user.id,
    });
    await db.createMembership({
      organizationId: orgA.id,
      userId: user.id,
      role,
      status: 'ACTIVE',
    });

    const orgB = await db.createOrganization({
      name: 'Org B',
      slug: 'org-b',
      createdByUserId: otherUser.id,
    });
    await db.createMembership({
      organizationId: orgB.id,
      userId: otherUser.id,
      role: 'OWNER',
      status: 'ACTIVE',
    });

    const aliceLogin = await authService.login({
      email: 'alice@vibeshield.dev',
      password: 'StrongPassword123!',
    });
    const bobLogin = await authService.login({
      email: 'bob@vibeshield.dev',
      password: 'StrongPassword123!',
    });

    return {
      app,
      orgA,
      orgB,
      aliceToken: aliceLogin.accessToken,
      bobToken: bobLogin.accessToken,
      getOrganizationSecurityPosture,
    };
  }

  it('rejects unauthenticated requests with 401', async () => {
    const { app, orgA } = await setup();
    const res = await request(app).get(`/api/v1/organizations/${orgA.id}/security-posture`);
    expect(res.status).toBe(401);
  });

  it('enforces organization isolation when a non-member requests another organization posture', async () => {
    const { app, orgB, aliceToken, getOrganizationSecurityPosture } = await setup('OWNER');
    const res = await request(app)
      .get(`/api/v1/organizations/${orgB.id}/security-posture`)
      .set('Authorization', `Bearer ${aliceToken}`);

    expect([403, 404]).toContain(res.status);
    expect(getOrganizationSecurityPosture).not.toHaveBeenCalled();
  });

  it('allows VIEWER and MEMBER to read organization security posture', async () => {
    const viewerCtx = await setup('VIEWER');
    const viewerRes = await request(viewerCtx.app)
      .get(`/api/v1/organizations/${viewerCtx.orgA.id}/security-posture`)
      .set('Authorization', `Bearer ${viewerCtx.aliceToken}`);
    expect(viewerRes.status).toBe(200);
    expect(viewerRes.body.posture.organizationId).toBe(viewerCtx.orgA.id);
    expect(viewerCtx.getOrganizationSecurityPosture).toHaveBeenCalledWith(viewerCtx.orgA.id);

    const memberCtx = await setup('MEMBER');
    const memberRes = await request(memberCtx.app)
      .get(`/api/v1/organizations/${memberCtx.orgA.id}/security-posture`)
      .set('Authorization', `Bearer ${memberCtx.aliceToken}`);
    expect(memberRes.status).toBe(200);
    expect(memberRes.body.posture.summary.totalOpenFindings).toBe(3);
  });

  it('evaluates isProjectScanOutdated accurately across null, active, fresh, and stale scans', () => {
    const cutoff = new Date('2026-12-01T00:00:00Z');
    expect(isProjectScanOutdated(null, cutoff)).toBe(true);
    expect(
      isProjectScanOutdated(
        {
          status: ScanLifecycleStatusValue.IN_PROGRESS,
          queuedAt: new Date('2026-11-01T00:00:00Z'),
        },
        cutoff
      )
    ).toBe(false);
    expect(
      isProjectScanOutdated(
        {
          status: ScanLifecycleStatusValue.COMPLETED,
          queuedAt: new Date('2026-11-01T00:00:00Z'),
          completedAt: new Date('2026-11-20T00:00:00Z'),
        },
        cutoff
      )
    ).toBe(true);
    expect(
      isProjectScanOutdated(
        {
          status: ScanLifecycleStatusValue.COMPLETED,
          queuedAt: new Date('2026-12-05T00:00:00Z'),
          completedAt: new Date('2026-12-05T00:05:00Z'),
        },
        cutoff
      )
    ).toBe(false);
  });
});
