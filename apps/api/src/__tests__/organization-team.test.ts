import { randomBytes } from 'node:crypto';
import express from 'express';
import request from 'supertest';
import { describe, expect, it, vi } from 'vitest';
import type { OrganizationRole } from '@vibeshield/database';
import { createApp } from '../app.js';
import { createInvitationRateLimiter } from '../middlewares/invitation-rate-limit.js';
import {
  createAuthService,
  type AuthStore,
  type StoredSessionRef,
  type StoredUserWithPassword,
} from '../modules/auth/auth.service.js';
import type { AuthRuntimeConfig, PublicUser } from '../modules/auth/auth.types.js';
import { createNoopInvitationDeliveryProvider } from '../modules/organizations/invitation-delivery.js';
import {
  generateInvitationToken,
  hashInvitationToken,
  maskEmailAddress,
  type OrganizationTeamService,
} from '../modules/organizations/organization-team.service.js';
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

interface InMemorySessionRecord {
  id: string;
  userId: string;
  refreshTokenHash: string;
  expiresAt: Date;
  revokedAt: Date | null;
  lastUsedAt: Date | null;
}

class InMemoryTeamAuthDb implements AuthStore, OrganizationStore {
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
}

const TEST_AUTH_CONFIG: AuthRuntimeConfig = {
  jwtAccessSecret: 'unit_team_mgmt_jwt_access_secret_32_characters',
  jwtAccessTtl: '15m',
  jwtAccessTtlSeconds: 900,
  jwtIssuer: 'vibeshield-api',
  jwtAudience: 'vibeshield-clients',
  refreshTokenTtlSeconds: 7 * 24 * 60 * 60,
  isProduction: false,
  cookiePath: '/api/v1/auth',
  cookieSameSite: 'lax',
};

describe('Organization Team & Invitation Management — Unit Tests (Task 112)', () => {
  it('generates high-entropy tokens, hashes deterministically, masks emails, and keeps noop delivery honest', async () => {
    const t1 = generateInvitationToken();
    const t2 = generateInvitationToken();
    expect(t1.rawToken.length).toBeGreaterThanOrEqual(40);
    expect(t1.rawToken).not.toBe(t2.rawToken);
    expect(t1.tokenHash).toMatch(/^[a-f0-9]{64}$/);
    expect(hashInvitationToken(t1.rawToken)).toBe(t1.tokenHash);
    expect(maskEmailAddress('alice.smith@company.com')).toBe('al***@company.com');

    const delivery = await createNoopInvitationDeliveryProvider().sendInvitationEmail({
      toEmail: 'alice@company.com',
      organizationName: 'Acme',
      role: 'MEMBER',
      inviteUrl: 'https://app.vibeshield.local/invitations/accept?token=abc',
      expiresAt: new Date(),
    });
    expect(delivery.delivered).toBe(false);
    expect(delivery.mode).toBe('not_configured');
  });

  it('enforces per-(organizationId, userId) invitation rate limiting', async () => {
    const limiter = createInvitationRateLimiter({ maxRequests: 2, windowMs: 60_000 });
    const app = express();
    app.post(
      '/test',
      (req, _res, next) => {
        req.auth = {
          user: {
            id: 'user-1',
            email: 'a@b.com',
            displayName: 'A',
            status: 'ACTIVE',
            createdAt: new Date(),
          },
          sessionId: 'sess-1',
        };
        req.organizationAuth = {
          organization: {
            id: 'org-1',
            name: 'Org',
            slug: 'org',
            createdByUserId: 'user-1',
            createdAt: new Date(),
            updatedAt: new Date(),
          },
          membership: {
            id: 'mem-1',
            organizationId: 'org-1',
            userId: 'user-1',
            role: 'OWNER',
            status: 'ACTIVE',
            createdAt: new Date(),
            updatedAt: new Date(),
          },
        };
        next();
      },
      limiter,
      (_req, res) => {
        res.status(201).json({ ok: true });
      }
    );

    expect((await request(app).post('/test')).status).toBe(201);
    expect((await request(app).post('/test')).status).toBe(201);
    const blocked = await request(app).post('/test');
    expect(blocked.status).toBe(429);
    expect(blocked.headers['retry-after']).toBeDefined();
  });

  it('enforces RBAC and cross-organization isolation on team & invitation endpoints', async () => {
    const db = new InMemoryTeamAuthDb();
    const authService = createAuthService({ store: db, config: TEST_AUTH_CONFIG });
    const organizationService = createOrganizationService({ store: db });

    const mockTeamService: OrganizationTeamService = {
      listMembersPaged: vi.fn(async () => ({
        members: [],
        pagination: { page: 1, limit: 25, total: 0, totalPages: 0 },
      })),
      getMemberById: vi.fn(async () => {
        throw new Error('unused');
      }),
      createInvitation: vi.fn(async () => ({
        invitation: {
          id: 'inv-1',
          organizationId: 'org-1',
          email: 'new@company.com',
          role: 'MEMBER' as const,
          status: 'PENDING' as const,
          invitedByUserId: 'u1',
          expiresAt: new Date().toISOString(),
          lastSentAt: new Date().toISOString(),
          acceptedAt: null,
          revokedAt: null,
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
        },
        delivery: { delivered: false, mode: 'not_configured' as const },
      })),
      listInvitations: vi.fn(async () => ({
        invitations: [],
        pagination: { page: 1, limit: 25, total: 0, totalPages: 0 },
      })),
      resendInvitation: vi.fn(async () => {
        throw new Error('unused');
      }),
      revokeInvitation: vi.fn(async () => {
        throw new Error('unused');
      }),
      inspectInvitation: vi.fn(async () => ({
        organizationName: 'Org A',
        organizationSlug: 'org-a',
        role: 'MEMBER' as const,
        invitedEmailMasked: 'ne***@company.com',
        status: 'PENDING' as const,
        expiresAt: new Date().toISOString(),
      })),
      acceptInvitation: vi.fn(async () => ({
        organizationId: 'org-a',
        membershipId: 'mem-2',
        role: 'MEMBER' as const,
      })),
      listAuditLogs: vi.fn(async () => []),
      recordAuditEvent: vi.fn(async () => undefined),
    };

    const app = createApp({
      auth: { authService, config: TEST_AUTH_CONFIG },
      organizations: {
        organizationService,
        organizationTeamService: mockTeamService,
        authService,
        authConfig: TEST_AUTH_CONFIG,
      },
    });

    const viewer = await authService.register({
      email: 'viewer-team@vibeshield.dev',
      displayName: 'Viewer',
      password: 'StrongPassword123!',
    });
    const outsider = await authService.register({
      email: 'outsider-team@vibeshield.dev',
      displayName: 'Outsider',
      password: 'StrongPassword123!',
    });

    const orgA = await db.createOrganization({
      name: 'Org A',
      slug: 'org-a-team',
      createdByUserId: viewer.id,
    });
    await db.createMembership({
      organizationId: orgA.id,
      userId: viewer.id,
      role: 'VIEWER',
      status: 'ACTIVE',
    });

    const viewerLogin = await authService.login({
      email: 'viewer-team@vibeshield.dev',
      password: 'StrongPassword123!',
    });
    const outsiderLogin = await authService.login({
      email: 'outsider-team@vibeshield.dev',
      password: 'StrongPassword123!',
    });

    // VIEWER cannot create invitations (403)
    const viewerInvite = await request(app)
      .post(`/api/v1/organizations/${orgA.id}/invitations`)
      .set('Authorization', `Bearer ${viewerLogin.accessToken}`)
      .send({ email: 'new@company.com', role: 'MEMBER' });
    expect(viewerInvite.status).toBe(403);

    // VIEWER can read invitations & audit logs
    const viewerList = await request(app)
      .get(`/api/v1/organizations/${orgA.id}/invitations`)
      .set('Authorization', `Bearer ${viewerLogin.accessToken}`);
    expect(viewerList.status).toBe(200);

    // Outsider cannot read Org A members/invitations/audit
    const outsiderRead = await request(app)
      .get(`/api/v1/organizations/${orgA.id}/audit-logs`)
      .set('Authorization', `Bearer ${outsiderLogin.accessToken}`);
    expect([403, 404]).toContain(outsiderRead.status);
  });
});
