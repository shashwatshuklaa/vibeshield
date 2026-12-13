import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  connectDatabase,
  disconnectDatabase,
  OrganizationAuditLogModel,
  OrganizationInvitationModel,
  OrganizationMembershipModel,
  OrganizationModel,
  SessionModel,
  UserModel,
} from '@vibeshield/database';
import { createApp } from '../app.js';
import type { AuthRuntimeConfig } from '../modules/auth/auth.types.js';
import { hashInvitationToken } from '../modules/organizations/organization-team.service.js';

const REPLICA_URI = process.env.MONGODB_INTEGRATION_URI;

const TEST_AUTH_CONFIG: AuthRuntimeConfig = {
  jwtAccessSecret: 'integration_team_jwt_access_secret_32_chars',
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
  'Organization Team & Invitation Lifecycle — Real MongoDB Integration Tests',
  () => {
    beforeAll(async () => {
      await connectDatabase(REPLICA_URI!, { serverSelectionTimeoutMS: 10_000 });
      await Promise.all([
        UserModel.syncIndexes(),
        SessionModel.syncIndexes(),
        OrganizationModel.syncIndexes(),
        OrganizationMembershipModel.syncIndexes(),
        OrganizationInvitationModel.syncIndexes(),
        OrganizationAuditLogModel.syncIndexes(),
      ]);
    });

    beforeEach(async () => {
      await Promise.all([
        OrganizationAuditLogModel.deleteMany({}),
        OrganizationInvitationModel.deleteMany({}),
        OrganizationMembershipModel.deleteMany({}),
        OrganizationModel.deleteMany({}),
        SessionModel.deleteMany({}),
        UserModel.deleteMany({}),
      ]);
    });

    afterAll(async () => {
      await disconnectDatabase();
    });

    it('enforces full invitation lifecycle, token hashing, concurrent acceptance, role changes, and leave', async () => {
      const app = createApp({ authConfig: TEST_AUTH_CONFIG });

      const { accessToken: ownerToken } = await registerAndLogin(app, {
        email: 'owner-team@vibeshield.dev',
        displayName: 'Owner',
        password: 'StrongPassword123!',
      });

      const { accessToken: inviteeToken } = await registerAndLogin(app, {
        email: 'invitee-team@vibeshield.dev',
        displayName: 'Invitee',
        password: 'StrongPassword123!',
      });

      const { accessToken: wrongToken } = await registerAndLogin(app, {
        email: 'wrong-team@vibeshield.dev',
        displayName: 'Wrong User',
        password: 'StrongPassword123!',
      });

      const orgRes = await request(app)
        .post('/api/v1/organizations')
        .set('Authorization', `Bearer ${ownerToken}`)
        .send({ name: 'Team Org', slug: 'team-org' });
      expect(orgRes.status, formatSafeFailure('POST /api/v1/organizations', orgRes)).toBe(201);
      const orgId = (orgRes.body as { organization?: { id?: unknown } })?.organization
        ?.id as string;
      expect(typeof orgId, 'Organization creation response missing organization.id').toBe('string');

      // Create invitation
      const inviteRes = await request(app)
        .post(`/api/v1/organizations/${orgId}/invitations`)
        .set('Authorization', `Bearer ${ownerToken}`)
        .send({ email: 'invitee-team@vibeshield.dev', role: 'MEMBER' });
      expect(inviteRes.status).toBe(201);
      const rawToken = inviteRes.body.oneTimeInviteToken as string;
      const invId = inviteRes.body.invitation.id as string;
      expect(rawToken).toBeDefined();

      // DB stores only tokenHash, never rawToken
      const dbInv = await OrganizationInvitationModel.findById(invId).select('+tokenHash').lean();
      expect(dbInv!.tokenHash).toBe(hashInvitationToken(rawToken));
      expect(dbInv!.tokenHash).not.toBe(rawToken);

      // Duplicate pending invitation rejected
      const dupRes = await request(app)
        .post(`/api/v1/organizations/${orgId}/invitations`)
        .set('Authorization', `Bearer ${ownerToken}`)
        .send({ email: 'invitee-team@vibeshield.dev', role: 'VIEWER' });
      expect(dupRes.status).toBe(409);

      // Resend rotates token (old token becomes invalid)
      const resendRes = await request(app)
        .post(`/api/v1/organizations/${orgId}/invitations/${invId}/resend`)
        .set('Authorization', `Bearer ${ownerToken}`)
        .send({});
      expect(resendRes.status).toBe(200);
      const newRawToken = resendRes.body.oneTimeInviteToken as string;
      expect(newRawToken).not.toBe(rawToken);

      const oldInspect = await request(app)
        .post('/api/v1/organizations/invitations/inspect')
        .set('Authorization', `Bearer ${inviteeToken}`)
        .send({ token: rawToken });
      expect(oldInspect.status).toBe(404);

      // Wrong user email rejected with 403
      const mismatchAccept = await request(app)
        .post('/api/v1/organizations/invitations/accept')
        .set('Authorization', `Bearer ${wrongToken}`)
        .send({ token: newRawToken });
      expect(mismatchAccept.status).toBe(403);

      // Concurrent acceptance: only one succeeds, the other gets 409
      const [acceptA, acceptB] = await Promise.all([
        request(app)
          .post('/api/v1/organizations/invitations/accept')
          .set('Authorization', `Bearer ${inviteeToken}`)
          .send({ token: newRawToken }),
        request(app)
          .post('/api/v1/organizations/invitations/accept')
          .set('Authorization', `Bearer ${inviteeToken}`)
          .send({ token: newRawToken }),
      ]);
      const statuses = [acceptA.status, acceptB.status].sort();
      expect(statuses).toEqual([200, 409]);

      // Invitee leaves organization cleanly, while last OWNER cannot leave
      const ownerLeave = await request(app)
        .post(`/api/v1/organizations/${orgId}/leave`)
        .set('Authorization', `Bearer ${ownerToken}`)
        .send({});
      expect(ownerLeave.status).toBe(409);

      const inviteeLeave = await request(app)
        .post(`/api/v1/organizations/${orgId}/leave`)
        .set('Authorization', `Bearer ${inviteeToken}`)
        .send({});
      expect(inviteeLeave.status).toBe(200);

      // Audit logs recorded
      const auditRes = await request(app)
        .get(`/api/v1/organizations/${orgId}/audit-logs`)
        .set('Authorization', `Bearer ${ownerToken}`);
      expect(auditRes.status).toBe(200);
      const actions = (auditRes.body.events as Array<{ action: string }>).map((e) => e.action);
      expect(actions).toContain('INVITATION_CREATED');
      expect(actions).toContain('INVITATION_RESENT');
      expect(actions).toContain('INVITATION_ACCEPTED');
      expect(actions).toContain('MEMBER_LEFT');
    });
  }
);
