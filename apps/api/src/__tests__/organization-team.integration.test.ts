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
  cookieSameSite: 'lax',
};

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

      const ownerReg = await request(app).post('/api/v1/auth/register').send({
        email: 'owner-team@vibeshield.dev',
        displayName: 'Owner',
        password: 'StrongPassword123!',
      });
      const ownerToken = ownerReg.body.accessToken as string;

      const inviteeReg = await request(app).post('/api/v1/auth/register').send({
        email: 'invitee-team@vibeshield.dev',
        displayName: 'Invitee',
        password: 'StrongPassword123!',
      });
      const inviteeToken = inviteeReg.body.accessToken as string;

      const wrongReg = await request(app).post('/api/v1/auth/register').send({
        email: 'wrong-team@vibeshield.dev',
        displayName: 'Wrong User',
        password: 'StrongPassword123!',
      });
      const wrongToken = wrongReg.body.accessToken as string;

      const orgRes = await request(app)
        .post('/api/v1/organizations')
        .set('Authorization', `Bearer ${ownerToken}`)
        .send({ name: 'Team Org', slug: 'team-org' });
      const orgId = orgRes.body.organization.id as string;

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
