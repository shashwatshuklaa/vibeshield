import { createHash, randomBytes } from 'node:crypto';
import {
  acquireOrganizationMutationLock,
  EMAIL_REGEX,
  InvitationStatusValue,
  isValidObjectId,
  MembershipStatusValue,
  normalizeEmail,
  OrganizationAuditLogModel,
  OrganizationInvitationModel,
  OrganizationMembershipModel,
  OrganizationModel,
  OrganizationRoleValue,
  runInTransaction,
  toObjectId,
  UserModel,
  type InvitationStatus,
  type OrganizationAuditAction,
  type OrganizationRole,
} from '@vibeshield/database';
import {
  assertCanAddMemberWithRole,
  hasOrganizationPermission,
  OrganizationPermission,
} from './organization.permissions.js';
import { OrganizationError, type OrganizationMemberView } from './organization.types.js';
import {
  createNoopInvitationDeliveryProvider,
  type InvitationDeliveryProvider,
  type InvitationDeliveryResult,
} from './invitation-delivery.js';

export const DEFAULT_INVITATION_TTL_DAYS = 7;

export interface PublicOrganizationInvitation {
  id: string;
  organizationId: string;
  email: string;
  role: OrganizationRole;
  status: InvitationStatus;
  invitedByUserId: string;
  expiresAt: string;
  lastSentAt: string;
  acceptedAt: string | null;
  revokedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface PublicOrganizationAuditLog {
  id: string;
  organizationId: string;
  actorUserId: string;
  action: OrganizationAuditAction;
  targetUserId: string | null;
  targetInvitationId: string | null;
  previousRole: OrganizationRole | null;
  newRole: OrganizationRole | null;
  metadata: Record<string, unknown>;
  createdAt: string;
}

export interface InspectedInvitationView {
  organizationName: string;
  organizationSlug: string;
  role: OrganizationRole;
  invitedEmailMasked: string;
  status: InvitationStatus;
  expiresAt: string;
}

export function hashInvitationToken(rawToken: string): string {
  return createHash('sha256').update(rawToken, 'utf8').digest('hex');
}

export function generateInvitationToken(): { rawToken: string; tokenHash: string } {
  const rawToken = randomBytes(32).toString('base64url');
  return { rawToken, tokenHash: hashInvitationToken(rawToken) };
}

export function maskEmailAddress(email: string): string {
  const [local, domain] = email.split('@');
  if (!local || !domain) return '***';
  const visible = local.length <= 2 ? (local[0] ?? '*') : local.slice(0, 2);
  return `${visible}***@${domain}`;
}

function toPublicInvitation(doc: {
  _id: unknown;
  organizationId: unknown;
  email: string;
  role: OrganizationRole;
  status: InvitationStatus;
  invitedByUserId: unknown;
  expiresAt: Date;
  lastSentAt: Date;
  acceptedAt?: Date | null;
  revokedAt?: Date | null;
  createdAt: Date;
  updatedAt: Date;
}): PublicOrganizationInvitation {
  return {
    id: String(doc._id),
    organizationId: String(doc.organizationId),
    email: doc.email,
    role: doc.role,
    status: doc.status,
    invitedByUserId: String(doc.invitedByUserId),
    expiresAt: doc.expiresAt.toISOString(),
    lastSentAt: doc.lastSentAt.toISOString(),
    acceptedAt: doc.acceptedAt ? doc.acceptedAt.toISOString() : null,
    revokedAt: doc.revokedAt ? doc.revokedAt.toISOString() : null,
    createdAt: doc.createdAt.toISOString(),
    updatedAt: doc.updatedAt.toISOString(),
  };
}

export interface OrganizationTeamServiceDependencies {
  deliveryProvider?: InvitationDeliveryProvider;
  now?: () => Date;
  invitationTtlDays?: number;
}

export interface OrganizationTeamService {
  listMembersPaged(input: {
    organizationId: string;
    page: number;
    limit: number;
    search?: string;
  }): Promise<{
    members: OrganizationMemberView[];
    pagination: { page: number; limit: number; total: number; totalPages: number };
  }>;
  getMemberById(input: {
    organizationId: string;
    membershipId: string;
  }): Promise<OrganizationMemberView>;
  createInvitation(input: {
    actorUserId: string;
    organizationId: string;
    email: string;
    role: OrganizationRole;
    appOrigin?: string;
  }): Promise<{
    invitation: PublicOrganizationInvitation;
    delivery: InvitationDeliveryResult;
    oneTimeInviteToken?: string;
  }>;
  listInvitations(input: {
    organizationId: string;
    status?: InvitationStatus;
    page: number;
    limit: number;
  }): Promise<{
    invitations: PublicOrganizationInvitation[];
    pagination: { page: number; limit: number; total: number; totalPages: number };
  }>;
  resendInvitation(input: {
    actorUserId: string;
    organizationId: string;
    invitationId: string;
    appOrigin?: string;
  }): Promise<{
    invitation: PublicOrganizationInvitation;
    delivery: InvitationDeliveryResult;
    oneTimeInviteToken?: string;
  }>;
  revokeInvitation(input: {
    actorUserId: string;
    organizationId: string;
    invitationId: string;
  }): Promise<PublicOrganizationInvitation>;
  inspectInvitation(input: { token: string }): Promise<InspectedInvitationView>;
  acceptInvitation(input: {
    actorUserId: string;
    actorEmail: string;
    token: string;
  }): Promise<{ organizationId: string; membershipId: string; role: OrganizationRole }>;
  listAuditLogs(input: {
    organizationId: string;
    limit: number;
  }): Promise<PublicOrganizationAuditLog[]>;
  recordAuditEvent(input: {
    organizationId: string;
    actorUserId: string;
    action: OrganizationAuditAction;
    targetUserId?: string | null;
    targetInvitationId?: string | null;
    previousRole?: OrganizationRole | null;
    newRole?: OrganizationRole | null;
    metadata?: Record<string, unknown>;
  }): Promise<void>;
}

export function createOrganizationTeamService(
  dependencies: OrganizationTeamServiceDependencies = {}
): OrganizationTeamService {
  const deliveryProvider = dependencies.deliveryProvider ?? createNoopInvitationDeliveryProvider();
  const now = dependencies.now ?? (() => new Date());
  const ttlMs = (dependencies.invitationTtlDays ?? DEFAULT_INVITATION_TTL_DAYS) * 86_400_000;

  async function recordAudit(input: {
    organizationId: string;
    actorUserId: string;
    action: OrganizationAuditAction;
    targetUserId?: string | null;
    targetInvitationId?: string | null;
    previousRole?: OrganizationRole | null;
    newRole?: OrganizationRole | null;
    metadata?: Record<string, unknown>;
  }): Promise<void> {
    await OrganizationAuditLogModel.create({
      organizationId: input.organizationId,
      actorUserId: input.actorUserId,
      action: input.action,
      targetUserId: input.targetUserId ?? null,
      targetInvitationId: input.targetInvitationId ?? null,
      previousRole: input.previousRole ?? null,
      newRole: input.newRole ?? null,
      metadata: input.metadata ?? {},
      createdAt: now(),
    });
  }

  return {
    recordAuditEvent: recordAudit,

    async listMembersPaged(input) {
      const page = Math.max(1, Math.floor(input.page));
      const limit = Math.min(100, Math.max(1, Math.floor(input.limit)));
      const skip = (page - 1) * limit;
      const orgObjectId = toObjectId(input.organizationId);
      const q = input.search?.trim();

      const pipeline: Record<string, unknown>[] = [
        { $match: { organizationId: orgObjectId } },
        { $sort: { createdAt: 1, _id: 1 } },
        {
          $lookup: {
            from: UserModel.collection.name,
            localField: 'userId',
            foreignField: '_id',
            pipeline: [{ $project: { _id: 1, email: 1, displayName: 1 } }],
            as: 'user',
          },
        },
        { $unwind: '$user' },
      ];

      if (q) {
        const escaped = q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const regex = new RegExp(escaped, 'i');
        pipeline.push({
          $match: {
            $or: [{ 'user.email': regex }, { 'user.displayName': regex }],
          },
        });
      }

      pipeline.push({
        $facet: {
          total: [{ $count: 'count' }],
          items: [
            { $skip: skip },
            { $limit: limit },
            {
              $project: {
                _id: 1,
                userId: '$user._id',
                email: '$user.email',
                displayName: '$user.displayName',
                role: 1,
                status: 1,
                createdAt: 1,
              },
            },
          ],
        },
      });

      const [agg] = await OrganizationMembershipModel.aggregate<{
        total: Array<{ count: number }>;
        items: Array<{
          _id: unknown;
          userId: unknown;
          email: string;
          displayName: string;
          role: OrganizationRole;
          status: 'ACTIVE' | 'INVITED' | 'SUSPENDED';
          createdAt: Date;
        }>;
      }>(pipeline as never[]);

      const total = agg?.total[0]?.count ?? 0;
      const totalPages = total === 0 ? 0 : Math.ceil(total / limit);
      const members: OrganizationMemberView[] = (agg?.items ?? []).map((item) => ({
        membershipId: String(item._id),
        userId: String(item.userId),
        email: item.email,
        displayName: item.displayName,
        role: item.role,
        status: item.status,
        createdAt: item.createdAt,
      }));

      return {
        members,
        pagination: {
          page,
          limit,
          total,
          totalPages,
        },
      };
    },

    async getMemberById(input) {
      if (!isValidObjectId(input.membershipId)) {
        throw new OrganizationError(400, 'INVALID_MEMBERSHIP_ID', 'Invalid membership identifier');
      }
      const m = await OrganizationMembershipModel.findOne({
        _id: input.membershipId,
        organizationId: input.organizationId,
      }).lean();
      if (!m) {
        throw new OrganizationError(
          404,
          'MEMBERSHIP_NOT_FOUND',
          'Organization membership not found'
        );
      }
      const u = await UserModel.findById(m.userId).select('_id email displayName').lean();
      if (!u) {
        throw new OrganizationError(
          404,
          'MEMBERSHIP_NOT_FOUND',
          'Organization membership not found'
        );
      }
      return {
        membershipId: String(m._id),
        userId: String(u._id),
        email: u.email,
        displayName: u.displayName,
        role: m.role,
        status: m.status,
        createdAt: m.createdAt,
      };
    },

    async createInvitation(input) {
      const normalizedEmail = normalizeEmail(input.email);
      if (!EMAIL_REGEX.test(normalizedEmail)) {
        throw new OrganizationError(400, 'VALIDATION_ERROR', 'Valid email address is required');
      }

      const currentNow = now();
      const expiresAt = new Date(currentNow.getTime() + ttlMs);
      const { rawToken, tokenHash } = generateInvitationToken();

      const created = await runInTransaction(async (session) => {
        const locked = await acquireOrganizationMutationLock(input.organizationId, session);
        if (!locked) {
          throw new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found');
        }

        const actor = await OrganizationMembershipModel.findOne({
          organizationId: input.organizationId,
          userId: input.actorUserId,
          status: MembershipStatusValue.ACTIVE,
        })
          .session(session)
          .lean();
        if (!actor) {
          throw new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found');
        }

        assertCanAddMemberWithRole(actor.role, input.role);

        // Expire any stale PENDING invitations for this org+email before duplicate check
        await OrganizationInvitationModel.updateMany(
          {
            organizationId: input.organizationId,
            email: normalizedEmail,
            status: InvitationStatusValue.PENDING,
            expiresAt: { $lte: currentNow },
          },
          { $set: { status: InvitationStatusValue.EXPIRED } },
          { session }
        );

        // Prevent inviting an existing member without leaking non-member user existence
        const existingUser = await UserModel.findOne({ email: normalizedEmail })
          .select('_id')
          .session(session)
          .lean();
        if (existingUser) {
          const existingMember = await OrganizationMembershipModel.findOne({
            organizationId: input.organizationId,
            userId: existingUser._id,
          })
            .session(session)
            .lean();
          if (existingMember) {
            throw new OrganizationError(
              409,
              'MEMBERSHIP_ALREADY_EXISTS',
              'This email already belongs to a member of this organization'
            );
          }
        }

        try {
          const [inv] = await OrganizationInvitationModel.create(
            [
              {
                organizationId: input.organizationId,
                email: normalizedEmail,
                role: input.role,
                tokenHash,
                status: InvitationStatusValue.PENDING,
                invitedByUserId: input.actorUserId,
                expiresAt,
                lastSentAt: currentNow,
              },
            ],
            { session }
          );
          return inv!;
        } catch (err: unknown) {
          const code = (err as { code?: number })?.code;
          if (code === 11000) {
            throw new OrganizationError(
              409,
              'INVITATION_ALREADY_EXISTS',
              'A pending invitation already exists for this email address'
            );
          }
          throw err;
        }
      });

      const org = await OrganizationModel.findById(input.organizationId).select('name').lean();
      const baseOrigin = (input.appOrigin ?? 'https://app.vibeshield.local').replace(/\/+$/, '');
      const inviteUrl = `${baseOrigin}/invitations/accept?token=${encodeURIComponent(rawToken)}`;

      const delivery = await deliveryProvider.sendInvitationEmail({
        toEmail: normalizedEmail,
        organizationName: org?.name ?? 'VibeShield Organization',
        role: input.role,
        inviteUrl,
        expiresAt,
      });

      await recordAudit({
        organizationId: input.organizationId,
        actorUserId: input.actorUserId,
        action: 'INVITATION_CREATED',
        targetInvitationId: String(created._id),
        newRole: input.role,
        metadata: {
          invitedEmailMasked: maskEmailAddress(normalizedEmail),
          deliveryMode: delivery.mode,
        },
      });

      return {
        invitation: toPublicInvitation(created.toObject()),
        delivery,
        ...(delivery.delivered ? {} : { oneTimeInviteToken: rawToken }),
      };
    },

    async listInvitations(input) {
      const currentNow = now();
      await OrganizationInvitationModel.updateMany(
        {
          organizationId: input.organizationId,
          status: InvitationStatusValue.PENDING,
          expiresAt: { $lte: currentNow },
        },
        { $set: { status: InvitationStatusValue.EXPIRED } }
      );

      const filter: Record<string, unknown> = { organizationId: input.organizationId };
      if (input.status) {
        filter.status = input.status;
      }

      const [total, docs] = await Promise.all([
        OrganizationInvitationModel.countDocuments(filter),
        OrganizationInvitationModel.find(filter)
          .sort({ createdAt: -1, _id: -1 })
          .skip((input.page - 1) * input.limit)
          .limit(input.limit)
          .lean(),
      ]);

      const totalPages = total === 0 ? 0 : Math.ceil(total / input.limit);
      return {
        invitations: docs.map(toPublicInvitation),
        pagination: {
          page: input.page,
          limit: input.limit,
          total,
          totalPages,
        },
      };
    },

    async resendInvitation(input) {
      if (!isValidObjectId(input.invitationId)) {
        throw new OrganizationError(400, 'VALIDATION_ERROR', 'Invalid invitationId');
      }

      const currentNow = now();
      const expiresAt = new Date(currentNow.getTime() + ttlMs);
      const { rawToken, tokenHash } = generateInvitationToken();

      const updated = await runInTransaction(async (session) => {
        await acquireOrganizationMutationLock(input.organizationId, session);
        const actor = await OrganizationMembershipModel.findOne({
          organizationId: input.organizationId,
          userId: input.actorUserId,
          status: MembershipStatusValue.ACTIVE,
        })
          .session(session)
          .lean();
        if (!actor) {
          throw new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found');
        }

        const existing = await OrganizationInvitationModel.findOne({
          _id: input.invitationId,
          organizationId: input.organizationId,
        })
          .session(session)
          .lean();
        if (!existing) {
          throw new OrganizationError(404, 'INVITATION_NOT_FOUND', 'Invitation not found');
        }

        assertCanAddMemberWithRole(actor.role, existing.role);

        if (existing.status !== InvitationStatusValue.PENDING) {
          throw new OrganizationError(
            409,
            'INVITATION_NOT_PENDING',
            `Cannot resend an invitation with status ${existing.status}`
          );
        }

        const doc = await OrganizationInvitationModel.findOneAndUpdate(
          {
            _id: input.invitationId,
            organizationId: input.organizationId,
            status: InvitationStatusValue.PENDING,
          },
          {
            $set: {
              tokenHash,
              expiresAt,
              lastSentAt: currentNow,
            },
          },
          { new: true, session }
        ).lean();

        return doc!;
      });

      const org = await OrganizationModel.findById(input.organizationId).select('name').lean();
      const baseOrigin = (input.appOrigin ?? 'https://app.vibeshield.local').replace(/\/+$/, '');
      const inviteUrl = `${baseOrigin}/invitations/accept?token=${encodeURIComponent(rawToken)}`;

      const delivery = await deliveryProvider.sendInvitationEmail({
        toEmail: updated.email,
        organizationName: org?.name ?? 'VibeShield Organization',
        role: updated.role,
        inviteUrl,
        expiresAt,
      });

      await recordAudit({
        organizationId: input.organizationId,
        actorUserId: input.actorUserId,
        action: 'INVITATION_RESENT',
        targetInvitationId: String(updated._id),
        newRole: updated.role,
        metadata: {
          invitedEmailMasked: maskEmailAddress(updated.email),
          deliveryMode: delivery.mode,
        },
      });

      return {
        invitation: toPublicInvitation(updated),
        delivery,
        ...(delivery.delivered ? {} : { oneTimeInviteToken: rawToken }),
      };
    },

    async revokeInvitation(input) {
      if (!isValidObjectId(input.invitationId)) {
        throw new OrganizationError(400, 'VALIDATION_ERROR', 'Invalid invitationId');
      }

      const currentNow = now();
      const revoked = await runInTransaction(async (session) => {
        await acquireOrganizationMutationLock(input.organizationId, session);
        const actor = await OrganizationMembershipModel.findOne({
          organizationId: input.organizationId,
          userId: input.actorUserId,
          status: MembershipStatusValue.ACTIVE,
        })
          .session(session)
          .lean();
        if (!actor) {
          throw new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found');
        }

        if (
          !hasOrganizationPermission(actor.role, OrganizationPermission.MEMBER_REMOVE) &&
          !hasOrganizationPermission(actor.role, OrganizationPermission.MEMBER_ADD)
        ) {
          throw new OrganizationError(403, 'FORBIDDEN', 'Insufficient organization permissions');
        }

        const existing = await OrganizationInvitationModel.findOne({
          _id: input.invitationId,
          organizationId: input.organizationId,
        })
          .session(session)
          .lean();
        if (!existing) {
          throw new OrganizationError(404, 'INVITATION_NOT_FOUND', 'Invitation not found');
        }

        if (
          actor.role === OrganizationRoleValue.ADMIN &&
          (existing.role === OrganizationRoleValue.OWNER ||
            existing.role === OrganizationRoleValue.ADMIN)
        ) {
          throw new OrganizationError(
            403,
            'FORBIDDEN',
            'Admins can only revoke MEMBER or VIEWER invitations'
          );
        }

        if (existing.status !== InvitationStatusValue.PENDING) {
          throw new OrganizationError(
            409,
            'INVITATION_NOT_PENDING',
            `Cannot revoke an invitation with status ${existing.status}`
          );
        }

        const updated = await OrganizationInvitationModel.findOneAndUpdate(
          {
            _id: input.invitationId,
            organizationId: input.organizationId,
            status: InvitationStatusValue.PENDING,
          },
          {
            $set: {
              status: InvitationStatusValue.REVOKED,
              revokedByUserId: input.actorUserId,
              revokedAt: currentNow,
            },
          },
          { new: true, session }
        ).lean();

        return updated!;
      });

      await recordAudit({
        organizationId: input.organizationId,
        actorUserId: input.actorUserId,
        action: 'INVITATION_REVOKED',
        targetInvitationId: String(revoked._id),
        previousRole: revoked.role,
        metadata: {
          invitedEmailMasked: maskEmailAddress(revoked.email),
        },
      });

      return toPublicInvitation(revoked);
    },

    async inspectInvitation(input) {
      const trimmed = input.token.trim();
      if (!trimmed) {
        throw new OrganizationError(400, 'VALIDATION_ERROR', 'Invitation token is required');
      }
      const tokenHash = hashInvitationToken(trimmed);
      const inv = await OrganizationInvitationModel.findOne({ tokenHash }).lean();
      if (!inv) {
        throw new OrganizationError(404, 'INVITATION_NOT_FOUND', 'Invitation not found or invalid');
      }

      const currentNow = now();
      let effectiveStatus = inv.status;
      if (
        inv.status === InvitationStatusValue.PENDING &&
        inv.expiresAt.getTime() <= currentNow.getTime()
      ) {
        await OrganizationInvitationModel.updateOne(
          { _id: inv._id, status: InvitationStatusValue.PENDING },
          { $set: { status: InvitationStatusValue.EXPIRED } }
        );
        effectiveStatus = InvitationStatusValue.EXPIRED;
      }

      const org = await OrganizationModel.findById(inv.organizationId).select('name slug').lean();
      if (!org) {
        throw new OrganizationError(404, 'INVITATION_NOT_FOUND', 'Organization not found');
      }

      return {
        organizationName: org.name,
        organizationSlug: org.slug,
        role: inv.role,
        invitedEmailMasked: maskEmailAddress(inv.email),
        status: effectiveStatus,
        expiresAt: inv.expiresAt.toISOString(),
      };
    },

    async acceptInvitation(input) {
      const trimmed = input.token.trim();
      if (!trimmed) {
        throw new OrganizationError(400, 'VALIDATION_ERROR', 'Invitation token is required');
      }
      const tokenHash = hashInvitationToken(trimmed);
      const currentNow = now();
      const normalizedActorEmail = normalizeEmail(input.actorEmail);

      const prelim = await OrganizationInvitationModel.findOne({ tokenHash }).lean();
      if (!prelim) {
        throw new OrganizationError(404, 'INVITATION_NOT_FOUND', 'Invitation not found or invalid');
      }

      if (prelim.status === InvitationStatusValue.REVOKED) {
        throw new OrganizationError(410, 'INVITATION_REVOKED', 'This invitation has been revoked');
      }
      if (prelim.status === InvitationStatusValue.ACCEPTED) {
        throw new OrganizationError(
          409,
          'INVITATION_ALREADY_USED',
          'This invitation has already been accepted'
        );
      }
      if (
        prelim.status === InvitationStatusValue.EXPIRED ||
        prelim.expiresAt.getTime() <= currentNow.getTime()
      ) {
        if (prelim.status === InvitationStatusValue.PENDING) {
          await OrganizationInvitationModel.updateOne(
            { _id: prelim._id, status: InvitationStatusValue.PENDING },
            { $set: { status: InvitationStatusValue.EXPIRED } }
          );
          await recordAudit({
            organizationId: String(prelim.organizationId),
            actorUserId: input.actorUserId,
            action: 'INVITATION_EXPIRED',
            targetInvitationId: String(prelim._id),
          });
        }
        throw new OrganizationError(410, 'INVITATION_EXPIRED', 'This invitation has expired');
      }

      if (normalizedActorEmail !== prelim.email) {
        throw new OrganizationError(
          403,
          'INVITATION_EMAIL_MISMATCH',
          'Signed-in account email does not match the invited email address'
        );
      }

      const orgId = String(prelim.organizationId);
      const result = await runInTransaction(async (session) => {
        const locked = await acquireOrganizationMutationLock(orgId, session);
        if (!locked) {
          throw new OrganizationError(404, 'ORGANIZATION_NOT_FOUND', 'Organization not found');
        }

        const claimed = await OrganizationInvitationModel.findOneAndUpdate(
          {
            _id: prelim._id,
            status: InvitationStatusValue.PENDING,
            expiresAt: { $gt: currentNow },
          },
          {
            $set: {
              status: InvitationStatusValue.ACCEPTED,
              acceptedByUserId: input.actorUserId,
              acceptedAt: currentNow,
            },
          },
          { new: true, session }
        ).lean();

        if (!claimed) {
          throw new OrganizationError(
            409,
            'INVITATION_ALREADY_USED',
            'Invitation is no longer valid for acceptance'
          );
        }

        try {
          const [membership] = await OrganizationMembershipModel.create(
            [
              {
                organizationId: orgId,
                userId: input.actorUserId,
                role: claimed.role,
                status: MembershipStatusValue.ACTIVE,
              },
            ],
            { session }
          );
          return {
            organizationId: orgId,
            membershipId: String(membership!._id),
            role: claimed.role,
            invitationId: String(claimed._id),
          };
        } catch (err: unknown) {
          const code = (err as { code?: number })?.code;
          if (code === 11000) {
            throw new OrganizationError(
              409,
              'MEMBERSHIP_ALREADY_EXISTS',
              'You are already a member of this organization'
            );
          }
          throw err;
        }
      });

      await recordAudit({
        organizationId: result.organizationId,
        actorUserId: input.actorUserId,
        action: 'INVITATION_ACCEPTED',
        targetUserId: input.actorUserId,
        targetInvitationId: result.invitationId,
        newRole: result.role,
      });

      return {
        organizationId: result.organizationId,
        membershipId: result.membershipId,
        role: result.role,
      };
    },

    async listAuditLogs(input) {
      const docs = await OrganizationAuditLogModel.find({
        organizationId: input.organizationId,
      })
        .sort({ createdAt: -1, _id: -1 })
        .limit(input.limit)
        .lean();

      return docs.map((d) => ({
        id: String(d._id),
        organizationId: String(d.organizationId),
        actorUserId: String(d.actorUserId),
        action: d.action,
        targetUserId: d.targetUserId ? String(d.targetUserId) : null,
        targetInvitationId: d.targetInvitationId ? String(d.targetInvitationId) : null,
        previousRole: d.previousRole ?? null,
        newRole: d.newRole ?? null,
        metadata: (d.metadata as Record<string, unknown>) ?? {},
        createdAt: d.createdAt.toISOString(),
      }));
    },
  };
}
