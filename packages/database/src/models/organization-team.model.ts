import { Schema, type HydratedDocument, type Model, type Types } from 'mongoose';
import { getOrCreateModel, normalizeEmail } from '../utils/normalization.js';
import { isValidAuditMetadata, sanitizeAuditMetadata } from '../utils/redaction.js';
import { ORGANIZATION_ROLES, type OrganizationRole } from './organization-membership.model.js';

export const INVITATION_STATUSES = ['PENDING', 'ACCEPTED', 'REVOKED', 'EXPIRED'] as const;
export type InvitationStatus = (typeof INVITATION_STATUSES)[number];

export const InvitationStatusValue = {
  PENDING: 'PENDING',
  ACCEPTED: 'ACCEPTED',
  REVOKED: 'REVOKED',
  EXPIRED: 'EXPIRED',
} as const satisfies Record<InvitationStatus, InvitationStatus>;

export const ORGANIZATION_AUDIT_ACTIONS = [
  'INVITATION_CREATED',
  'INVITATION_RESENT',
  'INVITATION_REVOKED',
  'INVITATION_EXPIRED',
  'INVITATION_ACCEPTED',
  'MEMBER_ROLE_CHANGED',
  'MEMBER_REMOVED',
  'MEMBER_LEFT',
  'UNAUTHORIZED_MEMBERSHIP_ACTION',
] as const;
export type OrganizationAuditAction = (typeof ORGANIZATION_AUDIT_ACTIONS)[number];

export interface OrganizationInvitationAttributes {
  organizationId: Types.ObjectId;
  email: string;
  role: OrganizationRole;
  tokenHash: string;
  status: InvitationStatus;
  invitedByUserId: Types.ObjectId;
  expiresAt: Date;
  lastSentAt: Date;
  acceptedByUserId: Types.ObjectId | null;
  acceptedAt: Date | null;
  revokedByUserId: Types.ObjectId | null;
  revokedAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

export type OrganizationInvitationDocument = HydratedDocument<OrganizationInvitationAttributes>;

function sanitizeInvitationOutput(
  _doc: unknown,
  ret: Record<string, unknown>
): Record<string, unknown> {
  delete ret.__v;
  delete ret.tokenHash;
  return ret;
}

const organizationInvitationSchema = new Schema<OrganizationInvitationAttributes>(
  {
    organizationId: { type: Schema.Types.ObjectId, ref: 'Organization', required: true },
    email: {
      type: String,
      required: true,
      trim: true,
      lowercase: true,
      set: normalizeEmail,
      maxlength: 320,
    },
    role: {
      type: String,
      required: true,
      enum: ORGANIZATION_ROLES,
    },
    tokenHash: {
      type: String,
      required: true,
      select: false,
    },
    status: {
      type: String,
      required: true,
      enum: INVITATION_STATUSES,
      default: InvitationStatusValue.PENDING,
    },
    invitedByUserId: { type: Schema.Types.ObjectId, ref: 'User', required: true },
    expiresAt: { type: Date, required: true },
    lastSentAt: { type: Date, required: true, default: () => new Date() },
    acceptedByUserId: { type: Schema.Types.ObjectId, ref: 'User', default: null },
    acceptedAt: { type: Date, default: null },
    revokedByUserId: { type: Schema.Types.ObjectId, ref: 'User', default: null },
    revokedAt: { type: Date, default: null },
  },
  {
    collection: 'organization_invitations',
    timestamps: true,
    strict: 'throw',
    toJSON: { transform: sanitizeInvitationOutput },
    toObject: { transform: sanitizeInvitationOutput },
  }
);

organizationInvitationSchema.index(
  { organizationId: 1, email: 1 },
  {
    unique: true,
    partialFilterExpression: { status: InvitationStatusValue.PENDING },
    name: 'org_invitations_org_email_pending_unique',
  }
);
organizationInvitationSchema.index(
  { tokenHash: 1 },
  { unique: true, name: 'org_invitations_token_hash_unique' }
);
organizationInvitationSchema.index(
  { organizationId: 1, status: 1, createdAt: -1 },
  { name: 'org_invitations_org_status_created_idx' }
);

export const OrganizationInvitationModel: Model<OrganizationInvitationAttributes> =
  getOrCreateModel<OrganizationInvitationAttributes>(
    'OrganizationInvitation',
    organizationInvitationSchema
  );

export interface OrganizationAuditLogAttributes {
  organizationId: Types.ObjectId;
  actorUserId: Types.ObjectId;
  action: OrganizationAuditAction;
  targetUserId: Types.ObjectId | null;
  targetInvitationId: Types.ObjectId | null;
  previousRole: OrganizationRole | null;
  newRole: OrganizationRole | null;
  metadata: Record<string, unknown>;
  createdAt: Date;
}

const organizationAuditLogSchema = new Schema<OrganizationAuditLogAttributes>(
  {
    organizationId: { type: Schema.Types.ObjectId, ref: 'Organization', required: true },
    actorUserId: { type: Schema.Types.ObjectId, ref: 'User', required: true },
    action: {
      type: String,
      required: true,
      enum: ORGANIZATION_AUDIT_ACTIONS,
    },
    targetUserId: { type: Schema.Types.ObjectId, ref: 'User', default: null },
    targetInvitationId: {
      type: Schema.Types.ObjectId,
      ref: 'OrganizationInvitation',
      default: null,
    },
    previousRole: {
      type: String,
      enum: [...ORGANIZATION_ROLES, null],
      default: null,
    },
    newRole: {
      type: String,
      enum: [...ORGANIZATION_ROLES, null],
      default: null,
    },
    metadata: {
      type: Schema.Types.Mixed,
      default: {},
      set: (value: unknown) => sanitizeAuditMetadata(value),
      validate: {
        validator: isValidAuditMetadata,
        message: 'Audit metadata contains unsafe or oversized fields',
      },
    },
    createdAt: { type: Date, required: true, default: () => new Date() },
  },
  {
    collection: 'organization_audit_logs',
    strict: 'throw',
  }
);

organizationAuditLogSchema.index(
  { organizationId: 1, createdAt: -1 },
  { name: 'org_audit_org_created_idx' }
);

export const OrganizationAuditLogModel: Model<OrganizationAuditLogAttributes> =
  getOrCreateModel<OrganizationAuditLogAttributes>(
    'OrganizationAuditLog',
    organizationAuditLogSchema
  );
