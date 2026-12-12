import { Schema, type HydratedDocument, type Model, type Types } from 'mongoose';
import {
  POLICY_ENFORCEMENT_MODES,
  POLICY_EVALUATION_STATUSES,
  POLICY_FAILURE_HANDLING_MODES,
  POLICY_SCANNER_NAMES,
  POLICY_VIOLATION_CODES,
  SCAN_SCHEDULE_FREQUENCIES,
  SCAN_TRIGGER_SOURCES,
  SCHEDULE_LAST_RUN_STATUSES,
  Severity,
  type EffectiveSecurityPolicy,
  type OrganizationSecurityPolicyView,
  type PolicyAuditLogView,
  type PolicyEnforcementMode,
  type PolicyEvaluationStatus,
  type PolicyFailureHandlingMode,
  type PolicyMandatoryRestrictions,
  type PolicyScannerName,
  type PolicyScannerSettings,
  type PolicyScanSettings,
  type PolicySeveritySettings,
  type PolicyViolationRecord,
  type ProjectPolicyOverrideView,
  type ProjectScanScheduleView,
  type ScanScheduleFrequency,
  type ScanTriggerSource,
  type ScheduleLastRunStatus,
} from '@vibeshield/types';
import { getOrCreateModel } from '../utils/normalization.js';
import { isValidAuditMetadata, sanitizeAuditMetadata } from '../utils/redaction.js';

const SEVERITY_ORDER: Record<Severity, number> = {
  [Severity.INFO]: 0,
  [Severity.LOW]: 1,
  [Severity.MEDIUM]: 2,
  [Severity.HIGH]: 3,
  [Severity.CRITICAL]: 4,
};

export function compareSeverityRank(a: Severity, b: Severity): number {
  return SEVERITY_ORDER[a] - SEVERITY_ORDER[b];
}

export function isValidIanaTimeZone(timeZone: string): boolean {
  if (typeof timeZone !== 'string' || timeZone.trim().length === 0 || timeZone.length > 64) {
    return false;
  }
  try {
    Intl.DateTimeFormat('en-US', { timeZone: timeZone.trim() });
    return true;
  } catch {
    return false;
  }
}

export function buildDefaultOrganizationPolicyValues(): Omit<
  OrganizationSecurityPolicyView,
  'organizationId' | 'createdAt' | 'updatedAt'
> {
  return {
    version: 1,
    isDefault: true,
    scanners: {
      enabled: {
        semgrep: true,
        gitleaks: true,
        trivy: true,
        osv: true,
      },
      required: {
        semgrep: true,
        gitleaks: true,
        trivy: true,
        osv: true,
      },
    },
    severity: {
      minimumAlertSeverity: Severity.LOW,
      blockingSeverity: Severity.CRITICAL,
      thresholds: {
        CRITICAL: null,
        HIGH: null,
        MEDIUM: null,
        LOW: null,
      },
    },
    scan: {
      allowedTriggerSources: ['manual', 'webhook', 'scheduled', 'system'],
      defaultBranchOnly: false,
      maxScansPerHour: null,
      maxConcurrentScans: null,
      failureHandling: 'FAIL_CLOSED',
      staleScanThresholdDays: 14,
    },
    enforcementMode: 'ENFORCED',
    mandatoryRestrictions: {
      lockScanners: false,
      lockDefaultBranchOnly: false,
      lockAllowedTriggerSources: false,
      lockBlockingSeverity: false,
      lockEnforcementMode: false,
    },
    updatedByUserId: null,
  };
}

export interface OrganizationSecurityPolicyAttributes {
  organizationId: Types.ObjectId;
  version: number;
  scanners: PolicyScannerSettings;
  severity: PolicySeveritySettings;
  scan: PolicyScanSettings;
  enforcementMode: PolicyEnforcementMode;
  mandatoryRestrictions: PolicyMandatoryRestrictions;
  updatedByUserId: Types.ObjectId | null;
  createdAt: Date;
  updatedAt: Date;
}

export type OrganizationSecurityPolicyDocument =
  HydratedDocument<OrganizationSecurityPolicyAttributes>;

const scannerBoolMapSchema = new Schema<Record<PolicyScannerName, boolean>>(
  {
    semgrep: { type: Boolean, required: true, default: true },
    gitleaks: { type: Boolean, required: true, default: true },
    trivy: { type: Boolean, required: true, default: true },
    osv: { type: Boolean, required: true, default: true },
  },
  { _id: false, strict: 'throw' }
);

const severityThresholdsSchema = new Schema(
  {
    CRITICAL: { type: Number, min: 0, max: 10000, default: null },
    HIGH: { type: Number, min: 0, max: 10000, default: null },
    MEDIUM: { type: Number, min: 0, max: 10000, default: null },
    LOW: { type: Number, min: 0, max: 10000, default: null },
  },
  { _id: false, strict: 'throw' }
);

export const organizationSecurityPolicySchema = new Schema<OrganizationSecurityPolicyAttributes>(
  {
    organizationId: {
      type: Schema.Types.ObjectId,
      ref: 'Organization',
      required: true,
    },
    version: {
      type: Number,
      required: true,
      default: 1,
      min: 1,
    },
    scanners: {
      type: new Schema<PolicyScannerSettings>(
        {
          enabled: { type: scannerBoolMapSchema, required: true },
          required: { type: scannerBoolMapSchema, required: true },
        },
        { _id: false, strict: 'throw' }
      ),
      required: true,
    },
    severity: {
      type: new Schema<PolicySeveritySettings>(
        {
          minimumAlertSeverity: {
            type: String,
            enum: Object.values(Severity),
            required: true,
            default: Severity.LOW,
          },
          blockingSeverity: {
            type: String,
            enum: [...Object.values(Severity), null],
            default: Severity.CRITICAL,
          },
          thresholds: { type: severityThresholdsSchema, required: true },
        },
        { _id: false, strict: 'throw' }
      ),
      required: true,
    },
    scan: {
      type: new Schema<PolicyScanSettings>(
        {
          allowedTriggerSources: {
            type: [String],
            enum: SCAN_TRIGGER_SOURCES,
            required: true,
            default: ['manual', 'webhook', 'scheduled', 'system'],
          },
          defaultBranchOnly: { type: Boolean, required: true, default: false },
          maxScansPerHour: { type: Number, min: 1, max: 1000, default: null },
          maxConcurrentScans: { type: Number, min: 1, max: 100, default: null },
          failureHandling: {
            type: String,
            enum: POLICY_FAILURE_HANDLING_MODES,
            required: true,
            default: 'FAIL_CLOSED',
          },
          staleScanThresholdDays: { type: Number, min: 1, max: 365, required: true, default: 14 },
        },
        { _id: false, strict: 'throw' }
      ),
      required: true,
    },
    enforcementMode: {
      type: String,
      enum: POLICY_ENFORCEMENT_MODES,
      required: true,
      default: 'ENFORCED',
    },
    mandatoryRestrictions: {
      type: new Schema<PolicyMandatoryRestrictions>(
        {
          lockScanners: { type: Boolean, required: true, default: false },
          lockDefaultBranchOnly: { type: Boolean, required: true, default: false },
          lockAllowedTriggerSources: { type: Boolean, required: true, default: false },
          lockBlockingSeverity: { type: Boolean, required: true, default: false },
          lockEnforcementMode: { type: Boolean, required: true, default: false },
        },
        { _id: false, strict: 'throw' }
      ),
      required: true,
    },
    updatedByUserId: {
      type: Schema.Types.ObjectId,
      ref: 'User',
      default: null,
    },
  },
  {
    collection: 'organization_security_policies',
    timestamps: true,
  }
);

organizationSecurityPolicySchema.index(
  { organizationId: 1 },
  { unique: true, name: 'org_security_policies_org_unique' }
);

export const OrganizationSecurityPolicyModel: Model<OrganizationSecurityPolicyAttributes> =
  getOrCreateModel<OrganizationSecurityPolicyAttributes>(
    'OrganizationSecurityPolicy',
    organizationSecurityPolicySchema
  );

export function toOrganizationSecurityPolicyView(
  organizationId: string,
  doc: OrganizationSecurityPolicyAttributes | null
): OrganizationSecurityPolicyView {
  if (!doc) {
    return {
      organizationId,
      ...buildDefaultOrganizationPolicyValues(),
      createdAt: null,
      updatedAt: null,
    };
  }

  return {
    organizationId: doc.organizationId.toString(),
    version: doc.version,
    isDefault: false,
    scanners: {
      enabled: {
        semgrep: Boolean(doc.scanners.enabled.semgrep),
        gitleaks: Boolean(doc.scanners.enabled.gitleaks),
        trivy: Boolean(doc.scanners.enabled.trivy),
        osv: Boolean(doc.scanners.enabled.osv),
      },
      required: {
        semgrep: Boolean(doc.scanners.required.semgrep),
        gitleaks: Boolean(doc.scanners.required.gitleaks),
        trivy: Boolean(doc.scanners.required.trivy),
        osv: Boolean(doc.scanners.required.osv),
      },
    },
    severity: {
      minimumAlertSeverity: doc.severity.minimumAlertSeverity,
      blockingSeverity: doc.severity.blockingSeverity ?? null,
      thresholds: {
        CRITICAL: doc.severity.thresholds?.CRITICAL ?? null,
        HIGH: doc.severity.thresholds?.HIGH ?? null,
        MEDIUM: doc.severity.thresholds?.MEDIUM ?? null,
        LOW: doc.severity.thresholds?.LOW ?? null,
      },
    },
    scan: {
      allowedTriggerSources: [...doc.scan.allowedTriggerSources] as ScanTriggerSource[],
      defaultBranchOnly: Boolean(doc.scan.defaultBranchOnly),
      maxScansPerHour: doc.scan.maxScansPerHour ?? null,
      maxConcurrentScans: doc.scan.maxConcurrentScans ?? null,
      failureHandling: doc.scan.failureHandling,
      staleScanThresholdDays: doc.scan.staleScanThresholdDays,
    },
    enforcementMode: doc.enforcementMode,
    mandatoryRestrictions: {
      lockScanners: Boolean(doc.mandatoryRestrictions.lockScanners),
      lockDefaultBranchOnly: Boolean(doc.mandatoryRestrictions.lockDefaultBranchOnly),
      lockAllowedTriggerSources: Boolean(doc.mandatoryRestrictions.lockAllowedTriggerSources),
      lockBlockingSeverity: Boolean(doc.mandatoryRestrictions.lockBlockingSeverity),
      lockEnforcementMode: Boolean(doc.mandatoryRestrictions.lockEnforcementMode),
    },
    updatedByUserId: doc.updatedByUserId ? doc.updatedByUserId.toString() : null,
    createdAt: doc.createdAt ? doc.createdAt.toISOString() : null,
    updatedAt: doc.updatedAt ? doc.updatedAt.toISOString() : null,
  };
}

export interface ProjectPolicyOverrideAttributes {
  organizationId: Types.ObjectId;
  projectId: Types.ObjectId;
  version: number;
  scanners?: {
    enabled?: Partial<Record<PolicyScannerName, boolean>>;
  };
  severity?: {
    minimumAlertSeverity?: Severity;
    blockingSeverity?: Severity | null;
  };
  scan?: {
    defaultBranchOnly?: boolean;
    maxScansPerHour?: number | null;
    maxConcurrentScans?: number | null;
    staleScanThresholdDays?: number;
  };
  enforcementMode?: PolicyEnforcementMode;
  updatedByUserId: Types.ObjectId | null;
  createdAt: Date;
  updatedAt: Date;
}

export type ProjectPolicyOverrideDocument = HydratedDocument<ProjectPolicyOverrideAttributes>;

export const projectPolicyOverrideSchema = new Schema<ProjectPolicyOverrideAttributes>(
  {
    organizationId: { type: Schema.Types.ObjectId, ref: 'Organization', required: true },
    projectId: { type: Schema.Types.ObjectId, ref: 'Project', required: true },
    version: { type: Number, required: true, default: 1, min: 1 },
    scanners: {
      type: new Schema(
        {
          enabled: {
            type: new Schema(
              {
                semgrep: { type: Boolean, default: undefined },
                gitleaks: { type: Boolean, default: undefined },
                trivy: { type: Boolean, default: undefined },
                osv: { type: Boolean, default: undefined },
              },
              { _id: false, strict: 'throw' }
            ),
            default: undefined,
          },
        },
        { _id: false, strict: 'throw' }
      ),
      default: undefined,
    },
    severity: {
      type: new Schema(
        {
          minimumAlertSeverity: {
            type: String,
            enum: Object.values(Severity),
            default: undefined,
          },
          blockingSeverity: {
            type: String,
            enum: [...Object.values(Severity), null],
            default: undefined,
          },
        },
        { _id: false, strict: 'throw' }
      ),
      default: undefined,
    },
    scan: {
      type: new Schema(
        {
          defaultBranchOnly: { type: Boolean, default: undefined },
          maxScansPerHour: { type: Number, min: 1, max: 1000, default: undefined },
          maxConcurrentScans: { type: Number, min: 1, max: 100, default: undefined },
          staleScanThresholdDays: { type: Number, min: 1, max: 365, default: undefined },
        },
        { _id: false, strict: 'throw' }
      ),
      default: undefined,
    },
    enforcementMode: {
      type: String,
      enum: POLICY_ENFORCEMENT_MODES,
      default: undefined,
    },
    updatedByUserId: {
      type: Schema.Types.ObjectId,
      ref: 'User',
      default: null,
    },
  },
  {
    collection: 'project_policy_overrides',
    timestamps: true,
  }
);

projectPolicyOverrideSchema.index(
  { organizationId: 1, projectId: 1 },
  { unique: true, name: 'project_policy_overrides_org_project_unique' }
);

export const ProjectPolicyOverrideModel: Model<ProjectPolicyOverrideAttributes> =
  getOrCreateModel<ProjectPolicyOverrideAttributes>(
    'ProjectPolicyOverride',
    projectPolicyOverrideSchema
  );

export function toProjectPolicyOverrideView(
  organizationId: string,
  projectId: string,
  doc: ProjectPolicyOverrideAttributes | null
): ProjectPolicyOverrideView {
  if (!doc) {
    return {
      organizationId,
      projectId,
      version: 0,
      hasOverrides: false,
      scanners: {},
      severity: {},
      scan: {},
      updatedByUserId: null,
      createdAt: null,
      updatedAt: null,
    };
  }

  return {
    organizationId: doc.organizationId.toString(),
    projectId: doc.projectId.toString(),
    version: doc.version,
    hasOverrides: true,
    scanners: {
      ...(doc.scanners?.enabled ? { enabled: { ...doc.scanners.enabled } } : {}),
    },
    severity: {
      ...(doc.severity?.minimumAlertSeverity !== undefined
        ? { minimumAlertSeverity: doc.severity.minimumAlertSeverity }
        : {}),
      ...(doc.severity?.blockingSeverity !== undefined
        ? { blockingSeverity: doc.severity.blockingSeverity }
        : {}),
    },
    scan: {
      ...(doc.scan?.defaultBranchOnly !== undefined
        ? { defaultBranchOnly: doc.scan.defaultBranchOnly }
        : {}),
      ...(doc.scan?.maxScansPerHour !== undefined
        ? { maxScansPerHour: doc.scan.maxScansPerHour }
        : {}),
      ...(doc.scan?.maxConcurrentScans !== undefined
        ? { maxConcurrentScans: doc.scan.maxConcurrentScans }
        : {}),
      ...(doc.scan?.staleScanThresholdDays !== undefined
        ? { staleScanThresholdDays: doc.scan.staleScanThresholdDays }
        : {}),
    },
    ...(doc.enforcementMode !== undefined ? { enforcementMode: doc.enforcementMode } : {}),
    updatedByUserId: doc.updatedByUserId ? doc.updatedByUserId.toString() : null,
    createdAt: doc.createdAt ? doc.createdAt.toISOString() : null,
    updatedAt: doc.updatedAt ? doc.updatedAt.toISOString() : null,
  };
}

/**
 * Computes the effective security policy for a project by merging organization defaults
 * with permitted project overrides while strictly enforcing all mandatory organization restrictions.
 */
export function resolveEffectiveSecurityPolicy(
  orgPolicy: OrganizationSecurityPolicyView,
  projectOverride: ProjectPolicyOverrideView | null
): EffectiveSecurityPolicy {
  const overriddenFields: string[] = [];
  const enabled: Record<PolicyScannerName, boolean> = { ...orgPolicy.scanners.enabled };
  const required: Record<PolicyScannerName, boolean> = { ...orgPolicy.scanners.required };

  if (projectOverride?.scanners?.enabled) {
    for (const scanner of POLICY_SCANNER_NAMES) {
      const overrideVal = projectOverride.scanners.enabled[scanner];
      if (typeof overrideVal !== 'boolean') {
        continue;
      }
      // Cannot enable a scanner that is disabled at organization level
      if (!orgPolicy.scanners.enabled[scanner]) {
        continue;
      }
      // Cannot disable a scanner if mandatory lockScanners is true OR if scanner is required by org
      if (
        !overrideVal &&
        (orgPolicy.mandatoryRestrictions.lockScanners || orgPolicy.scanners.required[scanner])
      ) {
        continue;
      }
      if (enabled[scanner] !== overrideVal) {
        enabled[scanner] = overrideVal;
        overriddenFields.push(`scanners.enabled.${scanner}`);
      }
    }
  }

  let minimumAlertSeverity = orgPolicy.severity.minimumAlertSeverity;
  if (projectOverride?.severity?.minimumAlertSeverity !== undefined) {
    // Project can only make alerting stricter or equal if org hasn't locked, or adjust within allowed range
    if (projectOverride.severity.minimumAlertSeverity !== minimumAlertSeverity) {
      minimumAlertSeverity = projectOverride.severity.minimumAlertSeverity;
      overriddenFields.push('severity.minimumAlertSeverity');
    }
  }

  let blockingSeverity = orgPolicy.severity.blockingSeverity;
  if (
    projectOverride?.severity?.blockingSeverity !== undefined &&
    !orgPolicy.mandatoryRestrictions.lockBlockingSeverity
  ) {
    const candidate = projectOverride.severity.blockingSeverity;
    // Project cannot weaken blockingSeverity if org has one unless unlocked; even when unlocked,
    // if org sets blockingSeverity, project can tighten (lower rank = blocks more severities) or change when unlocked
    if (candidate !== blockingSeverity) {
      blockingSeverity = candidate;
      overriddenFields.push('severity.blockingSeverity');
    }
  }

  let defaultBranchOnly = orgPolicy.scan.defaultBranchOnly;
  if (
    projectOverride?.scan?.defaultBranchOnly !== undefined &&
    !orgPolicy.mandatoryRestrictions.lockDefaultBranchOnly
  ) {
    // Project can always enable defaultBranchOnly; can only disable if org doesn't mandate it
    if (!(orgPolicy.scan.defaultBranchOnly && !projectOverride.scan.defaultBranchOnly)) {
      if (projectOverride.scan.defaultBranchOnly !== defaultBranchOnly) {
        defaultBranchOnly = projectOverride.scan.defaultBranchOnly;
        overriddenFields.push('scan.defaultBranchOnly');
      }
    }
  }

  let maxScansPerHour = orgPolicy.scan.maxScansPerHour;
  if (projectOverride?.scan?.maxScansPerHour !== undefined) {
    const candidate = projectOverride.scan.maxScansPerHour;
    if (candidate !== null) {
      const clamped =
        orgPolicy.scan.maxScansPerHour !== null
          ? Math.min(candidate, orgPolicy.scan.maxScansPerHour)
          : candidate;
      if (clamped !== maxScansPerHour) {
        maxScansPerHour = clamped;
        overriddenFields.push('scan.maxScansPerHour');
      }
    }
  }

  let maxConcurrentScans = orgPolicy.scan.maxConcurrentScans;
  if (projectOverride?.scan?.maxConcurrentScans !== undefined) {
    const candidate = projectOverride.scan.maxConcurrentScans;
    if (candidate !== null) {
      const clamped =
        orgPolicy.scan.maxConcurrentScans !== null
          ? Math.min(candidate, orgPolicy.scan.maxConcurrentScans)
          : candidate;
      if (clamped !== maxConcurrentScans) {
        maxConcurrentScans = clamped;
        overriddenFields.push('scan.maxConcurrentScans');
      }
    }
  }

  let staleScanThresholdDays = orgPolicy.scan.staleScanThresholdDays;
  if (projectOverride?.scan?.staleScanThresholdDays !== undefined) {
    if (projectOverride.scan.staleScanThresholdDays !== staleScanThresholdDays) {
      staleScanThresholdDays = projectOverride.scan.staleScanThresholdDays;
      overriddenFields.push('scan.staleScanThresholdDays');
    }
  }

  let enforcementMode = orgPolicy.enforcementMode;
  if (
    projectOverride?.enforcementMode !== undefined &&
    !orgPolicy.mandatoryRestrictions.lockEnforcementMode
  ) {
    // Cannot downgrade ENFORCED -> WARNING if org is ENFORCED and locked
    if (projectOverride.enforcementMode !== enforcementMode) {
      enforcementMode = projectOverride.enforcementMode;
      overriddenFields.push('enforcementMode');
    }
  }

  return {
    organizationId: orgPolicy.organizationId,
    projectId: projectOverride?.projectId ?? null,
    organizationPolicyVersion: orgPolicy.version,
    projectOverrideVersion:
      projectOverride && projectOverride.hasOverrides ? projectOverride.version : null,
    scanners: { enabled, required },
    severity: {
      minimumAlertSeverity,
      blockingSeverity,
      thresholds: { ...orgPolicy.severity.thresholds },
    },
    scan: {
      allowedTriggerSources: [...orgPolicy.scan.allowedTriggerSources],
      defaultBranchOnly,
      maxScansPerHour,
      maxConcurrentScans,
      failureHandling: orgPolicy.scan.failureHandling,
      staleScanThresholdDays,
    },
    enforcementMode,
    mandatoryRestrictions: { ...orgPolicy.mandatoryRestrictions },
    overriddenFields,
  };
}

export interface ProjectScanScheduleAttributes {
  organizationId: Types.ObjectId;
  projectId: Types.ObjectId;
  enabled: boolean;
  frequency: ScanScheduleFrequency;
  dayOfWeek: number | null;
  timeOfDay: string;
  timezone: string;
  branch: string | null;
  nextRunAt: Date | null;
  lastRunAt: Date | null;
  lastScanId: Types.ObjectId | null;
  lastRunStatus: ScheduleLastRunStatus;
  lastRunMessage: string | null;
  updatedByUserId: Types.ObjectId | null;
  createdAt: Date;
  updatedAt: Date;
}

export type ProjectScanScheduleDocument = HydratedDocument<ProjectScanScheduleAttributes>;

export const projectScanScheduleSchema = new Schema<ProjectScanScheduleAttributes>(
  {
    organizationId: { type: Schema.Types.ObjectId, ref: 'Organization', required: true },
    projectId: { type: Schema.Types.ObjectId, ref: 'Project', required: true },
    enabled: { type: Boolean, required: true, default: false },
    frequency: {
      type: String,
      enum: SCAN_SCHEDULE_FREQUENCIES,
      required: true,
      default: 'DAILY',
    },
    dayOfWeek: { type: Number, min: 0, max: 6, default: null },
    timeOfDay: {
      type: String,
      required: true,
      default: '02:00',
      match: /^([01]\d|2[0-3]):[0-5]\d$/,
    },
    timezone: {
      type: String,
      required: true,
      default: 'UTC',
      validate: {
        validator: isValidIanaTimeZone,
        message: 'Invalid IANA timezone identifier',
      },
    },
    branch: { type: String, trim: true, maxlength: 255, default: null },
    nextRunAt: { type: Date, default: null },
    lastRunAt: { type: Date, default: null },
    lastScanId: { type: Schema.Types.ObjectId, ref: 'Scan', default: null },
    lastRunStatus: {
      type: String,
      enum: SCHEDULE_LAST_RUN_STATUSES,
      required: true,
      default: 'IDLE',
    },
    lastRunMessage: { type: String, maxlength: 500, default: null },
    updatedByUserId: { type: Schema.Types.ObjectId, ref: 'User', default: null },
  },
  {
    collection: 'project_scan_schedules',
    timestamps: true,
  }
);

projectScanScheduleSchema.index(
  { organizationId: 1, projectId: 1 },
  { unique: true, name: 'project_scan_schedules_org_project_unique' }
);
projectScanScheduleSchema.index(
  { enabled: 1, nextRunAt: 1 },
  { name: 'project_scan_schedules_due_idx' }
);

export const ProjectScanScheduleModel: Model<ProjectScanScheduleAttributes> =
  getOrCreateModel<ProjectScanScheduleAttributes>('ProjectScanSchedule', projectScanScheduleSchema);

export function toProjectScanScheduleView(
  doc: ProjectScanScheduleAttributes & { _id: { toString(): string } }
): ProjectScanScheduleView {
  return {
    id: doc._id.toString(),
    organizationId: doc.organizationId.toString(),
    projectId: doc.projectId.toString(),
    enabled: Boolean(doc.enabled),
    frequency: doc.frequency,
    dayOfWeek: doc.dayOfWeek ?? null,
    timeOfDay: doc.timeOfDay,
    timezone: doc.timezone,
    branch: doc.branch ?? null,
    nextRunAt: doc.nextRunAt ? doc.nextRunAt.toISOString() : null,
    lastRunAt: doc.lastRunAt ? doc.lastRunAt.toISOString() : null,
    lastScanId: doc.lastScanId ? doc.lastScanId.toString() : null,
    lastRunStatus: doc.lastRunStatus,
    lastRunMessage: doc.lastRunMessage ?? null,
    updatedByUserId: doc.updatedByUserId ? doc.updatedByUserId.toString() : null,
    createdAt: doc.createdAt ? doc.createdAt.toISOString() : null,
    updatedAt: doc.updatedAt ? doc.updatedAt.toISOString() : null,
  };
}

export interface PolicyAuditLogAttributes {
  organizationId: Types.ObjectId;
  projectId: Types.ObjectId | null;
  actorUserId: Types.ObjectId | null;
  action: string;
  previousVersion: number | null;
  newVersion: number | null;
  metadata: Record<string, unknown>;
  createdAt: Date;
}

export type PolicyAuditLogDocument = HydratedDocument<PolicyAuditLogAttributes>;

export const policyAuditLogSchema = new Schema<PolicyAuditLogAttributes>(
  {
    organizationId: { type: Schema.Types.ObjectId, ref: 'Organization', required: true },
    projectId: { type: Schema.Types.ObjectId, ref: 'Project', default: null },
    actorUserId: { type: Schema.Types.ObjectId, ref: 'User', default: null },
    action: {
      type: String,
      required: true,
      trim: true,
      maxlength: 100,
    },
    previousVersion: { type: Number, default: null },
    newVersion: { type: Number, default: null },
    metadata: {
      type: Schema.Types.Mixed,
      default: {},
      set: sanitizeAuditMetadata,
      validate: {
        validator: isValidAuditMetadata,
        message: 'Policy audit metadata contains disallowed or oversized values',
      },
    },
    createdAt: { type: Date, default: () => new Date(), required: true },
  },
  {
    collection: 'policy_audit_logs',
    timestamps: false,
  }
);

policyAuditLogSchema.index(
  { organizationId: 1, createdAt: -1 },
  { name: 'policy_audit_logs_org_created_idx' }
);
policyAuditLogSchema.index(
  { organizationId: 1, projectId: 1, createdAt: -1 },
  { name: 'policy_audit_logs_org_project_created_idx' }
);

export const PolicyAuditLogModel: Model<PolicyAuditLogAttributes> =
  getOrCreateModel<PolicyAuditLogAttributes>('PolicyAuditLog', policyAuditLogSchema);

export function toPolicyAuditLogView(
  doc: PolicyAuditLogAttributes & { _id: { toString(): string } }
): PolicyAuditLogView {
  return {
    id: doc._id.toString(),
    organizationId: doc.organizationId.toString(),
    projectId: doc.projectId ? doc.projectId.toString() : null,
    actorUserId: doc.actorUserId ? doc.actorUserId.toString() : null,
    action: doc.action,
    previousVersion: doc.previousVersion ?? null,
    newVersion: doc.newVersion ?? null,
    metadata: (doc.metadata ?? {}) as Record<string, unknown>,
    createdAt: doc.createdAt.toISOString(),
  };
}

/**
 * Schema snippet for persisting `ScanPolicySnapshot` on `ScanModel`.
 */
export const scanPolicySnapshotSchema = new Schema(
  {
    organizationPolicyVersion: { type: Number, required: true, min: 1 },
    projectOverrideVersion: { type: Number, default: null },
    enforcementMode: { type: String, enum: POLICY_ENFORCEMENT_MODES, required: true },
    enabledScanners: { type: [String], enum: POLICY_SCANNER_NAMES, required: true },
    requiredScanners: { type: [String], enum: POLICY_SCANNER_NAMES, required: true },
    blockingSeverity: {
      type: String,
      enum: [...Object.values(Severity), null],
      default: null,
    },
    minimumAlertSeverity: {
      type: String,
      enum: Object.values(Severity),
      required: true,
    },
    failureHandling: {
      type: String,
      enum: POLICY_FAILURE_HANDLING_MODES,
      required: true,
    },
    evaluationStatus: {
      type: String,
      enum: POLICY_EVALUATION_STATUSES,
      required: true,
    },
    violations: {
      type: [
        new Schema<PolicyViolationRecord>(
          {
            code: { type: String, enum: POLICY_VIOLATION_CODES, required: true },
            message: { type: String, required: true, maxlength: 500 },
            severity: { type: String, enum: Object.values(Severity), default: undefined },
            scannerName: { type: String, enum: POLICY_SCANNER_NAMES, default: undefined },
          },
          { _id: false, strict: 'throw' }
        ),
      ],
      default: [],
    },
    evaluatedAt: { type: Date, required: true },
  },
  { _id: false, strict: 'throw' }
);

export type { PolicyEvaluationStatus, PolicyFailureHandlingMode };
