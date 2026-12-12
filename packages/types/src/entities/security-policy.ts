import type { ScanTriggerSource } from '../enums/scan-status.js';
import type { Severity } from '../enums/severity.js';

export const POLICY_SCANNER_NAMES = ['semgrep', 'gitleaks', 'trivy', 'osv'] as const;
export type PolicyScannerName = (typeof POLICY_SCANNER_NAMES)[number];

export const POLICY_ENFORCEMENT_MODES = ['WARNING', 'ENFORCED'] as const;
export type PolicyEnforcementMode = (typeof POLICY_ENFORCEMENT_MODES)[number];

export const POLICY_FAILURE_HANDLING_MODES = ['FAIL_CLOSED', 'ALLOW_OPTIONAL_FAILURE'] as const;
export type PolicyFailureHandlingMode = (typeof POLICY_FAILURE_HANDLING_MODES)[number];

export const POLICY_EVALUATION_STATUSES = ['COMPLIANT', 'WARNING', 'VIOLATED'] as const;
export type PolicyEvaluationStatus = (typeof POLICY_EVALUATION_STATUSES)[number];

export const SCAN_SCHEDULE_FREQUENCIES = ['DAILY', 'WEEKLY'] as const;
export type ScanScheduleFrequency = (typeof SCAN_SCHEDULE_FREQUENCIES)[number];

export const SCHEDULE_LAST_RUN_STATUSES = [
  'IDLE',
  'ENQUEUED',
  'SKIPPED_POLICY',
  'SKIPPED_ACTIVE_SCAN',
  'FAILED',
] as const;
export type ScheduleLastRunStatus = (typeof SCHEDULE_LAST_RUN_STATUSES)[number];

export const POLICY_VIOLATION_CODES = [
  'DISALLOWED_TRIGGER_SOURCE',
  'DEFAULT_BRANCH_REQUIRED',
  'SCAN_FREQUENCY_LIMIT_EXCEEDED',
  'SCAN_CONCURRENCY_LIMIT_EXCEEDED',
  'NO_ENABLED_SCANNERS',
  'REQUIRED_SCANNER_UNAVAILABLE',
  'REQUIRED_SCANNER_FAILED',
  'BLOCKING_SEVERITY_EXCEEDED',
  'SEVERITY_THRESHOLD_EXCEEDED',
  'REPOSITORY_NOT_CONNECTED',
] as const;
export type PolicyViolationCode = (typeof POLICY_VIOLATION_CODES)[number];

export interface PolicyScannerSettings {
  enabled: Record<PolicyScannerName, boolean>;
  required: Record<PolicyScannerName, boolean>;
}

export interface PolicySeverityThresholds {
  CRITICAL: number | null;
  HIGH: number | null;
  MEDIUM: number | null;
  LOW: number | null;
}

export interface PolicySeveritySettings {
  minimumAlertSeverity: Severity;
  blockingSeverity: Severity | null;
  thresholds: PolicySeverityThresholds;
}

export interface PolicyScanSettings {
  allowedTriggerSources: ScanTriggerSource[];
  defaultBranchOnly: boolean;
  maxScansPerHour: number | null;
  maxConcurrentScans: number | null;
  failureHandling: PolicyFailureHandlingMode;
  staleScanThresholdDays: number;
}

export interface PolicyMandatoryRestrictions {
  lockScanners: boolean;
  lockDefaultBranchOnly: boolean;
  lockAllowedTriggerSources: boolean;
  lockBlockingSeverity: boolean;
  lockEnforcementMode: boolean;
}

export interface OrganizationSecurityPolicyView {
  organizationId: string;
  version: number;
  isDefault: boolean;
  scanners: PolicyScannerSettings;
  severity: PolicySeveritySettings;
  scan: PolicyScanSettings;
  enforcementMode: PolicyEnforcementMode;
  mandatoryRestrictions: PolicyMandatoryRestrictions;
  updatedByUserId: string | null;
  createdAt: string | null;
  updatedAt: string | null;
}

export interface ProjectPolicyOverrideView {
  organizationId: string;
  projectId: string;
  version: number;
  hasOverrides: boolean;
  scanners: {
    enabled?: Partial<Record<PolicyScannerName, boolean>>;
  };
  severity: {
    minimumAlertSeverity?: Severity;
    blockingSeverity?: Severity | null;
  };
  scan: {
    defaultBranchOnly?: boolean;
    maxScansPerHour?: number | null;
    maxConcurrentScans?: number | null;
    staleScanThresholdDays?: number;
  };
  enforcementMode?: PolicyEnforcementMode;
  updatedByUserId: string | null;
  createdAt: string | null;
  updatedAt: string | null;
}

export interface EffectiveSecurityPolicy {
  organizationId: string;
  projectId: string | null;
  organizationPolicyVersion: number;
  projectOverrideVersion: number | null;
  scanners: PolicyScannerSettings;
  severity: PolicySeveritySettings;
  scan: PolicyScanSettings;
  enforcementMode: PolicyEnforcementMode;
  mandatoryRestrictions: PolicyMandatoryRestrictions;
  overriddenFields: string[];
}

export interface PolicyViolationRecord {
  code: PolicyViolationCode;
  message: string;
  severity?: Severity;
  scannerName?: PolicyScannerName;
}

export interface PolicyEvaluationResult {
  status: PolicyEvaluationStatus;
  allowedToQueue: boolean;
  enforcementMode: PolicyEnforcementMode;
  organizationPolicyVersion: number;
  projectOverrideVersion: number | null;
  violations: PolicyViolationRecord[];
  evaluatedAt: string;
}

export interface ScanPolicySnapshot {
  organizationPolicyVersion: number;
  projectOverrideVersion: number | null;
  enforcementMode: PolicyEnforcementMode;
  enabledScanners: PolicyScannerName[];
  requiredScanners: PolicyScannerName[];
  blockingSeverity: Severity | null;
  minimumAlertSeverity: Severity;
  failureHandling: PolicyFailureHandlingMode;
  evaluationStatus: PolicyEvaluationStatus;
  violations: PolicyViolationRecord[];
  evaluatedAt: Date | string;
}

export interface ProjectScanScheduleView {
  id: string;
  organizationId: string;
  projectId: string;
  enabled: boolean;
  frequency: ScanScheduleFrequency;
  dayOfWeek: number | null;
  timeOfDay: string;
  timezone: string;
  branch: string | null;
  nextRunAt: string | null;
  lastRunAt: string | null;
  lastScanId: string | null;
  lastRunStatus: ScheduleLastRunStatus;
  lastRunMessage: string | null;
  updatedByUserId: string | null;
  createdAt: string | null;
  updatedAt: string | null;
}

export interface PolicyAuditLogView {
  id: string;
  organizationId: string;
  projectId: string | null;
  actorUserId: string | null;
  action: string;
  previousVersion: number | null;
  newVersion: number | null;
  metadata: Record<string, unknown>;
  createdAt: string;
}
