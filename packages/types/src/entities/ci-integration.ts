import type { ScanLifecycleStatus } from '../enums/scan-status.js';
import type { Severity } from '../enums/severity.js';
import type { PolicyEnforcementMode } from './security-policy.js';

export const SECURITY_GATE_OUTCOMES = ['PASSED', 'WARNING', 'BLOCKED', 'ERROR'] as const;
export type SecurityGateOutcome = (typeof SECURITY_GATE_OUTCOMES)[number];

export const CI_PROVIDER_TYPES = ['GITHUB_ACTIONS', 'GENERIC'] as const;
export type CiProviderType = (typeof CI_PROVIDER_TYPES)[number];

export const PR_FEEDBACK_STATUSES = [
  'PENDING',
  'POSTED_CHECK',
  'POSTED_STATUS',
  'POSTED_COMMENT',
  'SKIPPED_INSUFFICIENT_PERMISSIONS',
  'SKIPPED_NO_PR',
  'FAILED',
] as const;
export type PrFeedbackStatus = (typeof PR_FEEDBACK_STATUSES)[number];

export const SECURITY_GATE_REASON_CODES = [
  'GATE_PASSED',
  'SCAN_INCOMPLETE',
  'SCAN_CANCELLED',
  'SCAN_EXECUTION_FAILED',
  'REQUIRED_SCANNER_FAILED',
  'POLICY_VIOLATION',
  'BLOCKING_SEVERITY_EXCEEDED',
  'SEVERITY_THRESHOLD_EXCEEDED',
  'WARNING_MODE_ALLOWED',
] as const;
export type SecurityGateReasonCode = (typeof SECURITY_GATE_REASON_CODES)[number];

export interface SecurityGateReason {
  code: SecurityGateReasonCode;
  message: string;
}

export interface SecurityGateResult {
  scanId: string;
  organizationId: string;
  projectId: string;
  scanStatus: ScanLifecycleStatus;
  outcome: SecurityGateOutcome;
  allowedToProceed: boolean;
  enforcementMode: PolicyEnforcementMode | null;
  policyVersion: number | null;
  blockingSeverity: Severity | null;
  reasonCodes: SecurityGateReasonCode[];
  reasons: SecurityGateReason[];
  findingSummary: {
    totalFindings: number;
    criticalCount: number;
    highCount: number;
    mediumCount: number;
    lowCount: number;
    infoCount: number;
  } | null;
  evaluatedAt: string;
}

export interface PublicCiTokenView {
  id: string;
  organizationId: string;
  projectId: string;
  name: string;
  tokenPrefix: string;
  enabled: boolean;
  lastUsedAt: string | null;
  expiresAt: string | null;
  revokedAt: string | null;
  createdByUserId: string;
  createdAt: string;
}

export interface PublicCiScanMetadataView {
  id: string;
  organizationId: string;
  projectId: string;
  scanId: string;
  provider: CiProviderType;
  commitSha: string;
  branch: string;
  pullRequestNumber: number | null;
  workflowRunId: string | null;
  prFeedbackStatus: PrFeedbackStatus;
  githubCheckRunId: number | null;
  githubCommentId: number | null;
  gateResult: SecurityGateResult | null;
  createdAt: string;
  updatedAt: string;
}

export interface CiScanStatusResponse {
  scanId: string;
  organizationId: string;
  projectId: string;
  status: ScanLifecycleStatus;
  isTerminal: boolean;
  requestedRef: string;
  commitSha: string;
  resolvedCommitSha: string | null;
  pullRequestNumber: number | null;
  failureCode: string | null;
  failureMessage: string | null;
  gate: SecurityGateResult;
}
